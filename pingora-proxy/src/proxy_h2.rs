// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use futures::future::OptionFuture;
use futures::StreamExt;

use super::*;
use crate::proxy_cache::{range_filter::RangeBodyFilter, ServeFromCache};
use crate::proxy_common::*;
use http::{header::CONTENT_LENGTH, Method, StatusCode};
use pingora_cache::CachePhase;
use pingora_core::protocols::http::authority::{
    raw_target_authority, validate_request_authority, RawTargetAuthority,
};
use pingora_core::protocols::http::custom::CUSTOM_MESSAGE_QUEUE_SIZE;
use pingora_core::protocols::http::v2::{client::Http2Session, write_body};

/// Derive H2 `:path`, separating H1 absolute-form components ([RFC 9113 section 8.3.1]).
///
/// Reclassifies after filters and rejects non-UTF-8 or ambiguous targets.
///
/// [RFC 9113 section 8.3.1]: https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1
fn h2_path_and_query(header: &RequestHeader) -> Result<http::uri::PathAndQuery> {
    let target = header.raw_path();
    if !header.raw_path_is_utf8() {
        return Error::e_explain(
            InvalidHTTPHeader,
            "non-UTF-8 request target cannot be forwarded over HTTP/2",
        );
    }
    let Some(uri_path_and_query) = header.uri.path_and_query() else {
        return Ok(http::uri::PathAndQuery::from_static("/"));
    };
    // Preserve origin-form and the server-wide `OPTIONS *` asterisk-form (RFC 9112 section 3.2.4).
    // https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.4
    if target.starts_with(b"/") || target == b"*" {
        return Ok(uri_path_and_query.clone());
    }

    // Origin-form and asterisk-form returned above; classify the remainder to extract an H1
    // absolute-form path/query or reject ambiguous authority syntax.
    let absolute_path_and_query = match raw_target_authority(target) {
        RawTargetAuthority::None => return Ok(uri_path_and_query.clone()),
        RawTargetAuthority::AmbiguousAuthority => {
            return Error::e_explain(
                InvalidHTTPHeader,
                "ambiguous HTTP absolute-form request target",
            )
        }
        RawTargetAuthority::Absolute { path_and_query, .. } => path_and_query,
    };
    if absolute_path_and_query.is_empty() {
        return Ok(http::uri::PathAndQuery::from_static("/"));
    }
    if absolute_path_and_query.first() == Some(&b'?') {
        let mut origin_form = Vec::with_capacity(absolute_path_and_query.len() + 1);
        origin_form.push(b'/');
        origin_form.extend_from_slice(absolute_path_and_query);
        return http::uri::PathAndQuery::try_from(origin_form).or_err(
            InvalidHTTPHeader,
            "invalid query in absolute-form request target",
        );
    }
    http::uri::PathAndQuery::try_from(absolute_path_and_query).or_err(
        InvalidHTTPHeader,
        "invalid path in absolute-form request target",
    )
}

fn update_h2_scheme_authority(
    header: &mut RequestHeader,
    raw_host: &[u8],
    tls: bool,
    path_and_query: http::uri::PathAndQuery,
) -> Result<()> {
    let authority = http::uri::Authority::try_from(raw_host).map_err(|cause| {
        Error::because(
            InvalidHTTPHeader,
            format!("invalid authority from Host {raw_host:?}"),
            cause,
        )
    })?;
    // Last guard before this authority is serialized on the wire.
    if authority.as_str().contains('@') {
        return Error::e_explain(InvalidHTTPHeader, "userinfo in Host header");
    }

    let scheme = if tls { "https" } else { "http" };
    let uri = http::uri::Builder::new()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path_and_query)
        .build();
    match uri {
        Ok(uri) => {
            header.set_uri(uri);
            Ok(())
        }
        Err(_) => Error::e_explain(
            InvalidHTTPHeader,
            format!("failed to build H2 URI from Host {raw_host:?}"),
        ),
    }
}

/// A failed [`HttpProxy::send_body_to2`].
struct H2BodySendError {
    error: Box<Error>,
    /// Whether the downstream H2 stream closed while the body write to the upstream was pending.
    /// A request body filter error is not a close, even with a downstream source.
    downstream_closed: bool,
    /// Whether writing the body to the upstream failed, e.g. because the upstream reset the
    /// request stream or the write timed out. A request body filter error is not a write
    /// failure, even with an upstream source.
    upstream_write_failed: bool,
}

impl H2BodySendError {
    fn upstream_write(error: Box<Error>) -> Self {
        Self {
            error: error.into_up(),
            downstream_closed: false,
            upstream_write_failed: true,
        }
    }
}

impl From<Box<Error>> for H2BodySendError {
    fn from(error: Box<Error>) -> Self {
        Self {
            error,
            downstream_closed: false,
            upstream_write_failed: false,
        }
    }
}

impl<SV, C, DS> HttpProxy<SV, C, DS>
where
    C: custom::Connector,
    DS: DownstreamSession,
{
    pub(crate) async fn proxy_down_to_up(
        &self,
        session: &mut Session<DS>,
        client_session: &mut Http2Session,
        peer: &HttpPeer,
        ctx: &mut <SV as ProxyHttp<DS>>::CTX,
    ) -> (bool, Option<Box<Error>>)
    // (reuse_server, error)
    where
        SV: ProxyHttp<DS> + Send + Sync,
        <SV as ProxyHttp<DS>>::CTX: Send + Sync,
    {
        let mut req = session.req_header().clone();
        let authority_policy = AuthorityPolicy::from(session.downstream_session.is_custom());

        // A patched HTTP/1 parser can preserve non-UTF-8 request-target bytes, but `http::Uri`,
        // which the H2 client API requires, cannot represent them. Reject client input as a
        // downstream error before a filter has a chance to mutate the target. This wire-format
        // constraint applies to both standard and custom downstream authority policies.
        if !req.raw_path_is_utf8() {
            let e = Error::explain(
                InvalidHTTPHeader,
                "non-UTF-8 request target cannot be forwarded over HTTP/2",
            );
            return (false, Some(e.into_down()));
        }

        if req.version != Version::HTTP_2 || authority_policy.is_custom() {
            if let Err(e) =
                sanitize_h2_upstream_request(&mut req, peer.options.http_upstream_request_policy)
            {
                return (false, Some(e.into_down()));
            }
            /* remove H1 specific headers */
            // https://github.com/hyperium/h2/blob/d3b9f1e36aadc1a7a6804e2f8e86d3fe4a244b4f/src/proto/streams/send.rs#L72
            req.remove_header(&http::header::TRANSFER_ENCODING);
            req.remove_header(&http::header::CONNECTION);
            req.remove_header(&http::header::UPGRADE);
            req.remove_header(KEEP_ALIVE);
            req.remove_header(PROXY_CONNECTION);
        }

        /* turn it into h2 */
        req.set_version(Version::HTTP_2);

        if session.cache.enabled() {
            pingora_cache::filters::upstream::request_filter(
                &mut req,
                session.cache.maybe_cache_meta(),
            );
            session.mark_upstream_headers_mutated_for_cache();
        }

        match self
            .inner
            .upstream_request_filter(session, &mut req, ctx)
            .await
        {
            Ok(_) => { /* continue */ }
            Err(e) => {
                return (false, Some(e));
            }
        }

        #[cfg(feature = "early_body_buffer")]
        if session.is_body_buffered() {
            req.remove_header(&header::EXPECT);
        }

        if authority_policy.is_standard() {
            if let Err(e) = reconcile_upstream_authority(&mut req) {
                return (false, Some(e.into_in()));
            }
            if let Err(e) = validate_request_authority(&req) {
                // The final filter-produced request is invalid, so classify this as internal.
                return (false, Some(e.into_in()));
            }
        }

        // A Host-less H1 absolute-form request still needs H2 :authority. Copy its raw target
        // authority into local storage without inserting a temporary Host header.
        let raw_authority =
            if req.headers.get(http::header::HOST).is_none() && authority_policy.is_standard() {
                raw_target_authority(req.raw_path())
                    .authority()
                    .map(<[u8]>::to_owned)
            } else {
                None
            };
        if req.headers.get(http::header::HOST).is_none()
            && req.uri.authority().is_none()
            && raw_authority.is_none()
        {
            // The final filter-produced request has no authority source.
            let e = Error::explain(InvalidHTTPHeader, "no authority for H2 upstream request");
            return (false, Some(e.into_in()));
        }

        // Run for every request, including Host-less HTTP/1.0, before conversion to
        // `http::request::Parts` discards RequestHeader's raw byte fallback. A failure here after
        // the initial check was produced by a filter and is therefore internal.
        let path_and_query = match h2_path_and_query(&req) {
            Ok(path_and_query) => path_and_query,
            Err(e) => return (false, Some(e.into_in())),
        };

        // Remove H1 `Host` header, save it in order to add to :authority
        // We do this because certain H2 servers expect request not to have a host header.
        // The `Host` is removed after the upstream filters above for 2 reasons
        // 1. there is no API to change the :authority header
        // 2. the filter code needs to be aware of the host vs :authority across http versions otherwise
        let host = req.remove_header(&http::header::HOST);

        session.upstream_compression.request_filter(&req);
        #[cfg(feature = "early_body_buffer")]
        let body_empty = if session.is_body_buffered() {
            session.get_buffered_body().is_none_or(Bytes::is_empty)
        } else {
            session.as_mut().is_body_empty()
        };
        #[cfg(not(feature = "early_body_buffer"))]
        let body_empty = session.as_mut().is_body_empty();

        // whether we support sending END_STREAM on HEADERS if body is empty
        let send_end_stream = req.send_end_stream().expect("req must be h2");

        // Host is consumed locally to build :authority and is never sent on the H2 wire.
        let authority = host
            .as_ref()
            .map(|host| host.as_bytes())
            .or(raw_authority.as_deref());
        if let Some(authority) = authority {
            if let Err(e) =
                update_h2_scheme_authority(&mut req, authority, peer.is_tls(), path_and_query)
            {
                return (false, Some(e));
            }
        }

        let req: http::request::Parts = req.into();

        debug!("Request to h2: {req:?}");

        // send END_STREAM on HEADERS
        let send_header_eos = send_end_stream && body_empty;
        debug!("send END_STREAM on HEADERS: {send_end_stream}");

        let req = Box::new(RequestHeader::from(req));
        if let Err(e) = client_session.write_request_header(req, send_header_eos) {
            return (false, Some(e.into_up()));
        }

        if !send_end_stream && body_empty {
            // send END_STREAM on empty DATA frame
            match client_session.write_request_body(Bytes::new(), true).await {
                Ok(()) => debug!("sent empty DATA frame to h2"),
                Err(e) => {
                    return (false, Some(e.into_up()));
                }
            }
        }

        client_session.read_timeout = peer.options.read_timeout;

        let mut downstream_custom_message_writer = session
            .downstream_session
            .as_custom_mut()
            .and_then(|c| c.take_custom_message_writer());
        // Keep the reader in this caller so it is restored even if retryable
        // upstream errors make try_join! cancel the downstream future.
        let mut downstream_custom_message_reader = match session
            .take_downstream_custom_message_reader(&mut downstream_custom_message_writer)
        {
            Ok(reader) => reader,
            Err(e) => return (false, Some(e)),
        };

        // take the body writer out of the client for easy duplex
        let mut client_body = client_session
            .take_request_body_writer()
            .expect("already send request header");

        // need to get the write_timeout here since we pass the h2 SendStream
        // directly to bidirection_down_to_up
        let write_timeout = peer.options.write_timeout;

        let (tx, rx) = mpsc::channel::<HttpTask>(TASK_BUFFER_SIZE);

        session.as_mut().enable_retry_buffering();

        // Shared signal so the upstream half can distinguish an expected task-pipe
        // closure (the downstream half finished and dropped rx) from an unexpected one.
        let pipe_state = Arc::new(AtomicU8::new(PipeState::Active as u8));
        // Only a request whose body is still to be sent can renew a read timeout.
        let progress =
            (!body_empty && client_session.read_timeout.is_some()).then(RequestBodyProgress::new);

        /* read downstream body and upstream response at the same time */

        let ret = tokio::try_join!(
            self.bidirection_down_to_up(
                session,
                &mut client_body,
                rx,
                ctx,
                write_timeout,
                body_empty,
                &mut downstream_custom_message_writer,
                &mut downstream_custom_message_reader,
                pipe_state.clone(),
                progress.as_ref(),
            ),
            pipe_up_to_down_response(client_session, tx, pipe_state, progress.as_ref())
        );

        if let Some(custom_session) = session.downstream_session.as_custom_mut() {
            if let Some(downstream_custom_message_writer) = downstream_custom_message_writer {
                match custom_session.restore_custom_message_writer(downstream_custom_message_writer)
                {
                    Ok(_) => { /* continue */ }
                    Err(e) => {
                        return (false, Some(e));
                    }
                }
            }
            if let Some(downstream_custom_message_reader) = downstream_custom_message_reader {
                match custom_session.restore_custom_message_reader(downstream_custom_message_reader)
                {
                    Ok(_) => { /* continue */ }
                    Err(e) => {
                        return (false, Some(e));
                    }
                }
            }
        }

        match ret {
            Ok((downstream_can_reuse, _upstream)) => (downstream_can_reuse, None),
            Err(e) => {
                let upstream_read_timeout =
                    e.esource == ErrorSource::Upstream && matches!(e.etype, ReadTimedout);
                let downstream_error = e.esource == ErrorSource::Downstream;
                // A consumed body's release that timed out (§9 of streamscope's fork guide)
                // leaves the stream open without END_STREAM; cancel it so the upstream
                // releases it now. Unlike a read timeout this marks no connection for
                // shutdown: an upstream not reading one stream says nothing of the others.
                let upstream_write_timeout =
                    e.esource == ErrorSource::Upstream && matches!(e.etype, WriteTimedout);
                // On application level upstream read timeouts, send RST_STREAM CANCEL,
                // we know we have not received END_STREAM at this point since we read timed out.
                // Also cancel the upstream stream when downstream goes away/resets so the
                // upstream peer can release the stream promptly.
                if upstream_read_timeout || downstream_error || upstream_write_timeout {
                    client_body.send_reset(h2::Reason::CANCEL);
                    if upstream_read_timeout {
                        // Mark the underlying H2 connection for shutdown so it's not used
                        // for new streams in case it is hung.
                        client_session.conn.mark_shutdown();
                    }
                }
                (false, Some(e))
            }
        }
    }

    pub(crate) async fn proxy_to_h2_upstream(
        &self,
        session: &mut Session<DS>,
        client_session: &mut Http2Session,
        reused: bool,
        peer: &HttpPeer,
        ctx: &mut <SV as ProxyHttp<DS>>::CTX,
    ) -> (bool, Option<Box<Error>>)
    where
        SV: ProxyHttp<DS> + Send + Sync,
        <SV as ProxyHttp<DS>>::CTX: Send + Sync,
    {
        #[cfg(windows)]
        let raw = client_session.fd() as std::os::windows::io::RawSocket;
        #[cfg(unix)]
        let raw = client_session.fd();

        if let Err(e) = self
            .inner
            .connected_to_upstream(session, reused, peer, raw, client_session.digest(), ctx)
            .await
        {
            return (false, Some(e));
        }

        let (server_session_reuse, error) = self
            .proxy_down_to_up(session, client_session, peer, ctx)
            .await;

        // Record upstream response body bytes received (HTTP/2 DATA payload).
        let upstream_bytes_total = client_session.body_bytes_received();
        session.set_upstream_body_bytes_received(upstream_bytes_total);

        // Note: upstream_write_pending_time is not tracked for HTTP/2 (multiplexed streams).

        (server_session_reuse, error)
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_upstream_tasks_h2(
        &self,
        session: &mut Session<DS>,
        ctx: &mut <SV as ProxyHttp<DS>>::CTX,
        initial_task: HttpTask,
        rx: &mut mpsc::Receiver<HttpTask>,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut proxy_cache::range_filter::RangeBodyFilter,
        response_state: &mut ResponseStateMachine,
    ) -> Result<Option<bool>>
    where
        SV: ProxyHttp<DS> + Send + Sync,
        <SV as ProxyHttp<DS>>::CTX: Send + Sync,
    {
        if serve_from_cache.should_discard_upstream() {
            response_state
                .maybe_set_upstream_producer_done(ends_upstream_task_stream(&initial_task));
            // Serving the cached response and discarding the upstream one; nothing
            // is written downstream this round, so return None and let the caller
            // continue.
            return Ok(None);
        }

        // Batch: pull as many tasks as we can from rx
        let mut tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
        tasks.push(initial_task);
        // tokio::task::unconstrained because now_or_never may yield None when the future is ready
        while let Some(maybe_task) = tokio::task::unconstrained(rx.recv()).now_or_never() {
            if let Some(t) = maybe_task {
                tasks.push(t);
            } else {
                break; // upstream closed
            }
        }
        response_state
            .maybe_set_upstream_producer_done(tasks.iter().any(ends_upstream_task_stream));

        /* run filters before sending to downstream */
        let mut filtered_tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
        for mut t in tasks {
            if self.revalidate_or_stale(session, &mut t, ctx).await {
                serve_from_cache.enable();
                response_state.enable_cached_response();
                // skip downstream filtering entirely as the 304 will not be sent
                break;
            }
            #[cfg(feature = "upstream_modules")]
            if let HttpTask::Header(header, end_of_stream) = &t {
                self.inner
                    .adjust_upstream_modules(session, header, *end_of_stream, ctx)
                    .await?;
            }
            #[cfg(feature = "upstream_modules")]
            session.upstream_modules_filter_task(&mut t).await?;
            session.upstream_compression.response_filter(&mut t);
            // check error and abort
            // otherwise the error is surfaced via write_response_tasks()
            if !serve_from_cache
                .should_write_response(session.downstream_abandoned_during_cache_fill())
            {
                if let HttpTask::Failed(e) = t {
                    return Err(e);
                }
            }
            // streamscope: `ahead` is how the trailer arm writes a body it ended (see
            // `h2_response_filter`) before the trailer block that ended it.
            let task = self
                .h2_response_filter(
                    session,
                    t,
                    ctx,
                    serve_from_cache,
                    range_body_filter,
                    false,
                    &mut filtered_tasks,
                )
                .await?;
            if serve_from_cache.is_miss_header() {
                response_state.enable_cached_response();
            }
            if session.downstream_abandoned_during_cache_fill() {
                if serve_from_cache.abandoned_before_admission(&session.cache) {
                    return Err(downstream_closed_before_cache_admission());
                }
                continue;
            }
            filtered_tasks.push(task);
        }

        if !serve_from_cache.should_write_response(session.downstream_abandoned_during_cache_fill())
        {
            // TODO: need to derive response_done from filtered_tasks in case downstream failed already
            return Ok(None);
        }

        // streamscope sink mode: the downstream response was finished early
        // (`Session::finish_downstream_response_early`, END_STREAM already sent).
        // The tasks above already ran through all filters so the app keeps
        // accumulating the upstream body; write nothing further downstream.
        // Upstream failures still abort (checked before `is_end`, which is also
        // true for `Failed`); the response is done at upstream end-of-stream.
        if session.downstream_finished_early() {
            let mut response_done = false;
            for t in filtered_tasks {
                if let HttpTask::Failed(e) = t {
                    return Err(e);
                }
                response_done |= t.is_end();
            }
            return Ok(Some(response_done));
        }

        // streamscope RESPMOD: hold the response header until the body is inspected
        // (no-op unless a response_filter requested it). Must run just before the
        // write, so the body filter has already set any override header this batch.
        session.handle_held_response_header(&mut filtered_tasks);

        let response_done = session.write_response_tasks(filtered_tasks).await?;

        Ok(Some(response_done))
    }

    // returns whether server (downstream) session can be reused
    #[allow(clippy::too_many_arguments)]
    async fn bidirection_down_to_up(
        &self,
        session: &mut Session<DS>,
        client_body: &mut h2::SendStream<bytes::Bytes>,
        mut rx: mpsc::Receiver<HttpTask>,
        ctx: &mut <SV as ProxyHttp<DS>>::CTX,
        write_timeout: Option<Duration>,
        upstream_body_finished: bool,
        downstream_custom_message_writer: &mut Option<Box<dyn CustomMessageWrite>>,
        downstream_custom_message_reader: &mut Option<
            Box<dyn futures::Stream<Item = Result<Bytes>> + Unpin + Send + Sync + 'static>,
        >,
        pipe_state: Arc<AtomicU8>,
        progress: Option<&RequestBodyProgress>,
    ) -> Result<bool>
    where
        SV: ProxyHttp<DS> + Send + Sync,
        <SV as ProxyHttp<DS>>::CTX: Send + Sync,
    {
        // setup custom message forwarding, if downstream supports it
        let (
            mut downstream_custom_read,
            mut downstream_custom_write,
            downstream_custom_message_custom_forwarding,
            mut downstream_custom_message_inject_rx,
        ) = if downstream_custom_message_writer.is_some() {
            let (inject_tx, inject_rx) = mpsc::channel::<Bytes>(CUSTOM_MESSAGE_QUEUE_SIZE);
            let inject_rx =
                (!session.downstream_abandoned_during_cache_fill()).then_some(inject_rx);
            (true, true, Some(inject_tx), inject_rx)
        } else {
            (false, false, None, None)
        };

        if let Some(custom_forwarding) = downstream_custom_message_custom_forwarding {
            // Custom handles are owned by the caller so an early error here still
            // lets the caller restore them before retrying another upstream.
            self.inner
                .custom_forwarding(session, ctx, None, custom_forwarding)
                .await?;
        }

        let (request_body_finished, buffer) = session.upstream_body_source();
        let mut downstream_state = DownstreamStateMachine::for_proxy_attempt(
            request_body_finished,
            session.downstream_abandoned_during_cache_fill(),
        );

        // A body a filter already CONSUMED — a proxy that adapts a WHOLE request before
        // forwarding it, the ICAP REQMOD ordering `proxy_h1`'s pre-loop also serves. The
        // select loop never polls a downstream reader that is already finished, so the
        // filters get their one end-of-stream call here, and what they release is
        // written by the loop below, one flow-control grant at a time beside the
        // response — never in one write here, where a large release would hold the
        // response pipe, renew no read timeout and turn an early answer into an error.
        //
        // Not a body whose END_STREAM already went out (`upstream_body_finished`: on the
        // request HEADERS or on an empty DATA frame — DATA after it is a stream error),
        // nor one a previous attempt consumed and the retry buffer could not keep: that
        // body is lost, and ending the stream would forward it as complete and empty.
        // A body the client cut short is the consuming filter's to refuse — its read
        // returned the error — as on `proxy_h1`: what the filter releases is what goes.
        //
        // This reads `request_body_finished`, not `downstream_state.is_done()`: a downstream
        // abandoned during a cache fill is also "done" there with its body unfinished. An
        // early-buffered body is not "consumed" either: it is sent below.
        #[cfg(feature = "early_body_buffer")]
        let body_buffered = session.is_body_buffered();
        #[cfg(not(feature = "early_body_buffer"))]
        let body_buffered = false;
        let consumed = buffer.is_none()
            && !upstream_body_finished
            && request_body_finished
            && !body_buffered
            && !session.as_ref().retry_buffer_truncated();
        let mut release: Option<Bytes> = None;
        if consumed {
            let mut data = None;
            session
                .downstream_modules_ctx
                .request_body_filter(&mut data, true)
                .await?;
            self.inner
                .request_body_filter(session, &mut data, true, ctx)
                .await?;
            release = Some(data.unwrap_or_default());
        }
        // When the release must be done by, from its start. A total too large to add is no
        // deadline at all, as `tokio::time::timeout` treats one.
        let release_deadline = session
            .release_write_timeout()
            .and_then(|total| std::time::Instant::now().checked_add(total));

        // retry, send buffer if it exists
        #[cfg(not(feature = "early_body_buffer"))]
        let send_buffered = buffer.is_some();
        // The caller already ended an empty buffered body on HEADERS or empty DATA.
        #[cfg(feature = "early_body_buffer")]
        let send_buffered =
            !upstream_body_finished && (buffer.is_some() || session.is_body_buffered());
        if send_buffered {
            match self
                .send_body_to2(
                    session,
                    buffer,
                    request_body_finished,
                    client_body,
                    ctx,
                    write_timeout,
                    progress,
                )
                .await
            {
                Ok(_) => {}
                Err(H2BodySendError {
                    error: e,
                    upstream_write_failed: true,
                    ..
                }) if upstream_ended_stream(client_body) => {
                    // As in the loop below: the upstream may still answer, e.g. with an early
                    // response, so stop sending the body but keep handling the response.
                    self.log_upstream_body_write_error(session, ctx, client_body, &e);
                    downstream_state.to_stopped();
                }
                // E.g. the write timed out: the stream is still open and the upstream may be
                // waiting for the rest of the body, so fail the attempt as before.
                Err(H2BodySendError { error: e, .. }) => return Err(e),
            }
        }

        let mut response_state = ResponseStateMachine::new();

        // these two below can be wrapped into an internal ctx
        // use cache when upstream revalidates (or TODO: error)
        let mut serve_from_cache = ServeFromCache::new();
        let mut range_body_filter = proxy_cache::range_filter::RangeBodyFilter::new();

        let mut next_upstream_task: Option<HttpTask> = None;
        let mut fill_cancellation = CacheFillCancellationState::new();

        /* duplex mode
         * see the Same function for h1 for more comments
         */
        while !downstream_state.is_done()
            || !session.response_work_done(&response_state)
            || downstream_custom_read && !downstream_state.is_errored()
            || downstream_custom_write && !session.downstream_abandoned_during_cache_fill()
        {
            let downstream_abandoned = session.downstream_abandoned_during_cache_fill();
            if downstream_abandoned {
                downstream_custom_message_inject_rx = None;
            }
            fill_cancellation.start_watching(downstream_abandoned, &session.cache);
            // Use optional futures to allow using optional channels in select branches
            let custom_inject_rx_recv: OptionFuture<_> = downstream_custom_message_inject_rx
                .as_mut()
                .map(|rx| rx.recv())
                .into();
            let custom_reader_next: OptionFuture<_> = downstream_custom_message_reader
                .as_mut()
                .map(|reader| reader.next())
                .into();

            // partial read support, this check will also be false if cache is disabled.
            let support_cache_partial_read =
                session.cache.support_streaming_partial_write() == Some(true);
            let upgraded = session.was_upgraded();

            // Similar logic in h1 need to reserve capacity first to avoid deadlock
            // But we don't need to do the same because the h2 client_body pipe is unbounded (never block)
            tokio::select! {
                // NOTE: cannot avoid this copy since h2 owns the buf
                body = session.downstream_session.read_body_or_idle(downstream_state.is_done()), if downstream_state.can_poll() => {
                    debug!("downstream event");
                    let body = match body {
                        Ok(b) => b,
                        Err(e) => {
                            let wait_for_cache_fill = (!serve_from_cache.is_on() && support_cache_partial_read)
                                || serve_from_cache.is_miss();
                            // streamscope sink mode: the client already received its
                            // (synthetic, early-finished) response — a downstream
                            // RST_STREAM/cancel must not abort the upstream drain.
                            // Same continuation as the cache-fill branch.
                            let early_finished = session.downstream_finished_early();
                            if wait_for_cache_fill || early_finished {
                                // ignore downstream error so that upstream can continue to write cache
                                if downstream_read_error_means_client_left(&e) {
                                    self.abandon_downstream_for_cache_fill(
                                        &serve_from_cache,
                                        &mut downstream_state,
                                        &mut response_state,
                                        session,
                                        ctx,
                                    );
                                } else {
                                    // Any other read error, such as a timeout or a malformed
                                    // body, leaves the client connected.
                                    downstream_state.to_errored();
                                }
                                let log_ctx = if early_finished {
                                    ProxyWarnLogContext::DownstreamEarlyFinish
                                } else {
                                    ProxyWarnLogContext::DownstreamCache
                                };
                                if !self.inner.suppress_proxy_warn_log(
                                    session,
                                    ctx,
                                    &e,
                                    log_ctx,
                                ) {
                                    if early_finished {
                                        // Expected: the stream already ended with
                                        // END_STREAM; the client leaving is normal.
                                        debug!(
                                            "Downstream closed after early finish; draining upstream: {}, {}",
                                            e,
                                            self.inner.request_summary(session, ctx)
                                        );
                                    } else {
                                        warn!(
                                            "Downstream Error ignored during caching: {}, {}",
                                            e,
                                            self.inner.request_summary(session, ctx)
                                        );
                                    }
                                }
                                // This will not be treated as a final error, but we should signal to
                                // downstream session regardless
                                session.downstream_session.on_proxy_failure(e);
                                continue;
                           } else {
                                return Err(e.into_down());
                           }
                        }
                    };
                    let is_body_done = session.is_body_done();
                    match self.send_body_to2(session, body, is_body_done, client_body, ctx, write_timeout, progress).await {
                        Ok(request_done) =>  {
                            downstream_state.maybe_finished(request_done);
                        },
                        Err(H2BodySendError { error: e, downstream_closed, .. }) if e.esource == ErrorSource::Downstream => {
                            // Downstream reset/errored while the upstream write was blocked
                            // (e.g. on upstream flow control). Same policy as the read error
                            // handling above: ignore the downstream error if the upstream
                            // response is being admitted to cache, otherwise fail so the
                            // downstream stream handles are dropped promptly.
                            let wait_for_cache_fill = (!serve_from_cache.is_on() && support_cache_partial_read)
                                || serve_from_cache.is_miss();
                            if !wait_for_cache_fill {
                                return Err(e);
                            }
                            // ignore downstream error so that upstream can continue to write cache
                            if downstream_closed {
                                self.abandon_downstream_for_cache_fill(
                                    &serve_from_cache,
                                    &mut downstream_state,
                                    &mut response_state,
                                    session,
                                    ctx,
                                );
                            } else {
                                // A request body filter failed while the client is still connected.
                                downstream_state.to_errored();
                            }
                            if !self.inner.suppress_proxy_warn_log(
                                session,
                                ctx,
                                &e,
                                ProxyWarnLogContext::DownstreamCache,
                            ) {
                                warn!(
                                    "Downstream Error ignored during caching: {}, {}",
                                    e,
                                    self.inner.request_summary(session, ctx)
                                );
                            }
                            // This will not be treated as a final error, but we should signal to
                            // downstream session anyway.
                            session.downstream_session.on_proxy_failure(e);
                        },
                        Err(H2BodySendError { error: e, upstream_write_failed: true, .. }) => {
                            self.log_upstream_body_write_error(session, ctx, client_body, &e);
                            // Writing the body to the upstream failed, e.g. the upstream
                            // answered early and reset the request stream, or the write timed
                            // out. Stop polling the downstream body, but leave the downstream
                            // reusable: the response decides whether this attempt fails, and
                            // finishing a reusable session drains the unread body instead of
                            // closing on it, which would reset the client before it reads the
                            // response. This matches the HTTP/1 upstream path.
                            //
                            // The upload error is only logged here. If the response then fails,
                            // that error is what the attempt returns; the HTTP/1 path reports the
                            // upload error and keeps the response error as context instead.
                            //
                            // The client's custom-message stream is still read until it closes,
                            // as after a completed upload; the custom upstream path cancels it
                            // on an upload failure instead.
                            downstream_state.to_stopped();
                        }
                        Err(H2BodySendError { error: e, .. }) => {
                            // A request body filter failed without blaming the client, whatever
                            // source it set. The upstream did not stop the upload, so don't drain
                            // or reuse the downstream; stop polling its body.
                            warn!(
                                "h2 request body filter error: {e}, {}",
                                self.inner.request_summary(session, ctx)
                            );
                            downstream_state.to_errored();
                        }
                    };
                },

                // A consumed body's release: one flow-control grant per iteration, so the
                // response keeps flowing beside it and every grant the upstream accepted
                // renews the read timeout. A release whose total is spent fails the request
                // (`Session::set_release_write_timeout`; the stream is reset on the way
                // out). Any other failed write stops the release, and the response still
                // decides the attempt, as a failed body write does above. The downstream's
                // state is left as it is, not stopped: its body was read to its end before
                // the dial, so a finished downstream stays reusable with nothing to drain,
                // and is still watched for the client leaving.
                released = release_one_grant(client_body, &mut release, write_timeout, release_deadline), if release.is_some() => {
                    match released {
                        Ok(ended) => {
                            if let Some(progress) = progress {
                                progress.accepted();
                            }
                            if ended {
                                release = None;
                            }
                        }
                        Err(e) if e.etype() == &WriteTimedout
                            && release_deadline
                                .is_some_and(|deadline| std::time::Instant::now() >= deadline) =>
                        {
                            return Err(e.into_up());
                        }
                        Err(e) => {
                            let e = e.into_up();
                            self.log_upstream_body_write_error(session, ctx, client_body, &e);
                            release = None;
                            // Hand back what the release reserved, so the connection's
                            // window goes to streams still sending.
                            client_body.reserve_capacity(0);
                        }
                    }
                },

                // Handle buffered upstream task from previous iteration
                task = async { next_upstream_task.take() }, if next_upstream_task.is_some() => {
                    debug!("buffered upstream event: {:?}", task);
                    if let Some(t) = task {
                        let Some(response_done) = self.process_upstream_tasks_h2(
                            session,
                            ctx,
                            t,
                            &mut rx,
                            &mut serve_from_cache,
                            &mut range_body_filter,
                            &mut response_state,
                        ).await? else {
                            // nothing sent downstream e.g. serve_from_cache
                            continue;
                        };
                        if session.was_upgraded() {
                            return Error::e_explain(H2Error, "upgraded while proxying to h2 session");
                        }
                        response_state.maybe_set_upstream_delivery_done(response_done);
                    } else {
                        debug!("empty upstream event");
                        response_state.maybe_set_upstream_delivery_done(true);
                    }
                },

                task = fill_cancellation.recv_upstream(&mut rx), if session.should_poll_upstream_tasks(&response_state) && next_upstream_task.is_none() => {
                    let task = task?;
                    debug!("upstream event: {:?}", task);
                    if let Some(t) = task {
                        let Some(response_done) = self.process_upstream_tasks_h2(
                            session,
                            ctx,
                            t,
                            &mut rx,
                            &mut serve_from_cache,
                            &mut range_body_filter,
                            &mut response_state,
                        ).await? else {
                            // nothing sent downstream e.g. serve_from_cache
                            continue;
                        };
                        if session.was_upgraded() {
                            // it is very weird if the downstream session decides to upgrade
                            // since the client h2 session cannot, return an error on this case
                            return Error::e_explain(H2Error, "upgraded while proxying to h2 session");
                        }
                        response_state.maybe_set_upstream_delivery_done(response_done);
                    } else {
                        debug!("empty upstream event");
                        if session.downstream_abandoned_during_cache_fill() {
                            return Error::e_explain(
                                InternalError,
                                "upstream response task pipe closed before completion",
                            );
                        }
                        response_state.maybe_set_upstream_delivery_done(true);
                    }
                },

                task = serve_from_cache.next_http_task(&mut session.cache, &mut range_body_filter, upgraded),
                    if !response_state.cached_done()
                        && !downstream_state.is_errored()
                        && serve_from_cache.is_on()
                        && !session.has_pending_downstream_tasks() => { // backpressure: don't queue if pending writes

                    // streamscope: `ahead` carries a body the trailer arm ended, which
                    // goes out before the task that ended it. A cached response replays
                    // no trailers, so this stays empty — it is passed, not assumed empty.
                    let mut tasks = Vec::with_capacity(1);
                    let task = self.h2_response_filter(session, task?, ctx,
                        &mut serve_from_cache,
                        &mut range_body_filter, true, &mut tasks).await?;
                    debug!("serve_from_cache task {task:?}");
                    tasks.push(task);

                    if session.downstream_session.supports_proxy_task_api() {
                        for task in tasks {
                            session.send_downstream_proxy_task(task).await?;
                        }
                    } else {
                        match session.write_response_tasks(tasks).await {
                            Ok(b) => response_state.maybe_set_cache_done(b),
                            Err(e) => if serve_from_cache.is_miss() {
                                // give up writing to downstream but wait for upstream cache write to finish
                                response_state.maybe_set_cache_done(true);
                                self.abandon_downstream_for_cache_fill(
                                    &serve_from_cache,
                                    &mut downstream_state,
                                    &mut response_state,
                                    session,
                                    ctx,
                                );
                                if !self.inner.suppress_proxy_warn_log(
                                    session,
                                    ctx,
                                    &e,
                                    ProxyWarnLogContext::DownstreamCache,
                                ) {
                                    warn!(
                                        "Downstream Error ignored during caching: {}, {}",
                                        e,
                                        self.inner.request_summary(session, ctx)
                                    );
                                }
                                // This will not be treated as a final error, but we should signal to
                                // downstream session regardless
                                session.downstream_session.on_proxy_failure(e);
                                continue;
                            } else {
                                return Err(e);
                            }
                        }
                        // A storage error can disable cache between cached_done
                        // being set and here; see the same guard in proxy_h1.rs.
                        if response_state.cached_done() && session.cache.enabled() {
                            if let Err(e) = session.cache.finish_hit_handler().await {
                                warn!("Error during finish_hit_handler: {}", e);
                            }
                        }
                    }
                }

                // Write queued downstream proxy tasks while also polling for upstream tasks.
                // This allows cache writes to continue even when downstream is stalled.
                //
                // "Gate" branch: ready(()) resolves immediately, so the guard controls
                // whether we enter. This is not a busy-loop because every path through
                // the inner select either (a) drains all pending tasks via
                // write_downstream_proxy_tasks (making the guard false), (b) observes a
                // downstream write error (making downstream_state errored and the guard false),
                // (c) stores an upstream task in next_upstream_task (making the guard false), or
                // (d) blocks on real I/O inside the nested select.
                _ = std::future::ready(()),
                    if !downstream_state.is_errored()
                        && session.has_pending_downstream_tasks()
                        && next_upstream_task.is_none() => {
                    tokio::select! {
                        // Try to write downstream proxy tasks (cancel-safe)
                        write_result = session.write_downstream_proxy_tasks() => {
                            match write_result {
                                Ok(end) => {
                                    response_state.maybe_set_cache_done(end);
                                    // See disabled() guard comment above.
                                    // See enabled() guard comment above.
                                    if response_state.cached_done() && session.cache.enabled() {
                                        if let Err(e) = session.cache.finish_hit_handler().await {
                                            warn!("Error during finish_hit_handler: {}", e);
                                        }
                                    }
                                }
                                Err(e) => if serve_from_cache.is_miss() {
                                    // give up writing to downstream but wait for upstream cache write to finish
                                    response_state.maybe_set_cache_done(true);
                                    self.abandon_downstream_for_cache_fill(
                                        &serve_from_cache,
                                        &mut downstream_state,
                                        &mut response_state,
                                        session,
                                        ctx,
                                    );
                                    if !self.inner.suppress_proxy_warn_log(
                                        session,
                                        ctx,
                                        &e,
                                        ProxyWarnLogContext::DownstreamCache,
                                    ) {
                                        warn!(
                                            "Downstream write error ignored during caching: {}, {}",
                                            e,
                                            self.inner.request_summary(session, ctx)
                                        );
                                    }
                                    session.downstream_session.on_proxy_failure(e);
                                } else {
                                    return Err(e);
                                }
                            }
                        }

                        // Also poll for upstream tasks - if we get one, cancel the write and handle it.
                        upstream_task = rx.recv(), if !response_state.upstream_delivery_done() && serve_from_cache.is_on() && next_upstream_task.is_none() => {
                            if let Some(t) = upstream_task {
                                next_upstream_task = Some(t);
                                continue;
                            } else {
                                response_state.maybe_set_upstream_delivery_done(true);
                            }
                        }
                    }
                }
                data = custom_reader_next, if downstream_custom_read && !downstream_state.is_errored()  => {
                    let Some(data) = data.flatten() else {

                        downstream_custom_read = false;
                        continue;
                    };

                    let data = match data {
                        Ok(data) => data,
                        Err(err) =>  {
                            warn!("downstream_custom_message_reader got error: {err}");
                            downstream_custom_read = false;
                            continue;
                        },
                    };

                    self.inner
                        .downstream_custom_message_proxy_filter(session, data, ctx, true) // true, because it's the last hop for downstream proxying
                        .await?;
                },

                data = custom_inject_rx_recv,
                    if downstream_custom_write && !session.downstream_abandoned_during_cache_fill() => {
                    match data.flatten() {
                        Some(data) => {
                            if let Some(ref mut custom_writer) = downstream_custom_message_writer {
                                custom_writer.write_custom_message(data).await?
                            }
                        },
                        None => {
                            downstream_custom_write = false;
                            if let Some(ref mut custom_writer) = downstream_custom_message_writer {
                                custom_writer.finish_custom().await?;
                            }
                        },
                    }
                },

                else => {
                    break;
                }
            }
        }

        // streamscope sink mode: the early-finished synthetic response already
        // ended this h2 stream (END_STREAM); don't run the finish tail again.
        // Sibling streams on the connection are unaffected.
        let mut reuse_downstream =
            !downstream_state.is_errored() && !session.downstream_finished_early();
        if reuse_downstream {
            match session.as_mut().finish_body().await {
                Ok(_) => {
                    debug!("finished sending body to downstream");
                }
                Err(e) => {
                    error!("Error finish sending body to downstream: {}", e);
                    reuse_downstream = false;
                }
            }
        }
        // Signal the upstream half that the downstream half completed cleanly before
        // dropping rx, so a resulting task-pipe closure is treated as benign.
        pipe_state.store(PipeState::DownstreamComplete as u8, Ordering::Release);
        Ok(reuse_downstream)
    }

    /// streamscope: give [`ProxyHttp::response_body_filter`] its end-of-stream before an
    /// HTTP/2 response's trailer block, and carry back whatever it releases.
    ///
    /// An h2 response that ends in trailers carries END_STREAM on the trailer HEADERS
    /// frame, so [`check_response_end_or_error`](pingora_core::protocols::http::v2::client::Http2Session::check_response_end_or_error)
    /// answers `false` for every DATA frame and the upstream half emits no
    /// `HttpTask::Body(_, true)`. A filter that withholds a body and releases it at
    /// end-of-stream — a RESPMOD content scan — would never reach its release, so the
    /// response is delivered as a head with no bytes at all.
    ///
    /// A `Trailer` task is exactly the case where the end-of-stream is still owed: a body
    /// that ended with END_STREAM on a DATA frame has no trailers to read, so the upstream
    /// half sends `Trailer` only when no body task carried the end.
    ///
    /// The released bytes are returned as a task the caller writes AHEAD of the trailers,
    /// carrying `false` for the end — the trailer task that follows is the end of the
    /// response — so a gRPC `grpc-status` still reaches the client.
    ///
    /// Called from the `Trailer` arm of [`Self::h2_response_filter`], which is past the
    /// upstream filters and past the cache-admission return: a task the downstream half
    /// never sees must not reach the app's body filter either.
    async fn end_response_body_before_trailers(
        &self,
        session: &mut Session<DS>,
        ctx: &mut <SV as ProxyHttp<DS>>::CTX,
    ) -> Result<Option<HttpTask>>
    where
        SV: ProxyHttp<DS> + Send + Sync,
        <SV as ProxyHttp<DS>>::CTX: Send + Sync,
    {
        let mut body = None;
        if let Some(duration) = self
            .inner
            .response_body_filter(session, &mut body, true, ctx)
            .await?
        {
            trace!("delaying downstream response for {duration:?}");
            time::sleep(duration).await;
        }
        Ok(body.map(|b| HttpTask::Body(Some(b), false)))
    }

    // reason: the driver's per-task state, plus `ahead` — splitting it into a struct would
    // touch every caller of an upstream function for no behavioural gain.
    #[allow(clippy::too_many_arguments)]
    async fn h2_response_filter(
        &self,
        session: &mut Session<DS>,
        mut task: HttpTask,
        ctx: &mut <SV as ProxyHttp<DS>>::CTX,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut RangeBodyFilter,
        from_cache: bool, // are the task from cache already
        // streamscope: tasks to write BEFORE the filtered one. A trailer block ends a
        // body the filter had withheld, and those bytes precede it on the wire.
        ahead: &mut Vec<HttpTask>,
    ) -> Result<HttpTask>
    where
        SV: ProxyHttp<DS> + Send + Sync,
        <SV as ProxyHttp<DS>>::CTX: Send + Sync,
    {
        if !from_cache {
            if let Some(duration) = self.upstream_filter(session, &mut task, ctx).await? {
                trace!("delaying upstream response for {duration:?}");
                wait_for_upstream_delay(
                    &session.cache,
                    session.downstream_abandoned_during_cache_fill(),
                    duration,
                )
                .await;
            }

            // cache the original response before any downstream transformation
            // requests that bypassed cache still need to run filters to see if the response has become cacheable
            if session.cache.enabled() || session.cache.bypassing() {
                if let Err(e) = self
                    .cache_http_task(session, &task, ctx, serve_from_cache)
                    .await
                {
                    let reason = session.cache_failure_reason(&e, NoCacheReason::StorageError);
                    session.cache.disable(reason);
                    if serve_from_cache.cache_write_failure_is_fatal(
                        session.downstream_abandoned_during_cache_fill(),
                    ) {
                        // if the response stream cache body during miss but write fails, it has to
                        // give up the entire request
                        return Err(e);
                    } else {
                        // otherwise, continue processing the response
                        warn!(
                            "Fail to cache response: {}, {}",
                            e,
                            self.inner.request_summary(session, ctx)
                        );
                    }
                }
            }
            // skip the downstream filtering if these tasks are just for cache admission
            if !serve_from_cache
                .should_write_response(session.downstream_abandoned_during_cache_fill())
            {
                return Ok(task);
            }
        } // else: cached/local response, no need to trigger upstream filters and caching

        // normally max file size is tracked in cache_http_task filters (when cache enabled),
        // we will track it in these filters before sending to downstream on specific conditions
        // when cache is disabled
        let track_max_cache_size = matches!(
            session.cache.phase(),
            CachePhase::Disabled(NoCacheReason::PredictedResponseTooLarge)
        );

        let res = match task {
            HttpTask::Header(mut header, eos) => {
                /* Downstream revalidation, only needed when cache is on because otherwise origin
                 * will handle it */
                if session.upstream_headers_mutated_for_cache() {
                    self.downstream_response_conditional_filter(
                        serve_from_cache,
                        session,
                        &mut header,
                        ctx,
                    );
                    if !session.ignore_downstream_range {
                        let range_type = self.inner.range_header_filter(session, &mut header, ctx);
                        range_body_filter.set(range_type);
                    }
                }

                self.inner
                    .response_filter(session, &mut header, ctx)
                    .await?;
                /* Downgrade the version so that write_response_header won't panic */
                header.set_version(Version::HTTP_11);

                // these status codes / method cannot have body, so no need to add chunked encoding
                let no_body = session.req_header().method == "HEAD"
                    || matches!(header.status.as_u16(), 204 | 304);

                /* Add chunked header to tell downstream to use chunked encoding
                 * during the absent of content-length in h2 */
                if !no_body
                    && !header.status.is_informational()
                    && header.headers.get(http::header::CONTENT_LENGTH).is_none()
                {
                    header.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
                }
                Ok(HttpTask::Header(header, eos))
            }
            HttpTask::Body(data, eos) => {
                if track_max_cache_size {
                    session
                        .cache
                        .track_body_bytes_for_max_file_size(data.as_ref().map_or(0, |d| d.len()));
                }

                let mut data = range_body_filter.filter_body(data);
                if let Some(duration) = self
                    .inner
                    .response_body_filter(session, &mut data, eos, ctx)
                    .await?
                {
                    trace!("delaying downstream response for {duration:?}");
                    time::sleep(duration).await;
                }
                Ok(HttpTask::Body(data, eos))
            }
            HttpTask::UpgradedBody(..) => {
                // An h2 session should not be able to send an h2 upgraded response body,
                // and logically that is impossible unless there is a bug in the client v2 session
                panic!("Unexpected UpgradedBody task while proxy h2");
            }
            HttpTask::Trailer(mut trailers) => {
                // streamscope: this block is the response's end-of-stream, and the body
                // filter was never given one (see `end_response_body_before_trailers`).
                if let Some(released) = self.end_response_body_before_trailers(session, ctx).await?
                {
                    ahead.push(released);
                }
                let trailer_buffer = match trailers.as_mut() {
                    Some(trailers) => {
                        debug!("Parsing response trailers..");
                        match self
                            .inner
                            .response_trailer_filter(session, trailers, ctx)
                            .await
                        {
                            Ok(buf) => buf,
                            Err(e) => {
                                error!(
                                    "Encountered error while filtering upstream trailers {:?}",
                                    e
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                };
                // if we have a trailer buffer write it to the downstream response body
                if let Some(buffer) = trailer_buffer {
                    // write_body will not write additional bytes after reaching the content-length
                    // for gRPC H2 -> H1 this is not a problem but may be a problem for non gRPC code
                    // https://http2.github.io/http2-spec/#malformed
                    Ok(HttpTask::Body(Some(buffer), true))
                } else {
                    Ok(HttpTask::Trailer(trailers))
                }
            }
            HttpTask::Done => Ok(task),
            HttpTask::Failed(_) => Ok(task), // Do nothing just pass the error down
        };
        // On end, check if the response (based on file size) can be considered cacheable again
        if let Ok(task) = res.as_ref() {
            if track_max_cache_size
                && task.is_end()
                && !matches!(task, HttpTask::Failed(_))
                && !session.cache.exceeded_max_file_size()
            {
                session.cache.response_became_cacheable();
            }
        }
        res
    }

    /// Logs a failed write of the request body to the upstream. An upstream that stopped the
    /// upload with `RST_STREAM(NO_ERROR)` answered early, which HTTP/2 allows (RFC 9113 section
    /// 8.1), so that is only logged at debug level.
    fn log_upstream_body_write_error(
        &self,
        session: &Session<DS>,
        ctx: &<SV as ProxyHttp<DS>>::CTX,
        client_body: &mut h2::SendStream<Bytes>,
        e: &Error,
    ) where
        SV: ProxyHttp<DS> + Send + Sync,
    {
        if upstream_stopped_upload_early(client_body) {
            debug!(
                "Upstream h2 stopped the request body early: {e}, {}",
                self.inner.request_summary(session, ctx)
            );
        } else {
            warn!(
                "Upstream h2 body send error: {e}, {}",
                self.inner.request_summary(session, ctx)
            );
        }
    }

    /// Filter one request body chunk and write it upstream, recording on `progress` a
    /// chunk the upstream accepted.
    #[allow(clippy::too_many_arguments)]
    async fn send_body_to2(
        &self,
        session: &mut Session<DS>,
        mut data: Option<Bytes>,
        end_of_body: bool,
        client_body: &mut h2::SendStream<bytes::Bytes>,
        ctx: &mut <SV as ProxyHttp<DS>>::CTX,
        write_timeout: Option<Duration>,
        progress: Option<&RequestBodyProgress>,
    ) -> std::result::Result<bool, H2BodySendError>
    where
        SV: ProxyHttp<DS> + Send + Sync,
        <SV as ProxyHttp<DS>>::CTX: Send + Sync,
    {
        session
            .downstream_modules_ctx
            .request_body_filter(&mut data, end_of_body)
            .await?;

        self.inner
            .request_body_filter(session, &mut data, end_of_body, ctx)
            .await?;

        /* it is normal to get 0 bytes because of multi-chunk parsing or request_body_filter.
         * Although there is no harm writing empty byte to h2, unlike h1, we ignore it
         * for consistency */
        if !end_of_body && data.as_ref().is_some_and(|d| d.is_empty()) {
            return Ok(false);
        }

        let (data, end) = match data {
            Some(data) => {
                debug!("Write {} bytes body to h2 upstream", data.len());
                (data, end_of_body)
            }
            None => {
                debug!("Read downstream body done");
                /* send a standalone END_STREAM flag */
                (Bytes::new(), true)
            }
        };

        /* For H2 downstreams, race the upstream write against downstream stream
         * closure. A write blocked on upstream flow control would otherwise keep the
         * downstream stream handles referenced while a downstream RST_STREAM goes
         * unobserved, pinning the downstream connection window credit until the
         * write completes. */
        // An early-buffered body is sent whole before the loop and cannot resume if cut short, so
        // while a partial-write fill could outlive the client, leave its closure to the loop's
        // cache-fill policy. Decided after the body filters, which may disable caching.
        #[cfg(feature = "early_body_buffer")]
        let skip_close_watch = session.is_body_buffered()
            && session.cache.support_streaming_partial_write() == Some(true);
        let stream_close = session.downstream_session.watch_h2_stream_close();
        #[cfg(feature = "early_body_buffer")]
        let stream_close = stream_close.filter(|_| !skip_close_watch);
        if let Some(stream_close) = stream_close {
            tokio::select! {
                biased;
                res = write_body(client_body, data, end, write_timeout) => {
                    res.map_err(H2BodySendError::upstream_write)?;
                }
                close_result = stream_close => {
                    return match close_result {
                        Ok(reason) => Error::e_explain(
                            H2Error,
                            format!("downstream H2 stream closed (reason: {reason}) while writing body to upstream"),
                        ),
                        Err(e) => Err(e),
                    }
                    .map_err(|e| H2BodySendError {
                        error: e.into_down(),
                        downstream_closed: true,
                        upstream_write_failed: false,
                    });
                }
            }
        } else {
            write_body(client_body, data, end, write_timeout)
                .await
                .map_err(H2BodySendError::upstream_write)?;
        }
        if let Some(progress) = progress {
            progress.accepted();
        }

        Ok(end_of_body)
    }
}

/// Whether the upstream ended the request stream, e.g. it reset the stream after answering
/// early, or the connection refused or lost it. A write that timed out leaves the stream open.
fn upstream_ended_stream(client_body: &mut h2::SendStream<Bytes>) -> bool {
    std::future::poll_fn(|cx| client_body.poll_reset(cx))
        .now_or_never()
        .is_some()
}

/// Whether the upstream reset the request stream with `NO_ERROR`, i.e. stopped the upload after
/// answering early.
fn upstream_stopped_upload_early(client_body: &mut h2::SendStream<Bytes>) -> bool {
    matches!(
        std::future::poll_fn(|cx| client_body.poll_reset(cx)).now_or_never(),
        Some(Ok(h2::Reason::NO_ERROR))
    )
}

/// Write one flow-control grant of a released request body, ending the stream with its
/// last byte — or, for a release that is empty, a standalone END_STREAM. Returns whether
/// the stream was ended. Pends forever on no release, so a select branch can hold it
/// disabled.
///
/// Each wait for a grant is bounded by `write_timeout`, as [`write_body`]'s is, and the
/// release as a whole by `deadline`, the wall-clock end of the session's
/// [`release_write_timeout`](Session::set_release_write_timeout). Wall-clock on purpose:
/// time the duplex loop spends on the response counts too, or an upstream that answers
/// early to a client reading slowly could keep the release pending for as long as that
/// client takes.
///
/// Cancel-safe: the only await is the grant, and a grant not yet spent stays assigned to
/// the stream for the next call.
async fn release_one_grant(
    writer: &mut h2::SendStream<Bytes>,
    release: &mut Option<Bytes>,
    write_timeout: Option<Duration>,
    deadline: Option<std::time::Instant>,
) -> Result<bool> {
    let Some(remaining) = release.as_mut() else {
        return std::future::pending().await;
    };
    if remaining.is_empty() {
        writer
            .send_data(Bytes::new(), true)
            .or_err(WriteError, "while ending h2 request body")?;
        return Ok(true);
    }
    writer.reserve_capacity(remaining.len());
    let grant = async {
        match std::future::poll_fn(|cx| writer.poll_capacity(cx)).await {
            None => Error::e_explain(H2Error, "cannot reserve capacity"),
            Some(ready) => ready.or_err(H2Error, "while waiting for capacity"),
        }
    };
    let left =
        deadline.map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()));
    let granted = match (write_timeout, left) {
        (None, None) => grant.await?,
        (write_timeout, left) => {
            // The tighter of the two; tokio's timeout polls the grant first, so a grant
            // already waiting is taken even from a budget spent to the last instant.
            let limit = write_timeout
                .into_iter()
                .chain(left)
                .min()
                .unwrap_or_default();
            match tokio::time::timeout(limit, grant).await {
                Ok(granted) => granted?,
                Err(_) if left == Some(limit) => Error::e_explain(
                    WriteTimedout,
                    "while releasing h2 request body: its total release timeout is spent",
                )?,
                Err(_) => Error::e_explain(
                    WriteTimedout,
                    format!("while writing h2 request body, timeout: {limit:?}"),
                )?,
            }
        }
    };
    let chunk = remaining.split_to(granted.min(remaining.len()));
    let ended = remaining.is_empty();
    writer
        .send_data(chunk, ended)
        .or_err(WriteError, "while writing h2 request body")?;
    Ok(ended)
}

/// When the upstream last accepted a request body chunk, so that an upstream read timeout
/// bounds a silence rather than the time the request takes to send.
///
/// The h2 response is read concurrently with the request body, so a read timeout armed
/// per read would cut every upload that takes longer than it to send, whatever its rate —
/// the head read of an origin that answers after the body, and the body or trailer read of
/// one that answered early. The h1 path re-arms its reads the same way: its duplex
/// `select!` rebuilds the response read after every request chunk it writes.
///
/// Only a chunk the upstream ACCEPTED renews it: a chunk the request body filter
/// swallowed, a write still blocked on flow control and a write that failed do not. So an
/// origin that stops reading the body is cut by whichever of the read and write timeouts
/// ends first, and a client that stops sending is cut by the read timeout, counted from
/// its last chunk. Like the h1 path, and like nginx's `proxy_read_timeout`, it bounds a
/// silence and not a total: a body that keeps trickling keeps renewing it.
pub(crate) struct RequestBodyProgress {
    start: std::time::Instant,
    /// Nanoseconds after `start` of the last accepted chunk; `0` before the first.
    last: AtomicU64,
}

impl RequestBodyProgress {
    pub(crate) fn new() -> Self {
        Self {
            start: std::time::Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    pub(crate) fn accepted(&self) {
        let at = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last.store(at, Ordering::Relaxed);
    }

    /// How long since the last accepted chunk, or since this request's reads began.
    fn idle(&self) -> Duration {
        let last = Duration::from_nanos(self.last.load(Ordering::Relaxed));
        self.start.elapsed().saturating_sub(last)
    }
}

/// Restores the session's own read timeout however a renewed read ends — a cancelled
/// read (the other half of the duplex failed) included.
struct ReadTimeoutRestore<'a> {
    client: &'a mut Http2Session,
    read_timeout: Duration,
}

impl Drop for ReadTimeoutRestore<'_> {
    fn drop(&mut self) {
        self.client.read_timeout = Some(self.read_timeout);
    }
}

/// Run one upstream read under the session's read timeout counted from the later of the
/// read's start and the last request body chunk the upstream accepted. The h2 client's
/// reads (head, body, trailers) resume after a timeout without losing what is pending, so
/// a timeout the body has since renewed re-arms the read for what remains of it. Without a
/// `progress` (no request body, or no read timeout) it is the plain read.
async fn read_renewed<T>(
    client: &mut Http2Session,
    progress: Option<&RequestBodyProgress>,
    mut read: impl AsyncFnMut(&mut Http2Session) -> Result<T>,
) -> Result<T> {
    let (Some(progress), Some(read_timeout)) = (progress, client.read_timeout) else {
        return read(client).await;
    };
    let restore = ReadTimeoutRestore {
        client,
        read_timeout,
    };
    loop {
        match read(restore.client).await {
            Err(e) if matches!(e.etype, ReadTimedout) => {
                let idle = progress.idle();
                if idle >= read_timeout {
                    return Err(e);
                }
                restore.client.read_timeout = Some(read_timeout - idle);
            }
            other => return other,
        }
    }
}

/* Read response header, body and trailer from h2 upstream and send them to tx */
pub(crate) async fn pipe_up_to_down_response(
    client: &mut Http2Session,
    tx: mpsc::Sender<HttpTask>,
    pipe_state: Arc<AtomicU8>,
    progress: Option<&RequestBodyProgress>,
) -> Result<()> {
    read_renewed(client, progress, async |c: &mut Http2Session| {
        c.read_response_header().await
    })
    .await
    .map_err(|e| e.into_up())?; // should we send the error as an HttpTask?

    let resp_header = Box::new(client.response_header().expect("just read").clone());

    match client.check_response_end_or_error() {
        Ok(eos) => {
            // XXX: the h2 crate won't check for content-length underflow
            // if a header frame with END_STREAM is sent without data frames
            // As stated by RFC, "204 or 304 responses contain no content,
            // as does the response to a HEAD request"
            // https://datatracker.ietf.org/doc/html/rfc9113#section-8.1.1
            let req_header = client.request_header().expect("must have sent req");
            if eos
                && req_header.method != Method::HEAD
                && resp_header.status != StatusCode::NO_CONTENT
                && resp_header.status != StatusCode::NOT_MODIFIED
                // RFC technically allows for leading zeroes
                // https://datatracker.ietf.org/doc/html/rfc9110#name-content-length
                && resp_header
                    .headers
                    .get(CONTENT_LENGTH)
                    .is_some_and(|cl| cl.as_bytes().iter().any(|b| *b != b'0'))
            {
                let _ = tx
                    .send(HttpTask::Failed(
                        Error::explain(H2Error, "non-zero content-length on EOS headers frame")
                            .into_up(),
                    ))
                    .await;
                return Ok(());
            }
            tx.send(HttpTask::Header(resp_header, eos))
                .await
                .or_err(InternalError, "sending h2 headers to pipe")?;
        }
        Err(e) => {
            // If upstream errored, then push error to downstream and then quit
            // Don't care if send fails (which means downstream already gone)
            // we were still able to retrieve the headers, so try sending
            let _ = tx.send(HttpTask::Header(resp_header, false)).await;
            let _ = tx.send(HttpTask::Failed(e.into_up())).await;
            return Ok(());
        }
    }

    // Read body from H2 upstream, racing each read against tx.closed().
    //
    // When proxying an H2 upstream response with Content-Length to an H1 downstream,
    // bidirection_down_to_up() may determine the response is complete (all Content-Length
    // bytes written) and exit before the H2 stream signals END_STREAM. This drops the
    // receiving end (rx) of the channel. Without this race, read_response_body() would
    // block until the H2 stream eventually ends (e.g. via trailers or read_timeout),
    // while the downstream side (which could be H1) is in theory already done.
    loop {
        let chunk = tokio::select! {
            biased;
            body = read_renewed(client, progress, async |c: &mut Http2Session| c.read_response_body().await) => {
                body.map_err(|e| e.into_up()).transpose()
            }
            _ = tx.closed() => None,
        };
        let Some(chunk) = chunk else {
            break;
        };
        let data = match chunk {
            Ok(d) => d,
            Err(e) => {
                // Push the error to downstream and then quit
                let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                // Downstream should consume all remaining data and handle the error
                return Ok(());
            }
        };
        match client.check_response_end_or_error() {
            Ok(eos) => {
                let empty = data.is_empty();
                if empty && !eos {
                    /* it is normal to get 0 bytes because of multi-chunk
                     * don't write 0 bytes to downstream since it will be
                     * misread as the terminating chunk */
                    continue;
                }
                // A send failure is benign only when the downstream half signaled it
                // completed (e.g. an H1 downstream finished by Content-Length before the
                // H2 stream signaled end-of-stream): stop reading the upstream stream.
                // Otherwise the closure is unexpected, so surface the original error.
                let send_result = tx.send(HttpTask::Body(Some(data), eos)).await;
                if send_result.is_err()
                    && PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire))
                {
                    return Ok(());
                }
                send_result.or_err(InternalError, "sending h2 body to pipe")?;
            }
            Err(e) => {
                // Similar to above, push the error to downstream and then quit
                let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                return Ok(());
            }
        }
    }

    // If the channel is already closed, the downstream half is finished. This
    // skips trailers/done, but the downstream half has already finished so there
    // is nothing more to send. Benign only if the downstream half signaled
    // completion; otherwise the closure is unexpected, so surface it.
    if tx.is_closed() {
        if PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire)) {
            return Ok(());
        }
        return Error::e_explain(
            InternalError,
            "h2 task pipe closed unexpectedly before trailers",
        );
    }

    // attempt to get trailers, racing against channel close
    let trailers = tokio::select! {
        biased;
        t = read_renewed(client, progress, async |c: &mut Http2Session| c.read_trailers().await) => {
            match t {
                Ok(t) => t,
                Err(e) => {
                    let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                    return Ok(());
                }
            }
        }
        _ = tx.closed() => {
            // Benign only if the downstream half signaled completion; otherwise
            // the closure is unexpected, so surface it.
            if PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire)) {
                return Ok(());
            }
            return Error::e_explain(InternalError, "h2 task pipe closed unexpectedly while reading trailers");
        }
    };

    let trailers = trailers.map(Box::new);

    if trailers.is_some() {
        // Benign only if the downstream signaled completion, same as the body sends above.
        let send_result = tx.send(HttpTask::Trailer(trailers)).await;
        if send_result.is_err()
            && PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire))
        {
            return Ok(());
        }
        send_result.or_err(InternalError, "sending h2 trailer to pipe")?;
    }

    let send_result = tx.send(HttpTask::Done).await;
    if send_result.is_err() && PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire))
    {
        debug!("h2 to h1 channel closed!");
        return Ok(());
    }
    send_result.or_err(InternalError, "sending h2 done to pipe")?;

    Ok(())
}

#[test]
fn test_update_h2_scheme_authority() {
    fn update(header: &mut RequestHeader, raw_host: &[u8], tls: bool) -> Result<()> {
        let path_and_query = h2_path_and_query(header)?;
        update_h2_scheme_authority(header, raw_host, tls, path_and_query)
    }

    let parts = http::request::Builder::new()
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let mut header = RequestHeader::from(parts);
    update(&mut header, b"example.com", true).unwrap();
    assert_eq!("example.com", header.uri.authority().unwrap());
    let err = update(&mut header, b"user@example.com", true).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    update(&mut header, b"example.com:456", true).unwrap();
    assert_eq!("example.com:456", header.uri.authority().unwrap());
    update(&mut header, b"example.com:", true).unwrap();
    assert_eq!("example.com:", header.uri.authority().unwrap());
    let err = update(&mut header, b"example.com:123:345", true).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    update(&mut header, b"[::1]", true).unwrap();
    assert_eq!("[::1]", header.uri.authority().unwrap());

    // verify scheme
    update(&mut header, b"example.com", true).unwrap();
    assert_eq!("https://example.com", header.uri);
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!("http://example.com", header.uri);

    // H1 absolute-form is decomposed into H2 pseudo-header components.
    let mut header = RequestHeader::build("GET", b"http://example.com/path?q=1", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(header.uri.path_and_query().unwrap().as_str(), "/path?q=1");

    let mut header = RequestHeader::build(
        "GET",
        b"http://example.com/caf%C3%A9?q=r%C3%A9sum%C3%A9",
        None,
    )
    .unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(
        header.uri.path_and_query().unwrap().as_str(),
        "/caf%C3%A9?q=r%C3%A9sum%C3%A9"
    );

    let mut header = RequestHeader::build("GET", b"http://example.com?only=query", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(
        header.uri.path_and_query().unwrap().as_str(),
        "/?only=query"
    );

    let mut header = RequestHeader::build("GET", b"http://example.com", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(header.uri.path_and_query().unwrap().as_str(), "/");

    // Origin-form remains unchanged.
    let mut header = RequestHeader::build("GET", b"/path?q=1", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(header.uri.path_and_query().unwrap().as_str(), "/path?q=1");

    let mut header = RequestHeader::build("GET", b"http:/\\/\\other.example/admin", None).unwrap();
    let err = update(&mut header, b"example.com", false).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    assert_eq!(
        err.context.as_ref().map(|context| context.as_str()),
        Some("ambiguous HTTP absolute-form request target")
    );

    let raw_target = b"http://example.com/\xff";
    let mut header = RequestHeader::build("GET", raw_target, None).unwrap();
    let err = update(&mut header, b"example.com", false).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    assert_eq!(
        err.context.as_ref().map(|context| context.as_str()),
        Some("non-UTF-8 request target cannot be forwarded over HTTP/2")
    );
    assert_eq!(header.raw_path(), raw_target);
}

#[test]
fn test_h2_path_is_rooted_for_targets_with_no_authority() {
    // Targets with no absolute-form authority carry no absolute path, so :path is rooted
    // rather than forwarding bytes that are invalid there (RFC 9113 section 8.3.1).
    // Forwarding them would also concatenate against the authority, rendering as
    // "http://example.comfoo/bar".
    for target in [&b"foo/bar"[..], b"myproto:opaque", b"foo?q=1"] {
        let mut header = RequestHeader::build("GET", target, None).unwrap();
        let label = String::from_utf8_lossy(target);
        // The H1 wire serializes these bytes; only the H2 rewrite below discards them.
        assert_eq!(target, header.raw_path(), "{label}");

        let path_and_query = h2_path_and_query(&header).unwrap();
        assert_eq!("/", path_and_query.as_str(), "{label}");

        update_h2_scheme_authority(&mut header, b"example.com", false, path_and_query).unwrap();
        assert_eq!("http://example.com/", header.uri.to_string(), "{label}");
        assert_eq!(
            Some("example.com"),
            header.uri.authority().map(|authority| authority.as_str()),
            "{label}"
        );
    }
}

#[cfg(all(test, feature = "early_body_buffer"))]
mod replay_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        cache_miss_session, cache_miss_session_on, drive_custom_sender_while_client_leaves,
        AbandonmentSignalProxy, AbandonmentTiming, CustomSenderOutcome, CustomWriteCalls,
        HeldCustomSenderProxy, RecordingCustomWriter, CANCELLATION_WATCHED_STORAGE,
        WRITER_DEMAND_CACHE,
    };
    use pingora_cache::fill_cancellation::ERR_CACHE_FILL_CANCELLED;
    use pingora_cache::{CacheKey, NoCacheReason};
    use pingora_core::protocols::http::v2::server::{
        self as h2_server, H2Accept, HttpSession as SessionV2,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const REJECTED: NoCacheReason = NoCacheReason::Custom("rejected request body");

    /// Fails `request_body_filter` with a downstream error, after disabling the cache if
    /// `disables_cache` is set.
    #[derive(Default)]
    struct FailingBodyFilter {
        disables_cache: bool,
        body_filtered: Arc<tokio::sync::Notify>,
        abandonment_calls: Arc<AtomicUsize>,
        downstream_cache_warnings: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ProxyHttp for FailingBodyFilter {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the transport loop directly")
        }

        async fn request_body_filter(
            &self,
            session: &mut Session,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
            _ctx: &mut Self::CTX,
        ) -> Result<()> {
            if self.disables_cache {
                session.cache.disable(REJECTED);
            }
            self.body_filtered.notify_one();
            Error::e_explain(InternalError, "rejected request body").map_err(|e| e.into_down())
        }

        fn downstream_abandoned_during_cache_fill(&self, session: &Session, _ctx: &mut ()) {
            self.abandonment_calls.fetch_add(1, Ordering::Relaxed);
            // As an application whose storage tracks writer demand does.
            session.cache.release_miss_writer_demand();
        }

        fn suppress_proxy_warn_log(
            &self,
            _session: &Session,
            _ctx: &(),
            _error: &Error,
            context: ProxyWarnLogContext,
        ) -> bool {
            if context == ProxyWarnLogContext::DownstreamCache {
                self.downstream_cache_warnings
                    .fetch_add(1, Ordering::Relaxed);
            }
            false
        }
    }

    /// What [`run_failing_body_filter`] saw.
    struct BodyFilterOutcome {
        result: Result<bool>,
        abandonment_calls: usize,
        released_writers: usize,
        /// How many downstream errors the loop ignored so that the cache fill could continue.
        downstream_cache_warnings: usize,
        cache_phase: CachePhase,
        /// The bytes the client received.
        response: Vec<u8>,
    }

    /// Proxies a POST to an HTTP/2 upstream whose `request_body_filter` fails with a downstream
    /// error (see [`FailingBodyFilter`]). With `cache_miss` the request is a cache miss;
    /// otherwise its cache was never enabled. The upstream answers 200 only after that filter ran.
    async fn run_failing_body_filter(
        path: &str,
        handles_abandonment: bool,
        disables_cache: bool,
        cache_miss: bool,
    ) -> BodyFilterOutcome {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client
            .write_all(
                format!(
                    "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session.set_handles_downstream_abandonment(handles_abandonment);
        session.read_request().await.unwrap();
        if cache_miss {
            session
                .cache
                .enable(&*WRITER_DEMAND_CACHE, None, None, None, None);
            session.cache.set_cache_key(CacheKey::new(path, ""));
            session.cache.cache_miss();
        }

        let inner = FailingBodyFilter {
            disables_cache,
            ..Default::default()
        };
        let body_filtered = Arc::clone(&inner.body_filtered);
        let abandonment_calls = Arc::clone(&inner.abandonment_calls);
        let downstream_cache_warnings = Arc::clone(&inner.downstream_cache_warnings);
        let proxy = HttpProxy::new(inner, Arc::new(ServerConf::default()));
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
        let (mut h2_client, _connection) = h2::client::handshake(client_io).await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://example.com{path}"))
            .body(())
            .unwrap();
        let (_response, mut request_body) = h2_client.send_request(request, false).unwrap();
        let mut custom_writer = None;
        let mut custom_reader = None;
        let mut ctx = ();

        let proxy_loop = proxy.bidirection_down_to_up(
            &mut session,
            &mut request_body,
            response_rx,
            &mut ctx,
            None,
            false,
            &mut custom_writer,
            &mut custom_reader,
            Arc::new(AtomicU8::new(PipeState::Active as u8)),
            None,
        );
        let upstream = async move {
            body_filtered.notified().await;
            let header = ResponseHeader::build(200, None).unwrap();
            // A loop that has already ended dropped its receiver; its result says why.
            let tasks = [
                HttpTask::Header(Box::new(header), false),
                HttpTask::Body(Some(Bytes::from_static(b"ok")), true),
                HttpTask::Done,
            ];
            for task in tasks {
                if response_tx.send(task).await.is_err() {
                    break;
                }
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(proxy_loop, upstream)
        })
        .await
        .expect("H2 transport loop did not finish");
        let cache_phase = session.cache.phase();
        drop(session);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        BodyFilterOutcome {
            result,
            abandonment_calls: abandonment_calls.load(Ordering::Relaxed),
            released_writers: WRITER_DEMAND_CACHE.released_writers(path),
            downstream_cache_warnings: downstream_cache_warnings.load(Ordering::Relaxed),
            cache_phase,
            response,
        }
    }

    // The downstream error is ignored as the cache fill it was sampled for could still write the
    // cache, even though the filter has since disabled that cache, and the response is still
    // relayed. The opted-in run's client is still connected, and a fill whose cache is disabled
    // cannot be abandoned, so it ends the same way as the opted-out run.
    #[tokio::test]
    async fn body_filter_downstream_error_after_disabling_cache_is_ignored() {
        for (path, handles_abandonment) in [
            ("/h2-body-filter-fails-opted-in", true),
            ("/h2-body-filter-fails-opted-out", false),
        ] {
            let outcome = run_failing_body_filter(path, handles_abandonment, true, true).await;
            assert!(!outcome
                .result
                .expect("the ignored downstream error failed the request"));
            assert_eq!(outcome.abandonment_calls, 0);
            assert_eq!(outcome.released_writers, 0);
            assert_eq!(outcome.downstream_cache_warnings, 1);
            assert_eq!(outcome.cache_phase, CachePhase::Disabled(REJECTED));
            assert_client_received_ok(&outcome.response);
        }
    }

    /// Asserts that the client received the upstream's 200 response with its chunked `ok` body.
    fn assert_client_received_ok(response: &[u8]) {
        let response = std::str::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response:?}");
        assert!(
            response.ends_with("\r\n\r\n2\r\nok\r\n0\r\n\r\n"),
            "{response:?}"
        );
    }

    // A downstream error from `request_body_filter` is ignored for the cache fill, and the
    // uncacheable response still reaches the client. The opted-in run's client is still
    // connected, so it is not abandoned and receives the same response as the opted-out run.
    #[tokio::test]
    async fn body_filter_downstream_error_still_delivers_response() {
        for (path, handles_abandonment) in [
            ("/h2-body-filter-error-opted-in", true),
            ("/h2-body-filter-error-opted-out", false),
        ] {
            let outcome = run_failing_body_filter(path, handles_abandonment, false, true).await;
            assert!(!outcome
                .result
                .expect("the ignored downstream error failed the request"));
            assert_eq!(outcome.abandonment_calls, 0);
            assert_client_received_ok(&outcome.response);
        }
    }

    // Without a cache miss to protect, the same filter failure ends the loop with the filter's
    // downstream error before any response reaches the client.
    #[tokio::test]
    async fn body_filter_downstream_error_without_cache_fails_request() {
        let outcome =
            run_failing_body_filter("/h2-body-filter-fails-no-cache", false, true, false).await;
        let error = outcome
            .result
            .expect_err("the filter error should end the loop");
        assert_eq!(error.etype, InternalError);
        assert_eq!(error.esource, ErrorSource::Downstream);
        assert_eq!(
            outcome.cache_phase,
            CachePhase::Disabled(NoCacheReason::NeverEnabled)
        );
        assert_eq!(outcome.downstream_cache_warnings, 0);
        assert!(outcome.response.is_empty());
    }

    #[tokio::test]
    async fn abandoned_downstream_does_not_wait_for_or_write_custom_messages() {
        let outcome = run_custom_sender_while_client_leaves(
            "/h2-held-custom-message",
            AbandonmentTiming::BeforeAttempt,
            true,
        )
        .await;
        assert!(!outcome.result.unwrap());
        assert!(!outcome.late_message_accepted);
        assert_eq!(outcome.custom_writes, 0);
        assert_eq!(outcome.custom_finishes, 0);
    }

    #[tokio::test]
    async fn abandonment_closes_custom_sender_during_cache_fill() {
        let outcome = run_custom_sender_while_client_leaves(
            "/h2-custom-message-after-admission",
            AbandonmentTiming::AfterAdmission,
            true,
        )
        .await;
        assert!(!outcome.result.unwrap());
        assert!(!outcome.late_message_accepted);
        assert_eq!(outcome.custom_writes, 0);
        assert_eq!(outcome.custom_finishes, 0);
        assert_eq!(outcome.abandonments, 1);
        assert_eq!(outcome.released_writers, 1);
    }

    // The control: without the handling custom messages keep flowing and no demand is released.
    #[tokio::test]
    async fn abandonment_closes_custom_sender_during_cache_fill_without_abandonment_handling() {
        let outcome = run_custom_sender_while_client_leaves(
            "/h2-custom-message-after-admission-ungated",
            AbandonmentTiming::AfterAdmission,
            false,
        )
        .await;
        assert!(!outcome.result.unwrap());
        assert!(outcome.late_message_accepted);
        assert_eq!(outcome.custom_writes, 1);
        assert_eq!(outcome.custom_finishes, 1);
        assert_eq!(outcome.abandonments, 0);
        assert_eq!(outcome.released_writers, 0);
    }

    async fn run_custom_sender_while_client_leaves(
        path: &str,
        abandonment: AbandonmentTiming,
        handles_abandonment: bool,
    ) -> CustomSenderOutcome {
        let (mut session, client) =
            cache_miss_session(path, &abandonment, handles_abandonment).await;
        let (inner, custom_sender, observed) = HeldCustomSenderProxy::new();
        let proxy = HttpProxy::new(inner, Arc::new(ServerConf::default()));
        let calls = Arc::new(CustomWriteCalls::default());
        let mut custom_writer =
            Some(Box::new(RecordingCustomWriter::new(Arc::clone(&calls)))
                as Box<dyn CustomMessageWrite>);
        let mut custom_reader = None;
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut ctx = ();

        let (client_io, _server_io) = tokio::io::duplex(4096);
        let (mut h2_client, _connection) = h2::client::handshake(client_io).await.unwrap();
        let request = http::Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (_response, mut request_body) = h2_client.send_request(request, false).unwrap();

        let proxy_loop = proxy.bidirection_down_to_up(
            &mut session,
            &mut request_body,
            response_rx,
            &mut ctx,
            None,
            false,
            &mut custom_writer,
            &mut custom_reader,
            Arc::new(AtomicU8::new(PipeState::Active as u8)),
            None,
        );
        let drive = drive_custom_sender_while_client_leaves(
            custom_sender,
            client,
            response_tx,
            abandonment,
            true,
            handles_abandonment,
            &observed,
        );

        let (result, (late_message_accepted, _held_sender)) =
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(proxy_loop, drive)
            })
            .await
            .expect("H2 transport loop stayed open for the application's custom-message sender");

        CustomSenderOutcome {
            result,
            late_message_accepted,
            custom_writes: calls.writes(),
            custom_finishes: calls.finishes(),
            abandonments: observed.abandonments(),
            released_writers: WRITER_DEMAND_CACHE.released_writers(path),
        }
    }

    // A cancellation requested once the abandoned fill is parked on its upstream read wakes the
    // loop.
    #[tokio::test]
    async fn abandoned_fill_is_cancelled_without_another_upstream_task() {
        assert_cancellation_ends_admitted_fill(
            "/h2-cancel-after-abandonment",
            AbandonmentTiming::AfterAdmission,
            false,
        )
        .await;
    }

    // A cancellation requested before the attempt starts ends the fill as soon as the writer
    // exists.
    #[tokio::test]
    async fn fill_cancelled_before_the_attempt_ends_at_admission() {
        assert_cancellation_ends_admitted_fill(
            "/h2-cancel-before-attempt",
            AbandonmentTiming::BeforeAttempt,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn detached_fill_cancellation_interrupts_body_pacing() {
        assert_cancellation_ends_admitted_fill(
            "/h2-cancel-during-detached-pacing",
            AbandonmentTiming::AfterAdmission,
            true,
        )
        .await;
    }

    async fn assert_cancellation_ends_admitted_fill(
        path: &str,
        abandonment: AbandonmentTiming,
        pace_body: bool,
    ) {
        let (mut session, mut client) =
            cache_miss_session_on(path, &abandonment, true, &*CANCELLATION_WATCHED_STORAGE).await;
        let cancellation = CANCELLATION_WATCHED_STORAGE.cancellation_for(path);
        assert!(!cancellation.is_cancelled(), "{path} was not fresh");
        let cancel_before_attempt = matches!(abandonment, AbandonmentTiming::BeforeAttempt);
        if cancel_before_attempt {
            assert!(cancellation.cancel());
        }
        let inner = AbandonmentSignalProxy {
            body_delay: pace_body.then_some(Duration::from_secs(65)),
            ..Default::default()
        };
        let abandoned = Arc::clone(&inner.abandoned);
        let body_delayed = Arc::clone(&inner.body_delayed);
        let proxy = HttpProxy::new(inner, Arc::new(ServerConf::default()));
        let mut custom_writer = None;
        let mut custom_reader = None;
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut ctx = ();

        let (client_io, _server_io) = tokio::io::duplex(4096);
        let (mut h2_client, _connection) = h2::client::handshake(client_io).await.unwrap();
        let request = http::Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (_response, mut request_body) = h2_client.send_request(request, false).unwrap();

        let proxy_loop = proxy.bidirection_down_to_up(
            &mut session,
            &mut request_body,
            response_rx,
            &mut ctx,
            None,
            false,
            &mut custom_writer,
            &mut custom_reader,
            Arc::new(AtomicU8::new(PipeState::Active as u8)),
            None,
        );
        let drive = async {
            let header = ResponseHeader::build(200, None).unwrap();
            response_tx
                .send(HttpTask::Header(Box::new(header), false))
                .await
                .unwrap();
            if !cancel_before_attempt {
                // Wait for the loop to actually admit and flush the response before cancelling.
                let mut response = Vec::new();
                while !response.ends_with(b"\r\n\r\n") {
                    response.push(client.read_u8().await.unwrap());
                }
                drop(client);
                abandoned.notified().await;
                if pace_body {
                    response_tx
                        .send(HttpTask::Body(Some(Bytes::from_static(b"paced")), false))
                        .await
                        .unwrap();
                    body_delayed.notified().await;
                }
                assert!(cancellation.cancel());
            }
            // Keep the upstream pipe open: only the cancellation may end the loop.
            response_tx
        };

        let (result, _response_tx) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(proxy_loop, drive)
        })
        .await
        .expect("H2 transport loop kept waiting for upstream after the cancellation");

        let error = result.unwrap_err();
        assert_eq!(error.etype(), &ERR_CACHE_FILL_CANCELLED);
        assert_eq!(error.retry, pingora_error::RetryType::Decided(false));
        assert!(session.downstream_abandoned_during_cache_fill());
        assert!(
            session.cache.is_cache_admission_active(),
            "the loop must leave the writer for the request to drop"
        );
    }

    // Cancellation only interrupts waiting for the upstream: a response that is admitted and
    // completed within one upstream batch is committed even though a cancellation was pending.
    // This exercises the same `start_watching`/`recv_upstream` wiring as the parked-cancellation
    // tests above, but with the whole response already queued before the loop's first poll.
    #[tokio::test]
    async fn batched_complete_response_with_pacing_commits_despite_a_pending_cancellation() {
        let path = "/h2-cancel-before-batched-response";
        let (mut session, _client) = cache_miss_session_on(
            path,
            &AbandonmentTiming::BeforeAttempt,
            true,
            &*CANCELLATION_WATCHED_STORAGE,
        )
        .await;
        assert!(
            !CANCELLATION_WATCHED_STORAGE.is_committed(path).await,
            "{path} was not fresh"
        );
        let cancellation = CANCELLATION_WATCHED_STORAGE.cancellation_for(path);
        assert!(cancellation.cancel(), "{path} was not fresh");
        let proxy = HttpProxy::new(
            AbandonmentSignalProxy {
                body_delay: Some(Duration::from_secs(65)),
                ..Default::default()
            },
            Arc::new(ServerConf::default()),
        );
        let mut custom_writer = None;
        let mut custom_reader = None;
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut ctx = ();

        let (client_io, _server_io) = tokio::io::duplex(4096);
        let (mut h2_client, _connection) = h2::client::handshake(client_io).await.unwrap();
        let request = http::Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (_response, mut request_body) = h2_client.send_request(request, false).unwrap();

        let header = ResponseHeader::build(200, None).unwrap();
        response_tx
            .try_send(HttpTask::Header(Box::new(header), false))
            .unwrap();
        response_tx
            .try_send(HttpTask::Body(Some(Bytes::from_static(b"complete")), true))
            .unwrap();
        response_tx.try_send(HttpTask::Done).unwrap();
        drop(response_tx);

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            proxy.bidirection_down_to_up(
                &mut session,
                &mut request_body,
                response_rx,
                &mut ctx,
                None,
                false,
                &mut custom_writer,
                &mut custom_reader,
                Arc::new(AtomicU8::new(PipeState::Active as u8)),
                None,
            ),
        )
        .await
        .expect("H2 transport loop did not finish the queued response");

        assert!(
            !result.unwrap(),
            "a complete batched response must end the loop normally"
        );
        assert!(
            CANCELLATION_WATCHED_STORAGE.is_committed(path).await,
            "a response that was already complete was discarded for an older cancellation"
        );
    }

    // An HTTP/2 upstream ends a response with `Done` after its end-of-stream body, and the
    // abandoned loop waits for that `Done`. A cancellation that arrives after the admission has
    // already committed, while the loop waits, must not fail the request.
    #[tokio::test]
    async fn cancellation_after_the_admission_committed_does_not_fail_the_request() {
        // Lets the loop run until it waits on the upstream again. Nothing here waits on real
        // I/O: the storage is in memory and the abandoned downstream is never polled.
        async fn let_the_loop_park() {
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
        }

        let path = "/h2-cancel-after-commit";
        let (mut session, _client) = cache_miss_session_on(
            path,
            &AbandonmentTiming::BeforeAttempt,
            true,
            &*CANCELLATION_WATCHED_STORAGE,
        )
        .await;
        assert!(
            !CANCELLATION_WATCHED_STORAGE.is_committed(path).await,
            "{path} was not fresh"
        );
        let cancellation = CANCELLATION_WATCHED_STORAGE.cancellation_for(path);
        let proxy = HttpProxy::new(
            AbandonmentSignalProxy::default(),
            Arc::new(ServerConf::default()),
        );
        let mut custom_writer = None;
        let mut custom_reader = None;
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut ctx = ();

        let (client_io, _server_io) = tokio::io::duplex(4096);
        let (mut h2_client, _connection) = h2::client::handshake(client_io).await.unwrap();
        let request = http::Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (_response, mut request_body) = h2_client.send_request(request, false).unwrap();

        let proxy_loop = proxy.bidirection_down_to_up(
            &mut session,
            &mut request_body,
            response_rx,
            &mut ctx,
            None,
            false,
            &mut custom_writer,
            &mut custom_reader,
            Arc::new(AtomicU8::new(PipeState::Active as u8)),
            None,
        );
        let drive = async {
            let header = ResponseHeader::build(200, None).unwrap();
            response_tx
                .send(HttpTask::Header(Box::new(header), false))
                .await
                .unwrap();
            response_tx
                .send(HttpTask::Body(Some(Bytes::from_static(b"first ")), false))
                .await
                .unwrap();
            // The admission is now active, so the loop watches its writer.
            let_the_loop_park().await;
            response_tx
                .send(HttpTask::Body(Some(Bytes::from_static(b"last")), true))
                .await
                .unwrap();
            // The admission commits; the loop still waits for the upstream's `Done`.
            let_the_loop_park().await;
            assert!(cancellation.cancel());
            let_the_loop_park().await;
            response_tx.send(HttpTask::Done).await.unwrap();
        };

        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(proxy_loop, drive)
        })
        .await
        .expect("H2 transport loop did not finish the committed response");

        assert!(
            !result.expect("a cancellation after the commit failed the request"),
            "a committed response must end the loop normally"
        );
        assert!(CANCELLATION_WATCHED_STORAGE.is_committed(path).await);
    }

    /// How the upload stops in [`run_upload_stop`].
    #[derive(Clone, Copy)]
    enum UploadStop {
        /// The upstream reads the start of the upload, then stops it with `RST_STREAM(NO_ERROR)`
        /// without granting more flow-control capacity, and answers once the client connection
        /// has seen the reset.
        UpstreamReset,
        /// The request body filter fails without blaming the client; the upstream answers
        /// without reading anything.
        BodyFilterError,
    }

    /// Where the upload in [`run_upload_stop`] comes from.
    #[derive(Clone, Copy, PartialEq)]
    enum UploadSource {
        /// Read from the client by the transport loop; the client is still sending when the
        /// upstream stops the upload.
        Streamed,
        /// Already read into the retry buffer, as for a retried attempt, and sent before the loop.
        RetryBuffer,
        /// Buffered early by the application and sent before the loop.
        #[cfg(feature = "early_body_buffer")]
        EarlyBuffered,
    }

    impl UploadSource {
        /// The bytes sent upstream. Each exceeds the stream window of the test upstream in
        /// [`proxy_upload_to_early_response`], so the upload is still blocked on flow control when
        /// the upstream resets it.
        fn len(self) -> usize {
            match self {
                UploadSource::Streamed => UPLOAD_LEN,
                // Exactly the retry buffer limit.
                UploadSource::RetryBuffer => 64 * 1024,
                #[cfg(feature = "early_body_buffer")]
                UploadSource::EarlyBuffered => 1 << 20,
            }
        }

        /// The `content-length` the client declares.
        fn declared_len(self) -> usize {
            match self {
                #[cfg(feature = "early_body_buffer")]
                UploadSource::EarlyBuffered => 0,
                _ => self.len(),
            }
        }
    }

    /// Fails `request_body_filter` with an error that has no source set, as `Error::explain`
    /// produces, or with `upstream_source` one that an application tagged as an upstream error.
    struct RejectingBodyFilter {
        upstream_source: bool,
    }

    #[async_trait]
    impl ProxyHttp for RejectingBodyFilter {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the transport loop directly")
        }

        async fn request_body_filter(
            &self,
            _session: &mut Session,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
            _ctx: &mut Self::CTX,
        ) -> Result<()> {
            let e = Error::explain(InternalError, "rejected request body");
            Err(if self.upstream_source { e.into_up() } else { e })
        }
    }

    /// What [`run_upload_stop`] saw.
    struct UploadStopOutcome {
        result: Result<bool>,
        /// Whether `finish()` drained the unread upload and returned a reusable connection.
        /// `None` when the loop did not leave the downstream reusable, so it was dropped.
        drained_and_reusable: Option<bool>,
        /// The bytes the client received.
        response: String,
        /// Whether the upstream stopped the upload with `RST_STREAM(NO_ERROR)`, as seen by the
        /// check that picks the log level.
        upstream_stopped_early: bool,
    }

    const UPLOAD_LEN: usize = 256 * 1024;
    const EARLY_RESPONSE_BODY: &[u8] = &[b'r'; 200];

    /// Proxies an HTTP/1 upload from `source` through [`proxy_upload_to_early_response`]. With
    /// `cache_miss` the request is a streaming cache miss.
    async fn run_upload_stop<SV>(
        app: SV,
        path: &str,
        source: UploadSource,
        stop: UploadStop,
        cache_miss: bool,
    ) -> UploadStopOutcome
    where
        SV: ProxyHttp<CTX = ()> + Send + Sync,
    {
        let declared_len = source.declared_len();
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client
            .write_all(
                format!(
                    "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {declared_len}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session.read_request().await.unwrap();
        // As an application that drains unread request bodies after an early response does.
        session
            .downstream_session
            .set_close_on_response_before_downstream_finish(false);
        if cache_miss {
            start_streaming_cache_miss(&mut session, path);
        }
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let client_upload = tokio::spawn(async move {
            let _ = client_write.write_all(&vec![b'u'; declared_len]).await;
            client_write
        });
        read_upload_source(&mut session, source).await;

        let (result, upstream_stopped_early) =
            proxy_upload_to_early_response(app, &mut session, path, stop).await;
        let drained_and_reusable = if matches!(result, Ok(true)) {
            assert_eq!(
                session.downstream_session.is_body_done(),
                source != UploadSource::Streamed,
                "only a streamed upload is left unread"
            );
            let reused =
                tokio::time::timeout(Duration::from_secs(5), session.downstream_session.finish())
                    .await
                    .expect("draining the upload did not finish");
            Some(matches!(reused, Ok(Some(_))))
        } else {
            drop(session);
            None
        };
        let _client_write = client_upload.await.unwrap();

        let mut response = Vec::new();
        client_read.read_to_end(&mut response).await.unwrap();
        UploadStopOutcome {
            result,
            drained_and_reusable,
            response: String::from_utf8(response).unwrap(),
            upstream_stopped_early,
        }
    }

    /// Makes `session` a streaming cache miss for `path`.
    fn start_streaming_cache_miss(session: &mut Session, path: &str) {
        session
            .cache
            .enable(&*WRITER_DEMAND_CACHE, None, None, None, None);
        session.cache.set_cache_key(CacheKey::new(path, ""));
        session.cache.cache_miss();
        assert_eq!(session.cache.support_streaming_partial_write(), Some(true));
    }

    /// Reads or buffers the upload as `source` says, before the transport loop starts.
    async fn read_upload_source(session: &mut Session, source: UploadSource) {
        match source {
            UploadSource::Streamed => {}
            UploadSource::RetryBuffer => {
                session.as_mut().enable_retry_buffering();
                let mut read = 0;
                while read < source.len() {
                    read += session.read_request_body().await.unwrap().unwrap().len();
                }
                assert!(session.as_mut().is_body_done());
                assert_eq!(
                    session.as_ref().get_retry_buffer().map(|b| b.len()),
                    Some(source.len())
                );
            }
            #[cfg(feature = "early_body_buffer")]
            UploadSource::EarlyBuffered => session
                .set_buffered_body(Some(Bytes::from(vec![b'u'; source.len()])))
                .unwrap(),
        }
    }

    /// Runs the transport loop for `session` against an HTTP/2 upstream that answers early with
    /// a `413` carrying [`EARLY_RESPONSE_BODY`], stopping the upload as `stop` says. Returns the
    /// loop's result and [`UploadStopOutcome::upstream_stopped_early`].
    async fn proxy_upload_to_early_response<SV>(
        app: SV,
        session: &mut Session,
        path: &str,
        stop: UploadStop,
    ) -> (Result<bool>, bool)
    where
        SV: ProxyHttp<CTX = ()> + Send + Sync,
    {
        let (upstream_client_io, upstream_server_io) = tokio::io::duplex(1 << 20);
        let upstream_server = tokio::spawn(async move {
            // Smaller than every upload, so each one is still blocked on flow control when the
            // upstream resets it, whatever h2's default window is.
            let mut connection = h2::server::Builder::new()
                .initial_window_size(16 * 1024)
                .handshake::<_, Bytes>(upstream_server_io)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let connection_task =
                tokio::spawn(async move { while connection.accept().await.is_some() {} });
            if matches!(stop, UploadStop::UpstreamReset) {
                let _ = request.into_body().data().await;
                respond.send_reset(h2::Reason::NO_ERROR);
            }
            let _ = connection_task.await;
        });
        let (h2_client, connection) = h2::client::handshake(upstream_client_io).await.unwrap();
        let upstream_connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2_client = h2_client.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://example.com{path}"))
            .body(())
            .unwrap();
        let (upstream_response, mut request_body) = h2_client.send_request(request, false).unwrap();

        let proxy = HttpProxy::new(app, Arc::new(ServerConf::default()));
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut custom_writer = None;
        let mut custom_reader = None;
        let mut ctx = ();
        let proxy_loop = proxy.bidirection_down_to_up(
            session,
            &mut request_body,
            response_rx,
            &mut ctx,
            None,
            false,
            &mut custom_writer,
            &mut custom_reader,
            Arc::new(AtomicU8::new(PipeState::Active as u8)),
            None,
        );
        let upstream = async move {
            if matches!(stop, UploadStop::UpstreamReset) {
                // The client connection has processed the reset, so the next upload write fails.
                assert!(upstream_response.await.is_err());
            }
            let mut header = ResponseHeader::build(413, None).unwrap();
            header
                .insert_header("content-length", EARLY_RESPONSE_BODY.len().to_string())
                .unwrap();
            // A loop that has already ended dropped its receiver; its result says why.
            for task in [
                HttpTask::Header(Box::new(header), false),
                HttpTask::Body(Some(Bytes::from_static(EARLY_RESPONSE_BODY)), true),
                HttpTask::Done,
            ] {
                if response_tx.send(task).await.is_err() {
                    break;
                }
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(proxy_loop, upstream)
        })
        .await
        .expect("H2 transport loop did not finish");

        let upstream_stopped_early = upstream_stopped_upload_early(&mut request_body);
        upstream_server.abort();
        upstream_connection.abort();
        (result, upstream_stopped_early)
    }

    /// Asserts that the client received the complete early `413`, after an upstream that stopped
    /// the upload with `RST_STREAM(NO_ERROR)`.
    fn assert_early_response_after_upstream_reset(upstream_stopped_early: bool, response: &str) {
        assert!(upstream_stopped_early);
        assert_client_received_early_response(response);
    }

    /// Asserts that the client received the complete early `413`.
    fn assert_client_received_early_response(response: &str) {
        assert!(response.starts_with("HTTP/1.1 413 "), "{response:?}");
        assert!(
            response.ends_with(std::str::from_utf8(EARLY_RESPONSE_BODY).unwrap()),
            "{response:?}"
        );
    }

    /// An HTTP/2 upstream answers an upload early and resets the request stream while the
    /// HTTP/1 client is still sending. The upload failure must not condemn the downstream
    /// connection: `finish()` drains the rest of the upload, the connection is reusable, and
    /// the client receives the whole response.
    #[tokio::test]
    async fn upstream_upload_reset_after_early_response_lets_downstream_drain() {
        let outcome = run_upload_stop(
            AbandonmentSignalProxy::default(),
            "/h2-upload-reset",
            UploadSource::Streamed,
            UploadStop::UpstreamReset,
            false,
        )
        .await;
        assert!(
            outcome
                .result
                .expect("a complete early response failed the request"),
            "an upstream upload failure must leave the downstream reusable so it is drained"
        );
        assert_eq!(outcome.drained_and_reusable, Some(true));
        assert_early_response_after_upstream_reset(
            outcome.upstream_stopped_early,
            &outcome.response,
        );
    }

    /// As above for a streaming cache miss. Marking the downstream errored also switched off
    /// the branches that stream the cache fill to the client, so it got nothing at all.
    #[tokio::test]
    async fn upstream_upload_reset_during_cache_miss_still_streams_response() {
        let outcome = run_upload_stop(
            AbandonmentSignalProxy::default(),
            "/h2-upload-reset-cache-miss",
            UploadSource::Streamed,
            UploadStop::UpstreamReset,
            true,
        )
        .await;
        assert_early_response_after_upstream_reset(
            outcome.upstream_stopped_early,
            &outcome.response,
        );
        assert!(
            outcome
                .result
                .expect("a complete early response failed the request"),
            "an upstream upload failure must leave the downstream reusable so it is drained"
        );
        assert_eq!(outcome.drained_and_reusable, Some(true));
    }

    /// A request body filter error is not the upstream stopping the upload, whatever source it
    /// sets: the downstream is still marked errored, so it is neither drained nor reused.
    #[tokio::test]
    async fn body_filter_error_is_not_treated_as_upstream_stopping_upload() {
        for (path, upstream_source) in [
            ("/h2-upload-filter-error-unsourced", false),
            ("/h2-upload-filter-error-upstream-source", true),
        ] {
            let outcome = run_upload_stop(
                RejectingBodyFilter { upstream_source },
                path,
                UploadSource::Streamed,
                UploadStop::BodyFilterError,
                false,
            )
            .await;
            assert!(
                !outcome
                    .result
                    .expect("the filter error is not returned on this path"),
                "a body filter error must not leave the downstream reusable ({path})"
            );
            assert_eq!(outcome.drained_and_reusable, None, "{path}");
        }
    }

    /// As [`upstream_upload_reset_after_early_response_lets_downstream_drain`] for a body sent
    /// before the loop: a retried attempt replaying the retry buffer, or a body the application
    /// buffered early. The failed write must not end the attempt before the response is read.
    #[tokio::test]
    async fn upstream_reset_of_body_sent_before_loop_still_delivers_response() {
        for (path, source) in [
            ("/h2-upload-reset-retry-buffer", UploadSource::RetryBuffer),
            #[cfg(feature = "early_body_buffer")]
            (
                "/h2-upload-reset-early-buffered",
                UploadSource::EarlyBuffered,
            ),
        ] {
            let outcome = run_upload_stop(
                AbandonmentSignalProxy::default(),
                path,
                source,
                UploadStop::UpstreamReset,
                false,
            )
            .await;
            assert!(
                outcome
                    .result
                    .unwrap_or_else(|e| panic!("a complete early response failed ({path}): {e}")),
                "an upstream upload failure must leave the downstream reusable ({path})"
            );
            assert_eq!(outcome.drained_and_reusable, Some(true), "{path}");
            assert_early_response_after_upstream_reset(
                outcome.upstream_stopped_early,
                &outcome.response,
            );
        }
    }

    /// A body sent before the loop whose upstream write times out, against an upstream that
    /// neither reads it nor answers. Unlike a reset, a timeout doesn't mean the upstream stopped
    /// the upload: it is still waiting for the rest of the body and may never answer. So the
    /// attempt must fail with the timeout instead of waiting for a response.
    #[tokio::test]
    async fn upload_write_timeout_before_loop_fails_the_attempt() {
        const LEN: usize = 64 * 1024;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client
            .write_all(
                format!("POST /t HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LEN}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        client.write_all(&vec![b'u'; LEN]).await.unwrap();
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session.read_request().await.unwrap();
        session.as_mut().enable_retry_buffering();
        let mut read = 0;
        while read < LEN {
            read += session.read_request_body().await.unwrap().unwrap().len();
        }

        let (upstream_client_io, upstream_server_io) = tokio::io::duplex(1 << 20);
        let _upstream_server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(upstream_server_io).await.unwrap();
            // Accept the stream but never read its body, so no capacity is released, and never
            // answer.
            let held = connection.accept().await.unwrap().unwrap();
            while connection.accept().await.is_some() {}
            drop(held);
        });
        let (h2_client, connection) = h2::client::handshake(upstream_client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2_client = h2_client.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri("https://example.com/t")
            .body(())
            .unwrap();
        let (_upstream_response, mut request_body) =
            h2_client.send_request(request, false).unwrap();

        let proxy = HttpProxy::new(
            AbandonmentSignalProxy::default(),
            Arc::new(ServerConf::default()),
        );
        // Held open, as by a response reader with no read timeout that is still waiting.
        let (_response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut custom_writer = None;
        let mut custom_reader = None;
        let mut ctx = ();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            proxy.bidirection_down_to_up(
                &mut session,
                &mut request_body,
                response_rx,
                &mut ctx,
                Some(Duration::from_millis(200)),
                false,
                &mut custom_writer,
                &mut custom_reader,
                Arc::new(AtomicU8::new(PipeState::Active as u8)),
                None,
            ),
        )
        .await
        .expect("the attempt is still waiting for a response 3 s after a 200 ms write timeout");
        let e = result.expect_err("a timed-out upload must fail the attempt");
        assert_eq!(e.etype(), &WriteTimedout, "{e}");
    }

    /// What [`run_h2_client_upload_stop`] saw.
    struct H2ClientOutcome {
        result: Result<bool>,
        /// As in [`UploadStopOutcome`].
        upstream_stopped_early: bool,
        status: http::StatusCode,
        body: Vec<u8>,
        /// How the proxy ended the client's request stream once the session was finished and
        /// dropped. Only polled for a streamed upload, the only one the client leaves open.
        upload_reset: Option<h2::Reason>,
    }

    /// As [`run_upload_stop`] with [`UploadStop::UpstreamReset`], for an HTTP/2 client.
    async fn run_h2_client_upload_stop(
        path: &str,
        source: UploadSource,
        cache_miss: bool,
    ) -> H2ClientOutcome {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (mut requests, connection) = h2::client::handshake(client_io).await.unwrap();
        let client_connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut server_connection = h2_server::handshake(Box::new(server_io), None)
            .await
            .unwrap();
        let declared_len = source.declared_len();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://example.com{path}"))
            .header("content-length", declared_len.to_string())
            .body(())
            .unwrap();
        let (response, mut upload) = requests.send_request(request, declared_len == 0).unwrap();
        if declared_len > 0 {
            // Leave a streamed upload open, as a client still sending it does: the proxy drops a
            // closed request stream without a reset.
            let streamed = source == UploadSource::Streamed;
            let sent = if streamed {
                declared_len / 2
            } else {
                declared_len
            };
            upload
                .send_data(Bytes::from(vec![b'u'; sent]), !streamed)
                .unwrap();
        }
        let digest = Arc::new(Digest::default());
        let Some(H2Accept::Session(http)) =
            SessionV2::from_h2_conn(&mut server_connection, digest.clone())
                .await
                .unwrap()
        else {
            panic!("expected the upload request")
        };
        let server_connection = tokio::spawn(async move {
            while let Ok(Some(_)) =
                SessionV2::from_h2_conn(&mut server_connection, digest.clone()).await
            {}
        });
        let modules = HttpModules::new();
        let mut session = Session::new(
            Box::new(HttpSession::new_http2(http)),
            &modules,
            #[cfg(feature = "upstream_modules")]
            &modules,
            Arc::new(AtomicBool::new(false)),
        );
        if cache_miss {
            start_streaming_cache_miss(&mut session, path);
        }
        read_upload_source(&mut session, source).await;

        let (result, upstream_stopped_early) = proxy_upload_to_early_response(
            AbandonmentSignalProxy::default(),
            &mut session,
            path,
            UploadStop::UpstreamReset,
        )
        .await;
        if matches!(result, Ok(true)) {
            // As the proxy finishes a reusable session: an HTTP/2 one is ended, never drained.
            let finished =
                tokio::time::timeout(Duration::from_secs(5), session.downstream_session.finish())
                    .await
                    .expect("finishing the HTTP/2 session did not return");
            assert!(finished
                .expect("finishing the HTTP/2 session failed")
                .is_none());
        } else {
            drop(session);
        }

        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("the client got no response")
            .expect("the client's stream failed instead of returning a response");
        let status = response.status();
        let body = read_h2_body(response.into_body()).await;
        let upload_reset = if source == UploadSource::Streamed {
            let reset = tokio::time::timeout(
                Duration::from_secs(5),
                std::future::poll_fn(|cx| upload.poll_reset(cx)),
            )
            .await
            .expect("the proxy never reset the client's unread upload");
            Some(reset.expect("polling the upload for a reset failed"))
        } else {
            None
        };
        server_connection.abort();
        client_connection.abort();
        H2ClientOutcome {
            result,
            upstream_stopped_early,
            status,
            body,
            upload_reset,
        }
    }

    /// Reads a whole HTTP/2 response body, releasing flow-control capacity as it goes.
    async fn read_h2_body(mut body: h2::RecvStream) -> Vec<u8> {
        let mut read = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("the response body failed");
            let _ = body.flow_control().release_capacity(chunk.len());
            read.extend_from_slice(&chunk);
        }
        read
    }

    /// Asserts that the HTTP/2 client got the complete early `413` after the upstream stopped
    /// the upload with `RST_STREAM(NO_ERROR)`, and that the loop left the downstream healthy.
    fn assert_h2_client_got_early_response(outcome: H2ClientOutcome, path: &str) {
        assert!(outcome.upstream_stopped_early, "{path}");
        assert_eq!(outcome.status, 413, "{path}");
        assert_eq!(outcome.body, EARLY_RESPONSE_BODY, "{path}");
        assert!(
            outcome
                .result
                .unwrap_or_else(|e| panic!("a complete early response failed ({path}): {e}")),
            "an upstream upload failure must not mark the downstream errored ({path})"
        );
    }

    /// As [`upstream_upload_reset_after_early_response_lets_downstream_drain`] for an HTTP/2
    /// client: the upload it is still sending is stopped with `RST_STREAM(NO_ERROR)` instead
    /// of being drained (RFC 9113 section 8.1).
    #[tokio::test]
    async fn h2_client_upload_reset_after_early_response_is_stopped_not_drained() {
        let path = "/h2-client-upload-reset";
        let outcome = run_h2_client_upload_stop(path, UploadSource::Streamed, false).await;
        assert_eq!(outcome.upload_reset, Some(h2::Reason::NO_ERROR));
        assert_h2_client_got_early_response(outcome, path);
    }

    /// As [`upstream_upload_reset_during_cache_miss_still_streams_response`] for an HTTP/2
    /// client.
    #[tokio::test]
    async fn h2_client_upload_reset_during_cache_miss_still_streams_response() {
        let path = "/h2-client-upload-reset-cache-miss";
        let outcome = run_h2_client_upload_stop(path, UploadSource::Streamed, true).await;
        assert_eq!(outcome.upload_reset, Some(h2::Reason::NO_ERROR));
        assert_h2_client_got_early_response(outcome, path);
    }

    /// As [`upstream_reset_of_body_sent_before_loop_still_delivers_response`] for an HTTP/2
    /// client.
    #[tokio::test]
    async fn h2_client_upstream_reset_of_body_sent_before_loop_still_delivers_response() {
        for (path, source) in [
            (
                "/h2-client-upload-reset-retry-buffer",
                UploadSource::RetryBuffer,
            ),
            #[cfg(feature = "early_body_buffer")]
            (
                "/h2-client-upload-reset-early-buffered",
                UploadSource::EarlyBuffered,
            ),
        ] {
            let outcome = run_h2_client_upload_stop(path, source, false).await;
            assert_h2_client_got_early_response(outcome, path);
        }
    }
}

#[cfg(test)]
mod trailered_response_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A filter shaped like a RESPMOD content scan: withhold every chunk, release the
    /// whole body at end-of-stream. It is the shape that a missing end-of-stream costs
    /// the entire response body.
    struct WithholdUntilEnd {
        withheld: Mutex<Vec<u8>>,
        ends: AtomicUsize,
    }

    #[async_trait]
    impl ProxyHttp for WithholdUntilEnd {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("the test drives the downstream task batch directly")
        }

        async fn response_body_filter(
            &self,
            _session: &mut Session,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
            _ctx: &mut Self::CTX,
        ) -> Result<Option<Duration>> {
            if let Some(chunk) = body.take() {
                self.withheld
                    .lock()
                    .expect("test mutex")
                    .extend_from_slice(&chunk);
            }
            if end_of_stream {
                self.ends.fetch_add(1, Ordering::Relaxed);
                let released = std::mem::take(&mut *self.withheld.lock().expect("test mutex"));
                if !released.is_empty() {
                    *body = Some(Bytes::from(released));
                }
            }
            Ok(None)
        }
    }

    async fn session_with_request() -> (tokio::io::DuplexStream, Session) {
        let (mut client, server) = tokio::io::duplex(8192);
        client
            .write_all(b"GET /rpc HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .expect("test request should be written");
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session
            .read_request()
            .await
            .expect("test request should parse");
        (client, session)
    }

    /// Read the client's side to EOF. The caller drops the `Session` first, so the server
    /// half closes and this ends on a real end-of-file rather than on a deadline — a test
    /// that waits out a timeout hides the difference between "wrote nothing" and "is slow".
    async fn downstream_bytes(client: &mut tokio::io::DuplexStream) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(read) = client.read(&mut buf).await {
            if read == 0 {
                break;
            }
            out.extend_from_slice(&buf[..read]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Runs one batch of upstream tasks through the downstream half and returns what the
    /// client was written, with the number of end-of-streams the body filter was given.
    async fn one_batch(tasks: Vec<HttpTask>) -> (String, usize) {
        let proxy = HttpProxy::new(
            WithholdUntilEnd {
                withheld: Mutex::new(Vec::new()),
                ends: AtomicUsize::new(0),
            },
            Arc::new(ServerConf::default()),
        );
        let (mut client, mut session) = session_with_request().await;

        let (tx, mut rx) = mpsc::channel(tasks.len());
        let mut tasks = tasks.into_iter();
        let initial = tasks.next().expect("a batch starts with a task");
        for task in tasks {
            tx.send(task).await.expect("test task queued");
        }
        drop(tx); // so the batch loop sees the end of the pipe rather than parking

        proxy
            .process_upstream_tasks_h2(
                &mut session,
                &mut (),
                initial,
                &mut rx,
                &mut ServeFromCache::new(),
                &mut RangeBodyFilter::new(),
                &mut ResponseStateMachine::new(),
            )
            .await
            .expect("the batch should reach the downstream");
        drop(session); // close the server half so the read below ends at EOF

        (
            downstream_bytes(&mut client).await,
            proxy.inner.ends.load(Ordering::Relaxed),
        )
    }

    fn head() -> HttpTask {
        HttpTask::Header(
            Box::new(ResponseHeader::build(200, None).expect("test response header")),
            false,
        )
    }

    /// The control: a response whose last DATA frame carries END_STREAM gives the body
    /// filter its end with that chunk, and the withheld body is released.
    #[tokio::test]
    async fn a_response_without_trailers_ends_the_body_filter_on_its_last_chunk() {
        let (wire, ends) = one_batch(vec![
            head(),
            HttpTask::Body(Some(Bytes::from_static(b"hello")), true),
            HttpTask::Done,
        ])
        .await;

        assert_eq!(ends, 1, "the last chunk must end the body filter");
        assert!(
            wire.contains("hello"),
            "the withheld body must reach the client: {wire:?}"
        );
    }

    /// A response that ends in trailers carries END_STREAM on the trailer block, so no
    /// body task carries the end. Without an end-of-stream before the trailers the
    /// withheld body is dropped and the client is served a head with no bytes.
    #[tokio::test]
    async fn a_trailered_response_ends_the_body_filter_before_its_trailers() {
        let (wire, ends) = one_batch(vec![
            head(),
            HttpTask::Body(Some(Bytes::from_static(b"hello")), false),
            HttpTask::Trailer(Some(Box::new(http::HeaderMap::new()))),
            HttpTask::Done,
        ])
        .await;

        assert!(
            wire.contains("hello"),
            "the withheld body must be released ahead of the trailers: {wire:?}"
        );
        assert_eq!(ends, 1, "the trailer block must end the body filter");
    }
}

#[cfg(test)]
mod request_body_progress_tests {
    use super::*;
    use pingora_core::connectors::http::v2::ConnectionRef;
    use pingora_core::protocols::Digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Wide against the pace below, so a loaded test runner cannot starve a renewal.
    const READ_TIMEOUT: Duration = Duration::from_millis(500);
    /// What a `SlowEcho` origin waits before it grants back each DATA frame.
    pub(super) const PACE: Duration = Duration::from_millis(50);
    /// Three read timeouts of upload at `PACE`.
    const CHUNKS: usize = 30;
    const CHUNK: &[u8] = &[b'u'; 100];

    struct Forward;

    #[async_trait]
    impl ProxyHttp for Forward {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("the test hands proxy_down_to_up its upstream stream")
        }
    }

    /// When the origin sends its response head: after the whole request body (an origin
    /// that buffers the request), or at once with the body after it (a streaming RPC). The
    /// echoing origins answer after the body with the body they received — `SlowEcho`
    /// reading it a `PACE` per DATA frame, so a body larger than one flow-control window
    /// takes several of them to send.
    #[derive(Clone, Copy)]
    pub(super) enum Origin {
        HeadAfterBody,
        HeadFirst,
        Echo,
        SlowEcho,
    }

    /// An h2 stream to an origin that reads the whole request body before it ends its
    /// response, answering its head as `origin` says.
    pub(super) async fn stream_to(origin: Origin) -> Http2Session {
        let (client_io, server_io) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            if let Some(Ok((request, mut respond))) = conn.accept().await {
                tokio::spawn(async move {
                    let head = || http::Response::builder().status(200).body(()).unwrap();
                    let mut send = match origin {
                        Origin::HeadFirst => Some(respond.send_response(head(), false).unwrap()),
                        _ => None,
                    };
                    let mut body = request.into_body();
                    let mut received = Vec::new();
                    while let Some(Ok(chunk)) = body.data().await {
                        if matches!(origin, Origin::SlowEcho) {
                            tokio::time::sleep(PACE).await;
                        }
                        let _ = body.flow_control().release_capacity(chunk.len());
                        received.extend_from_slice(&chunk);
                    }
                    let answer = match origin {
                        Origin::Echo | Origin::SlowEcho => Bytes::from(received),
                        Origin::HeadAfterBody | Origin::HeadFirst => Bytes::from_static(b"ok"),
                    };
                    // A stream the proxy reset (a release it cut) takes no response.
                    let Some(mut send) = send
                        .take()
                        .or_else(|| respond.send_response(head(), false).ok())
                    else {
                        return;
                    };
                    let _ = send.send_data(answer, true);
                });
            }
            while conn.accept().await.is_some() {}
        });
        h2_stream_over(client_io).await
    }

    /// The proxy's side of an h2 connection over `client_io`: one stream, ready to send.
    pub(super) async fn h2_stream_over(client_io: tokio::io::DuplexStream) -> Http2Session {
        let conn = h2_connection_over(client_io, 1).await;
        conn.spawn_stream().await.unwrap().expect("a stream slot")
    }

    /// The proxy's side of an h2 connection over `client_io`, carrying up to `max_streams`.
    pub(super) async fn h2_connection_over(
        client_io: tokio::io::DuplexStream,
        max_streams: usize,
    ) -> ConnectionRef {
        let (send_req, connection) = h2::client::handshake(client_io).await.unwrap();
        let (closed_tx, closed_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = connection.await;
            let _ = closed_tx.send(true);
        });
        ConnectionRef::new(
            send_req,
            closed_rx,
            Arc::new(AtomicBool::new(false)),
            0,
            max_streams,
            Digest::default(),
        )
    }

    /// Proxy one h1 upload of `CHUNKS` chunks, `PACE` apart — or, `stalled`, only half of
    /// them, the connection then left open — through `proxy_down_to_up` to `origin`, and
    /// return the proxy's error with what the client was answered.
    async fn upload(origin: Origin, stalled: bool) -> (Option<Box<Error>>, String) {
        let proxy = HttpProxy::new(Forward, Arc::new(ServerConf::default()));
        let (client, server) = tokio::io::duplex(65536);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        client_write
            .write_all(
                format!(
                    "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
                    CHUNK.len() * CHUNKS
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session
            .read_request()
            .await
            .expect("the request head parses");
        let sending = if stalled { CHUNKS / 2 } else { CHUNKS };
        let writer = tokio::spawn(async move {
            for _ in 0..sending {
                tokio::time::sleep(PACE).await;
                client_write.write_all(CHUNK).await.unwrap();
            }
            client_write // held open: a stalled client neither sends nor closes
        });
        let mut h2s = stream_to(origin).await;
        let mut peer = HttpPeer::new("127.0.0.1:1", false, String::new()).unwrap();
        peer.options.read_timeout = Some(READ_TIMEOUT);
        peer.options.write_timeout = Some(READ_TIMEOUT);
        let (_, error) = proxy
            .proxy_down_to_up(&mut session, &mut h2s, &peer, &mut ())
            .await;
        let _client_write = writer.await.unwrap();
        drop(session);
        let mut answer = Vec::new();
        let _ = client_read.read_to_end(&mut answer).await;
        (error, String::from_utf8_lossy(&answer).into_owned())
    }

    /// An origin that answers only once it has the whole body is waited for while the body
    /// still moves, for three read timeouts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upload_longer_than_the_read_timeout_gets_a_head_sent_after_its_body() {
        let (error, answer) = upload(Origin::HeadAfterBody, false).await;
        assert!(error.is_none(), "{error:?}");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.contains("\r\n\r\n2\r\nok\r\n"), "{answer}");
    }

    /// An origin that sent its head at once and its body after the request's end — a
    /// streaming RPC — is waited for the same way: the body read is renewed too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upload_longer_than_the_read_timeout_gets_a_body_sent_after_it() {
        let (error, answer) = upload(Origin::HeadFirst, false).await;
        assert!(error.is_none(), "{error:?}");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.contains("\r\n\r\n2\r\nok\r\n"), "{answer}");
    }

    /// The positive control: an upload that stops is cut by the read timeout, counted from
    /// its last chunk, on both origin shapes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upload_that_stops_is_cut_by_the_read_timeout() {
        for origin in [Origin::HeadAfterBody, Origin::HeadFirst] {
            let started = std::time::Instant::now();
            let (error, _) = upload(origin, true).await;
            let error = error.expect("a stalled upload is cut");
            assert!(matches!(error.etype, ReadTimedout), "{error:?}");
            assert!(
                started.elapsed() < PACE * (CHUNKS / 2) as u32 + READ_TIMEOUT * 4,
                "cut about a read timeout after the stall, not left hanging"
            );
        }
    }
}

#[cfg(test)]
mod consumed_request_body_tests {
    use super::request_body_progress_tests::{
        h2_connection_over, h2_stream_over, stream_to, Origin, PACE,
    };
    use super::*;
    use pingora_core::connectors::http::v2::ConnectionRef;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{oneshot, Notify};

    const UPLOAD: &[u8] = b"upload-body!";
    /// The adaptation a REQMOD service hands back: the upload's length, so the forwarded
    /// `Content-Length` still frames it.
    const ADAPTED: &[u8] = b"ADAPTED-BODY";
    /// Four default flow-control windows: a release that takes many grants to send.
    const LARGE: usize = 256 * 1024;
    /// What a stream that is never given its body is cut at — well short of the time a
    /// `SlowEcho` origin takes to read a `LARGE` body (a `PACE` per 16 KiB DATA frame).
    const READ_TIMEOUT: Duration = Duration::from_millis(500);

    /// A proxy shaped like an ICAP REQMOD client: the body was read whole before the
    /// upstream was dialled, and its adaptation is released at the one end-of-stream.
    /// `name`, when set, is the request's summary, so a test can find its own request in
    /// the proxy's log ([`release_failure_logged`]).
    #[derive(Default)]
    struct ReleaseAdapted {
        name: &'static str,
    }

    /// The proxy's log, read for one line: that a request's release failed
    /// (`log_upstream_body_write_error`), the one thing it does when it gives up on a release
    /// that the wire does not show. Installed once for the test binary, at debug level, so
    /// both of that line's levels are written.
    struct ReleaseFailureLog {
        waiting: std::sync::Mutex<Vec<(&'static str, Arc<Notify>)>>,
    }

    static RELEASE_FAILURE_LOG: ReleaseFailureLog = ReleaseFailureLog {
        waiting: std::sync::Mutex::new(Vec::new()),
    };

    impl log::Log for ReleaseFailureLog {
        fn enabled(&self, _metadata: &log::Metadata) -> bool {
            true
        }

        fn log(&self, record: &log::Record) {
            let line = record.args().to_string();
            if !(line.starts_with("Upstream h2 body send error")
                || line.starts_with("Upstream h2 stopped the request body early"))
            {
                return;
            }
            for (name, logged) in self.waiting.lock().unwrap().iter() {
                if line.ends_with(name) {
                    logged.notify_one();
                }
            }
        }

        fn flush(&self) {}
    }

    /// Notified when the proxy logs that the release of the request named `name` failed.
    fn release_failure_logged(name: &'static str) -> Arc<Notify> {
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            log::set_logger(&RELEASE_FAILURE_LOG).expect("no other logger in this test binary");
            log::set_max_level(log::LevelFilter::Debug);
        });
        let logged = Arc::new(Notify::new());
        RELEASE_FAILURE_LOG
            .waiting
            .lock()
            .unwrap()
            .push((name, logged.clone()));
        logged
    }

    #[async_trait]
    impl ProxyHttp for ReleaseAdapted {
        type CTX = Option<Bytes>;

        fn new_ctx(&self) -> Self::CTX {
            None
        }

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("the test hands proxy_down_to_up its upstream stream")
        }

        async fn request_body_filter(
            &self,
            _session: &mut Session,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
            ctx: &mut Self::CTX,
        ) -> Result<()> {
            if end_of_stream {
                if let Some(adapted) = ctx.take() {
                    *body = Some(adapted);
                }
            }
            Ok(())
        }

        fn request_summary(&self, session: &Session, _ctx: &Self::CTX) -> String {
            if self.name.is_empty() {
                session.as_ref().request_summary()
            } else {
                self.name.to_string()
            }
        }
    }

    /// An h2 origin that never reads the request body — so it grants nothing past the
    /// initial window — and answers `413` once `answer_on` is notified, or after `fallback`
    /// if it never is. Returns the proxy's stream to it and whether it was notified.
    async fn refusing_origin(
        answer_on: Arc<Notify>,
        fallback: Duration,
    ) -> (Http2Session, oneshot::Receiver<bool>) {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (notified_tx, notified_rx) = oneshot::channel();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            if let Some(Ok((request, mut respond))) = conn.accept().await {
                tokio::spawn(async move {
                    // Held unread, so the request's window is never released.
                    let _unread = request.into_body();
                    let notified = tokio::time::timeout(fallback, answer_on.notified())
                        .await
                        .is_ok();
                    let _ = notified_tx.send(notified);
                    let head = http::Response::builder().status(413).body(()).unwrap();
                    if let Ok(mut send) = respond.send_response(head, false) {
                        let _ = send.send_data(Bytes::from_static(b"too large"), true);
                    }
                });
            }
            while conn.accept().await.is_some() {}
        });
        (h2_stream_over(client_io).await, notified_rx)
    }

    /// An h1 session whose request (`head`, then `body`) was read whole before any upstream
    /// is dialled, as `request_filter` does, with the client's two halves.
    async fn consumed_session(
        head: &str,
        body: &[u8],
    ) -> (
        Session,
        tokio::io::ReadHalf<tokio::io::DuplexStream>,
        tokio::io::WriteHalf<tokio::io::DuplexStream>,
    ) {
        // Room for the whole request and answer, so neither side waits on the other.
        let (client, server) = tokio::io::duplex(4 * LARGE);
        let (client_read, mut client_write) = tokio::io::split(client);
        client_write.write_all(head.as_bytes()).await.unwrap();
        client_write.write_all(body).await.unwrap();
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session
            .read_request()
            .await
            .expect("the request head parses");
        let mut consumed = Vec::new();
        while let Some(chunk) = session
            .read_request_body()
            .await
            .expect("the request body reads")
        {
            consumed.extend_from_slice(&chunk);
        }
        assert_eq!(consumed, body);
        assert!(session.as_mut().is_body_done());
        (session, client_read, client_write)
    }

    /// The upstream peer the tests proxy to: reads bounded by `READ_TIMEOUT`, each write
    /// by `write_timeout`.
    fn peer_writing_within(write_timeout: Duration) -> HttpPeer {
        let mut peer = HttpPeer::new("127.0.0.1:1", false, String::new()).unwrap();
        peer.options.read_timeout = Some(READ_TIMEOUT);
        peer.options.write_timeout = Some(write_timeout);
        peer
    }

    /// Proxy one h1 request (`head`, then `body`) to an h2 `origin` after reading its whole
    /// body first, as `request_filter` does, with `ctx` the adaptation to release; return
    /// the proxy's error, the adaptation left unreleased, and what the client was answered.
    async fn consumed_then_proxied(
        origin: Origin,
        head: &str,
        body: &[u8],
        ctx: Option<Bytes>,
    ) -> (Option<Box<Error>>, Option<Bytes>, String) {
        consumed_then_proxied_within(origin, head, body, ctx, None).await
    }

    /// [`consumed_then_proxied`] with the session's release bounded by `release_total`
    /// ([`Session::set_release_write_timeout`]).
    async fn consumed_then_proxied_within(
        origin: Origin,
        head: &str,
        body: &[u8],
        ctx: Option<Bytes>,
        release_total: Option<Duration>,
    ) -> (Option<Box<Error>>, Option<Bytes>, String) {
        let (_, error, unreleased, answer) = consumed_then_proxied_by(
            ReleaseAdapted::default(),
            stream_to(origin).await,
            head,
            body,
            ctx,
            release_total,
            READ_TIMEOUT,
        )
        .await;
        (error, unreleased, answer)
    }

    /// [`consumed_then_proxied_within`] through `proxy` on the upstream stream `h2s`, with
    /// each upstream write bounded by `write_timeout`, also returning whether the client's
    /// connection was left reusable.
    async fn consumed_then_proxied_by(
        proxy: ReleaseAdapted,
        mut h2s: Http2Session,
        head: &str,
        body: &[u8],
        mut ctx: Option<Bytes>,
        release_total: Option<Duration>,
        write_timeout: Duration,
    ) -> (bool, Option<Box<Error>>, Option<Bytes>, String) {
        let proxy = HttpProxy::new(proxy, Arc::new(ServerConf::default()));
        let (mut session, mut client_read, client_write) = consumed_session(head, body).await;
        session.set_release_write_timeout(release_total);
        let peer = peer_writing_within(write_timeout);
        let (reusable, error) = proxy
            .proxy_down_to_up(&mut session, &mut h2s, &peer, &mut ctx)
            .await;
        drop(session);
        let mut answer = Vec::new();
        let _ = client_read.read_to_end(&mut answer).await;
        drop(client_write);
        (
            reusable,
            error,
            ctx,
            String::from_utf8_lossy(&answer).into_owned(),
        )
    }

    /// An origin that stops granting window to a release and answers the upload early (a
    /// `413`) has refused the body, not the client: the release's write fails, the answer is
    /// delivered whole, and the client's connection stays reusable — its upload was read to
    /// its end before the dial, so there is nothing left on it to drain. Ordered, not raced:
    /// the origin answers only once the proxy has logged the release's failure, and the test
    /// asserts it was that signal, not the fallback, that let it answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_the_origin_stops_accepting_leaves_the_client_connection_reusable() {
        let upload = vec![b'u'; LARGE];
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LARGE}\r\n\r\n"
        );
        let proxy = ReleaseAdapted {
            name: "release-refused-early",
        };
        // Inside the read timeout, so a release that never fails is answered, not cut.
        let (h2s, notified) =
            refusing_origin(release_failure_logged(proxy.name), READ_TIMEOUT / 2).await;
        let (reusable, error, unreleased, answer) = consumed_then_proxied_by(
            proxy,
            h2s,
            &head,
            &upload,
            Some(Bytes::from(vec![b'Z'; LARGE])),
            None,
            Duration::from_millis(100),
        )
        .await;
        assert_eq!(
            notified.await,
            Ok(true),
            "the release's failure must be logged before the origin answers"
        );
        assert!(error.is_none(), "{error:?}");
        assert!(
            unreleased.is_none(),
            "the filter must be given its end-of-stream"
        );
        assert!(answer.starts_with("HTTP/1.1 413"), "{answer:.200}");
        assert!(answer.contains("too large"), "{answer:.200}");
        assert!(
            reusable,
            "the origin refused the body; the client's connection must stay reusable"
        );
    }

    /// A release that failed leaves its downstream watched: a client that leaves while the
    /// origin has not answered is let go at once, the attempt ending on the downstream's
    /// close — not held until the upstream read timeout, which also marks the whole upstream
    /// connection for shutdown.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_that_leaves_after_its_release_failed_is_let_go_at_once() {
        let upload = vec![b'u'; LARGE];
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LARGE}\r\n\r\n"
        );
        let proxy = ReleaseAdapted {
            name: "release-failed-client-leaves",
        };
        let failure_logged = release_failure_logged(proxy.name);
        let proxy = HttpProxy::new(proxy, Arc::new(ServerConf::default()));
        // An origin that answers only well past the read timeout.
        let (mut h2s, _) = refusing_origin(Arc::new(Notify::new()), READ_TIMEOUT * 20).await;
        let (mut session, client_read, client_write) = consumed_session(&head, &upload).await;
        let client = tokio::spawn(async move {
            let logged = tokio::time::timeout(READ_TIMEOUT * 4, failure_logged.notified())
                .await
                .is_ok();
            drop((client_read, client_write));
            logged
        });
        let peer = peer_writing_within(Duration::from_millis(100));
        let started = std::time::Instant::now();
        let (_, error) = proxy
            .proxy_down_to_up(
                &mut session,
                &mut h2s,
                &peer,
                &mut Some(Bytes::from(vec![b'Z'; LARGE])),
            )
            .await;
        let took = started.elapsed();
        assert!(
            client.await.unwrap(),
            "the client leaves once the release's failure is logged"
        );
        let error = error.expect("a client that left ends the attempt");
        assert_eq!(error.esource, ErrorSource::Downstream, "{error:?}");
        assert!(took < READ_TIMEOUT, "let go after {took:?}, not at once");
    }

    /// h2's default initial window: the connection's, in [`origin_sharing_its_window`].
    const H2_DEFAULT_WINDOW: usize = 65_535;
    /// The upload another stream sends on the connection a failed release shares: under
    /// one window, so it needs only what the failed release is handed back.
    const SECOND: usize = 32 * 1024;

    /// An h2 origin serving two streams on one connection, told apart by path, with each
    /// stream's window wider than any body here and the connection's left at h2's default:
    /// the connection is what a stream waits on, in one queue. The release at `/upload` is
    /// held unread, so it spends the connection's whole window and queues for more; once
    /// `release_on` is notified the bytes it holds are released — a connection
    /// `WINDOW_UPDATE` — and it is answered `413` once `/second`'s body has ended, or after
    /// `fallback`. `/second` is read and released as it arrives, and answered `200`.
    async fn origin_sharing_its_window(
        release_on: Arc<Notify>,
        fallback: Duration,
    ) -> ConnectionRef {
        let (client_io, server_io) = tokio::io::duplex(4 * LARGE);
        let second_ended = Arc::new(Notify::new());
        tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .initial_window_size(4 * LARGE as u32)
                .handshake(server_io)
                .await
                .unwrap();
            while let Some(Ok((request, mut respond))) = conn.accept().await {
                let (release_on, second_ended) = (release_on.clone(), second_ended.clone());
                tokio::spawn(async move {
                    let second = request.uri().path() == "/second";
                    let mut body = request.into_body();
                    let status = if second {
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                        second_ended.notify_one();
                        200
                    } else {
                        if tokio::time::timeout(fallback, release_on.notified())
                            .await
                            .is_ok()
                        {
                            let mut held = 0;
                            while held < H2_DEFAULT_WINDOW {
                                let Some(Ok(chunk)) = body.data().await else {
                                    break;
                                };
                                held += chunk.len();
                                let _ = body.flow_control().release_capacity(chunk.len());
                            }
                        }
                        let _ = tokio::time::timeout(fallback, second_ended.notified()).await;
                        413
                    };
                    let head = http::Response::builder().status(status).body(()).unwrap();
                    if let Ok(mut send) = respond.send_response(head, false) {
                        let _ = send.send_data(Bytes::from_static(b"answered"), true);
                    }
                });
            }
        });
        h2_connection_over(client_io, 2).await
    }

    /// A failed release hands back the window it reserved: when the origin grants the
    /// connection's window again, it goes to another stream on that connection still
    /// sending, not to the release that was given up — first in the connection's queue,
    /// it would hold the window unspent until its stream closed, starving every other
    /// upload on the connection. Ordered, not raced: the origin grants, and the second
    /// upload starts, only once the proxy has logged the release's failure, so the release
    /// queued first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_release_hands_its_window_to_the_other_streams_on_its_connection() {
        let upload = vec![b'u'; LARGE];
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LARGE}\r\n\r\n"
        );
        let proxy = ReleaseAdapted {
            name: "release-failed-window-handed-back",
        };
        let origin_grants = release_failure_logged(proxy.name);
        let second_starts = release_failure_logged(proxy.name);
        let conn = origin_sharing_its_window(origin_grants, READ_TIMEOUT / 2).await;
        let released = conn.spawn_stream().await.unwrap().expect("a stream slot");
        let mut second = conn
            .spawn_stream()
            .await
            .unwrap()
            .expect("a second stream slot");
        let second_upload = async move {
            let logged = tokio::time::timeout(READ_TIMEOUT, second_starts.notified())
                .await
                .is_ok();
            let mut req = RequestHeader::build("POST", b"/second", None).unwrap();
            req.insert_header("Host", "example.com").unwrap();
            second.write_request_header(Box::new(req), false).unwrap();
            let sent = tokio::time::timeout(
                READ_TIMEOUT / 2,
                second.write_request_body(Bytes::from(vec![b's'; SECOND]), true),
            )
            .await;
            // Held until the release's attempt is over, so the stream is never reset.
            (logged, sent, second)
        };
        let ((logged, sent, _second), (_, error, _, answer)) = tokio::join!(
            second_upload,
            consumed_then_proxied_by(
                proxy,
                released,
                &head,
                &upload,
                Some(Bytes::from(vec![b'Z'; LARGE])),
                None,
                Duration::from_millis(100),
            )
        );
        assert!(logged, "the release's failure must be logged");
        assert!(
            matches!(sent, Ok(Ok(()))),
            "the second upload must be granted the window the failed release held: {sent:?}"
        );
        assert!(error.is_none(), "{error:?}");
        assert!(answer.starts_with("HTTP/1.1 413"), "{answer:.200}");
    }

    /// Run a second proxy attempt for an upload of `len` bytes that the first attempt read
    /// whole with retry buffering on, against an origin that answers once it has the whole
    /// body; return the proxy's error and what the client was answered.
    async fn attempt_after_body_was_read(len: usize) -> (Option<Box<Error>>, String) {
        let proxy = HttpProxy::new(ReleaseAdapted::default(), Arc::new(ServerConf::default()));
        let (client, server) = tokio::io::duplex(4 * LARGE);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        // Chunked: with a `Content-Length` the h2 library itself refuses to end a stream short of
        // it, so only a body with no declared length depends on the proxy not ending it.
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n{len:x}\r\n"
        );
        client_write.write_all(head.as_bytes()).await.unwrap();
        client_write.write_all(&vec![b'u'; len]).await.unwrap();
        client_write.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session
            .read_request()
            .await
            .expect("the request head parses");
        session.as_mut().enable_retry_buffering();
        while session
            .read_request_body()
            .await
            .expect("the request body reads")
            .is_some()
        {}
        assert!(session.as_mut().is_body_done());

        let mut h2s = stream_to(Origin::Echo).await;
        let mut peer = HttpPeer::new("127.0.0.1:1", false, String::new()).unwrap();
        peer.options.read_timeout = Some(READ_TIMEOUT);
        peer.options.write_timeout = Some(READ_TIMEOUT);
        let (_, error) = proxy
            .proxy_down_to_up(&mut session, &mut h2s, &peer, &mut None)
            .await;
        drop(session);
        let mut answer = Vec::new();
        let _ = client_read.read_to_end(&mut answer).await;
        drop(client_write);
        (error, String::from_utf8_lossy(&answer).into_owned())
    }

    /// A body a previous attempt consumed past what the retry buffer could keep is lost, so
    /// the next attempt must not end the stream: the origin would answer an upload it never
    /// received as complete and empty.
    #[tokio::test]
    async fn a_body_lost_past_a_truncated_retry_buffer_is_not_ended_on_h2() {
        let (error, answer) = attempt_after_body_was_read(64 * 1024 + 1).await;
        assert!(error.is_some(), "the attempt must fail, answered: {answer}");
        assert!(
            !answer.starts_with("HTTP/1.1 200"),
            "the origin must not answer the lost body as complete: {answer}"
        );
    }

    /// The control for the test above: a body the retry buffer kept whole is replayed and
    /// ended, so the failure there is the truncation's effect and not an attempt that ends
    /// nothing.
    #[tokio::test]
    async fn a_body_the_retry_buffer_kept_is_replayed_and_ended_on_h2() {
        let (error, answer) = attempt_after_body_was_read(16).await;
        assert!(error.is_none(), "{error:?}");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.contains(&"u".repeat(16)), "{answer}");
    }

    /// A body `request_filter` read whole, before the upstream was dialled, still reaches
    /// an h2 upstream — as the filter's adaptation, released at its end-of-stream — rather
    /// than leaving the stream with HEADERS and no DATA until its read timeout.
    #[tokio::test]
    async fn a_body_a_filter_consumed_is_released_to_an_h2_upstream() {
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
            UPLOAD.len()
        );
        let (error, unreleased, answer) = consumed_then_proxied(
            Origin::Echo,
            &head,
            UPLOAD,
            Some(Bytes::from_static(ADAPTED)),
        )
        .await;
        assert!(error.is_none(), "{error:?}");
        assert!(
            unreleased.is_none(),
            "the filter must be given its end-of-stream"
        );
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(
            answer.contains("ADAPTED-BODY"),
            "the origin must receive the adaptation: {answer}"
        );
    }

    /// A release larger than the flow-control window goes out grant by grant, each one
    /// renewing the read timeout: an origin that reads it slowly — for longer than the read
    /// timeout, but never silent for that long — gets all of it and answers. Written in one
    /// piece, the release would renew nothing until its last byte, and the head read would
    /// be cut while the body was still moving.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_release_renews_the_read_timeout_as_the_origin_accepts_it() {
        let upload = vec![b'u'; LARGE];
        // Not a hex digit, so the chunk-size lines of the client's answer cannot add any.
        let adapted = Bytes::from(vec![b'Z'; LARGE]);
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LARGE}\r\n\r\n"
        );
        let started = std::time::Instant::now();
        let (error, unreleased, answer) =
            consumed_then_proxied(Origin::SlowEcho, &head, &upload, Some(adapted)).await;
        assert!(error.is_none(), "{error:?}");
        assert!(unreleased.is_none());
        assert!(
            started.elapsed() > READ_TIMEOUT,
            "the origin read for longer than one read timeout"
        );
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer:.200}");
        assert_eq!(
            answer.bytes().filter(|b| *b == b'Z').count(),
            LARGE,
            "the origin must receive the whole release"
        );
    }

    /// A release bounded by its session's total is cut there however often the origin
    /// grants: every grant here arrives a `PACE` after the last, well inside the per-grant
    /// write timeout and renewing the read timeout, and the whole release cannot arrive in
    /// six paces. It fails as a write timeout, at once — not a read timeout later, waiting
    /// on an answer the origin can never send for a body it was never given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_is_cut_at_its_total_however_often_the_origin_grants() {
        let upload = vec![b'u'; LARGE];
        let adapted = Bytes::from(vec![b'Z'; LARGE]);
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LARGE}\r\n\r\n"
        );
        let total = PACE * 6;
        let started = std::time::Instant::now();
        let (error, _, answer) = consumed_then_proxied_within(
            Origin::SlowEcho,
            &head,
            &upload,
            Some(adapted),
            Some(total),
        )
        .await;
        let error = error.expect("the release is cut");
        assert_eq!(error.etype(), &WriteTimedout, "as a write timeout: {error}");
        assert_eq!(
            error.esource(),
            &ErrorSource::Upstream,
            "the upstream's: {error}"
        );
        assert!(
            started.elapsed() < total + READ_TIMEOUT,
            "at its total, not a read timeout after it ({:?})",
            started.elapsed()
        );
        assert!(
            !answer.starts_with("HTTP/1.1 200"),
            "the origin must not be given the whole release: {answer:.200}"
        );
    }

    /// The control: a total the release fits inside cuts nothing, so the cut above is the
    /// total's and not a release that fails whatever it is given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_inside_its_total_is_given_all_of_it() {
        let upload = vec![b'u'; LARGE];
        let adapted = Bytes::from(vec![b'Z'; LARGE]);
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LARGE}\r\n\r\n"
        );
        let (error, _, answer) = consumed_then_proxied_within(
            Origin::SlowEcho,
            &head,
            &upload,
            Some(adapted),
            Some(Duration::from_secs(30)),
        )
        .await;
        assert!(error.is_none(), "{error:?}");
        assert_eq!(
            answer.bytes().filter(|b| *b == b'Z').count(),
            LARGE,
            "the origin must receive the whole release"
        );
    }

    /// The control: a bodyless request, whose END_STREAM went out with its header, is
    /// given no release after it — the filter is not asked for one, so no DATA can follow
    /// the end of the stream — and is answered.
    #[tokio::test]
    async fn a_bodyless_request_sends_no_data_after_its_header_ended_the_stream() {
        let head = "GET /page HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (error, unreleased, answer) =
            consumed_then_proxied(Origin::Echo, head, b"", Some(Bytes::from_static(ADAPTED))).await;
        assert!(error.is_none(), "{error:?}");
        assert_eq!(
            unreleased.as_deref(),
            Some(ADAPTED),
            "a bodyless request releases nothing"
        );
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
}
