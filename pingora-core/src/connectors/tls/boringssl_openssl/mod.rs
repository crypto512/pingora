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

use log::{debug, warn};
use pingora_error::{Error, ErrorType::*, OrErr, Result};
use std::net::IpAddr;
use std::sync::{Arc, Once};

use crate::connectors::tls::replace_leftmost_underscore;
use crate::connectors::ConnectorOptions;
use crate::protocols::tls::client::handshake;
use crate::protocols::tls::SslStream;
use crate::protocols::IO;
use crate::tls::ext::{
    add_host, clear_error_stack, ssl_add_chain_cert, ssl_ctx_refuse_insecure_legacy_servers,
    ssl_set_groups_list, ssl_set_renegotiate_mode_freely, ssl_set_verify_cert_store,
    ssl_use_certificate, ssl_use_private_key, ssl_use_second_key_share,
};
use crate::tls::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode, SslVersion};
use crate::tls::x509::store::X509StoreBuilder;
use crate::upstreams::peer::{Peer, ALPN};

pub type TlsConnector = SslConnector;

const CIPHER_LIST: &str = "AES-128-GCM-SHA256\
    :AES-256-GCM-SHA384\
    :CHACHA20-POLY1305-SHA256\
    :ECDHE-ECDSA-AES128-GCM-SHA256\
    :ECDHE-ECDSA-AES256-GCM-SHA384\
    :ECDHE-RSA-AES128-GCM-SHA256\
    :ECDHE-RSA-AES256-GCM-SHA384\
    :ECDHE-RSA-AES128-SHA\
    :ECDHE-RSA-AES256-SHA384\
    :AES128-GCM-SHA256\
    :AES256-GCM-SHA384\
    :AES128-SHA\
    :AES256-SHA\
    :DES-CBC3-SHA";

/**
 * Enabled signature algorithms for signing/verification (ECDSA).
 * As of 4/10/2023, the only addition to boringssl's defaults is ECDSA_SECP521R1_SHA512.
 *
 * N.B. BoringSSL 5.x uses case-sensitive parsing for signature algorithm names,
 * so these must be in lowercase wire format.
 */
const SIGALG_LIST: &str = "ecdsa_secp256r1_sha256\
    :rsa_pss_rsae_sha256\
    :rsa_pkcs1_sha256\
    :ecdsa_secp384r1_sha384\
    :rsa_pss_rsae_sha384\
    :rsa_pkcs1_sha384\
    :rsa_pss_rsae_sha512\
    :rsa_pkcs1_sha512\
    :rsa_pkcs1_sha1\
    :ecdsa_secp521r1_sha512";

/**
 * Enabled groups for key exchange: the post-quantum hybrid X25519MLKEM768 first, then the
 * classical curves, SECP521R1 beside boringssl's defaults.
 *
 * In TLSv1.3 boringssl sends a key share for the first post-quantum group and one for the first
 * classical group (its own pairing, whatever `second_keyshare` says): X25519MLKEM768 and X25519,
 * so a server with or without post-quantum support finds a share it accepts, with no extra round
 * trip. The order states the client's preference: post-quantum first.
 */
#[cfg(feature = "boringssl")]
const BORINGSSL_CURVES_LIST: &str = "X25519MLKEM768:X25519:P-256:P-384:P-521";

static INIT_CA_ENV: Once = Once::new();
fn init_ssl_cert_env_vars() {
    // this sets env vars to pick up the root certs
    // it is universal across openssl and boringssl
    // safety: although impossible to prove safe we assume it's safe since the call is
    // wrapped in a call_once and it's unlikely other threads are reading these vars
    INIT_CA_ENV.call_once(|| unsafe { openssl_probe::init_openssl_env_vars() });
}

#[derive(Clone)]
pub struct Connector {
    pub(crate) ctx: Arc<SslConnector>, // Arc to support clone
}

impl Connector {
    pub fn new(options: Option<ConnectorOptions>) -> Self {
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        // TODO: make these conf
        // Set supported ciphers.
        builder.set_cipher_list(CIPHER_LIST).unwrap();
        // Set supported signature algorithms and ECDH (key exchange) curves.
        builder.set_sigalgs_list(SIGALG_LIST).unwrap();
        #[cfg(feature = "boringssl")]
        builder.set_curves_list(BORINGSSL_CURVES_LIST).unwrap();
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        builder
            .set_min_proto_version(Some(SslVersion::TLS1))
            .unwrap();
        // A server without RFC 5746 secure renegotiation is refused (CVE-2009-3555).
        ssl_ctx_refuse_insecure_legacy_servers(&mut builder);
        if let Some(conf) = options.as_ref() {
            if let Some(verify_hook) = conf.tls_verify_hook.as_ref() {
                if conf.ca_file.is_some() {
                    warn!("ConnectorOptions::ca_file is ignored: tls_verify_hook decides the verification store");
                }
                // `SslConnector::builder` loaded the default verify paths: the hook starts
                // from an empty store, so the store is the hook's alone.
                builder.set_cert_store(X509StoreBuilder::new().unwrap().build());
                verify_hook(&mut builder);
            } else if let Some(ca_file_path) = conf.ca_file.as_ref() {
                builder.set_ca_file(ca_file_path).unwrap();
            } else {
                init_ssl_cert_env_vars();
                // load from default system wide trust location. (the name is misleading)
                builder.set_default_verify_paths().unwrap();
            }
            if let Some((cert, key)) = conf.cert_key_file.as_ref() {
                builder.set_certificate_chain_file(cert).unwrap();

                builder.set_private_key_file(key, SslFiletype::PEM).unwrap();
            }
            if conf.debug_ssl_keylog {
                // write TLS keys to file specified by SSLKEYLOGFILE if it exists
                if let Some(keylog) = std::env::var_os("SSLKEYLOGFILE").and_then(|path| {
                    std::fs::OpenOptions::new()
                        .append(true)
                        .create(true)
                        .open(path)
                        .ok()
                }) {
                    use std::io::Write;
                    builder.set_keylog_callback(move |_, line| {
                        let _ = writeln!(&keylog, "{}", line);
                    });
                }
            }
        } else {
            init_ssl_cert_env_vars();
            builder.set_default_verify_paths().unwrap();
        }

        Connector {
            ctx: Arc::new(builder.build()),
        }
    }
}

pub(crate) async fn connect<T, P>(
    stream: T,
    peer: &P,
    alpn_override: Option<ALPN>,
    tls_ctx: &SslConnector,
) -> Result<SslStream<T>>
where
    T: IO,
    P: Peer + Send + Sync,
{
    let mut ssl_conf = tls_ctx.configure().unwrap();

    ssl_set_renegotiate_mode_freely(&mut ssl_conf);

    // Set up CA/verify cert store
    // TODO: store X509Store in the peer directly
    if let Some(ca_list) = peer.get_ca() {
        let mut store_builder = X509StoreBuilder::new().unwrap();
        for ca in &***ca_list {
            store_builder.add_cert(ca.clone()).unwrap();
        }
        ssl_set_verify_cert_store(&mut ssl_conf, &store_builder.build())
            .or_err(InternalError, "failed to load cert store")?;
    }

    // Set up client cert/key
    if let Some(key_pair) = peer.get_client_cert_key() {
        debug!("setting client cert and key");
        ssl_use_certificate(&mut ssl_conf, key_pair.leaf())
            .or_err(InternalError, "invalid client cert")?;
        ssl_use_private_key(&mut ssl_conf, key_pair.key())
            .or_err(InternalError, "invalid client key")?;

        let intermediates = key_pair.intermediates();
        if !intermediates.is_empty() {
            debug!("adding intermediate certificates for mTLS chain");
            for int in intermediates {
                ssl_add_chain_cert(&mut ssl_conf, int)
                    .or_err(InternalError, "invalid intermediate client cert")?;
            }
        }
    }

    if let Some(curve) = peer.get_peer_options().and_then(|o| o.curves.as_deref()) {
        ssl_set_groups_list(&mut ssl_conf, curve).or_err(InternalError, "invalid curves")?;
    }

    // second_keyshare is default true
    if !peer.get_peer_options().is_none_or(|o| o.second_keyshare) {
        ssl_use_second_key_share(&mut ssl_conf, false);
    }

    // disable verification if sni does not exist
    // XXX: verify on empty string cause null string seg fault
    let verify_mode = if peer.sni().is_empty() {
        ssl_conf.set_use_server_name_indication(false);
        /* NOTE: technically we can still verify who signs the cert but turn it off to be
        consistent with nginx's behavior */
        SslVerifyMode::NONE
    } else if peer.verify_cert() {
        if peer.verify_hostname() {
            let verify_param = ssl_conf.param_mut();
            // An SNI that is an IP literal names the peer by address, so it must be
            // checked against the certificate's iPAddress SAN (X509_check_ip). The
            // host list is matched against dNSName SANs only (falling back to the
            // subject CN when the certificate carries no dNSName SAN), so adding the
            // literal there fails against any certificate that has both a dNSName SAN
            // and an iPAddress SAN. The two checks are ANDed by the verifier, so an
            // address peer sets the IP alone: a name-shaped `alternative_cn` could
            // never also match.
            match peer.sni().parse::<IpAddr>() {
                Ok(ip) => verify_param
                    .set_ip(ip)
                    .or_err(InternalError, "failed to set verify IP")?,
                Err(_) => {
                    add_host(verify_param, peer.sni())
                        .or_err(InternalError, "failed to add host")?;
                    // if sni had underscores in leftmost label replace and add
                    if let Some(sni_s) = replace_leftmost_underscore(peer.sni()) {
                        add_host(verify_param, sni_s.as_ref()).unwrap();
                    }
                    if let Some(alt_cn) = peer.alternative_cn() {
                        if !alt_cn.is_empty() {
                            add_host(verify_param, alt_cn).unwrap();
                            // if alt_cn had underscores in leftmost label replace and add
                            if let Some(alt_cn_s) = replace_leftmost_underscore(alt_cn) {
                                add_host(verify_param, alt_cn_s.as_ref()).unwrap();
                            }
                        }
                    }
                }
            }
        }
        SslVerifyMode::PEER
    } else {
        SslVerifyMode::NONE
    };
    match peer.upstream_tls_verify_callback().cloned() {
        Some(callback) => {
            ssl_conf.set_verify_callback(verify_mode, move |ok, ctx| callback(ok, ctx))
        }
        None => ssl_conf.set_verify(verify_mode),
    }

    /*
       We always set set_verify_hostname(false) here because:
        - verify case.)  otherwise ssl.connect calls X509_VERIFY_PARAM_set1_host
                         which overrides the names added by add_host. Verify is
                         essentially on as long as the names are added.
        - off case.)    the non verify hostname case should have it disabled
    */
    ssl_conf.set_verify_hostname(false);

    if let Some(alpn) = alpn_override.as_ref().or(peer.get_alpn()) {
        ssl_conf.set_alpn_protos(alpn.to_wire_preference()).unwrap();
    }

    clear_error_stack();

    let complete_hook = peer
        .get_peer_options()
        .and_then(|o| o.upstream_tls_handshake_complete_hook.clone());
    let connect_future = handshake(ssl_conf, peer.sni(), stream, complete_hook);

    let mut stream = match peer.connection_timeout() {
        Some(t) => match pingora_timeout::timeout(t, connect_future).await {
            Ok(res) => res,
            Err(_) => Error::e_explain(
                ConnectTimedout,
                format!("connecting to server {}, timeout {:?}", peer, t),
            ),
        },
        None => connect_future.await,
    }?;
    if peer
        .get_peer_options()
        .is_some_and(|o| o.tls_write_coalescing)
    {
        stream.enable_write_coalescing();
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::tls::server::handshake as accept;
    use crate::protocols::tls::VerifyCallback;
    use crate::tls::pkey::PKey;
    use crate::tls::ssl::SslAcceptor;
    use crate::tls::x509::X509;
    use crate::upstreams::peer::{BasicPeer, HttpPeer};
    use std::sync::Mutex;
    use tokio::io::DuplexStream;

    // `verify-leaf.crt` is issued to `verify.test` by `verify-ca.crt`; both expire in 2126.
    const SNI: &str = "verify.test";

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/certs/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn peer(trust_ca: bool, callback: VerifyCallback) -> BasicPeer {
        let mut peer = BasicPeer::new("127.0.0.1:443");
        peer.sni = SNI.to_string();
        if trust_ca {
            let ca = X509::from_pem(&fixture("verify-ca.crt")).unwrap();
            peer.options.ca = Some(Arc::new(vec![ca].into_boxed_slice()));
        }
        peer.options.upstream_tls_verify_callback = Some(callback);
        peer
    }

    /// Returns a callback that records `(preverify_ok, depth, chain length)` for each call and
    /// returns `verdict(preverify_ok)`.
    fn recording(
        verdict: fn(bool) -> bool,
    ) -> (VerifyCallback, Arc<Mutex<Vec<(bool, u32, usize)>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let callback: VerifyCallback = Arc::new(move |ok, ctx| {
            let chain_len = ctx.chain().map_or(0, |c| c.len());
            recorded
                .lock()
                .unwrap()
                .push((ok, ctx.error_depth(), chain_len));
            verdict(ok)
        });
        (callback, calls)
    }

    /// Runs a TLS handshake from `connect` against a server presenting the fixture leaf.
    async fn handshake_with_fixture_server(peer: &BasicPeer) -> Result<()> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder
            .set_certificate(&X509::from_pem(&fixture("verify-leaf.crt")).unwrap())
            .unwrap();
        builder
            .set_private_key(&PKey::private_key_from_pem(&fixture("verify-leaf.key")).unwrap())
            .unwrap();
        let acceptor = builder.build();
        let (client, server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let _ = accept(&acceptor, server).await;
        });
        let connector = super::Connector::new(None);
        let result = connect(client, peer, None, &connector.ctx)
            .await
            .map(|_| ());
        server.abort();
        result
    }

    /// The origin leg offers post-quantum key exchange: a server accepting X25519MLKEM768 alone
    /// completes a handshake with the connector's own groups.
    #[cfg(feature = "boringssl")]
    #[tokio::test]
    async fn the_connector_offers_post_quantum_key_exchange() {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder
            .set_certificate(&X509::from_pem(&fixture("verify-leaf.crt")).unwrap())
            .unwrap();
        builder
            .set_private_key(&PKey::private_key_from_pem(&fixture("verify-leaf.key")).unwrap())
            .unwrap();
        builder.set_curves_list("X25519MLKEM768").unwrap();
        let acceptor = builder.build();
        let (client, server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let _ = accept(&acceptor, server).await;
        });
        let connector = super::Connector::new(None);
        let (callback, _) = recording(|ok| ok);
        let result = connect(client, &peer(true, callback), None, &connector.ctx).await;
        server.abort();
        let stream =
            result.expect("a server accepting X25519MLKEM768 alone completes the handshake");
        // Its share went in the first flight (boringssl sends the first post-quantum group's
        // share beside the first classical one's), not after a HelloRetryRequest.
        assert!(
            !stream.ssl().used_hello_retry_request(),
            "the X25519MLKEM768 share is sent in the ClientHello"
        );
    }

    /// The refusal of a server without RFC 5746 leaves a compliant TLS 1.2 server reachable:
    /// every other test here negotiates TLS 1.3, where renegotiation_info is not checked.
    #[tokio::test]
    async fn a_tls12_server_with_secure_renegotiation_is_reached() {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder
            .set_certificate(&X509::from_pem(&fixture("verify-leaf.crt")).unwrap())
            .unwrap();
        builder
            .set_private_key(&PKey::private_key_from_pem(&fixture("verify-leaf.key")).unwrap())
            .unwrap();
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        let acceptor = builder.build();
        let (client, server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let _ = accept(&acceptor, server).await;
        });
        let connector = super::Connector::new(None);
        let (callback, _) = recording(|ok| ok);
        let result = connect(client, &peer(true, callback), None, &connector.ctx).await;
        server.abort();
        let stream = result.expect("a TLS 1.2 server with renegotiation_info is reached");
        assert_eq!(stream.ssl().version_str(), "TLSv1.2");
    }

    /// A server without RFC 5746's renegotiation_info is refused at its ServerHello: a client
    /// cannot tell such a server from a man in the middle splicing its handshake in as a
    /// renegotiation (CVE-2009-3555), so the connector does not connect at all, as OpenSSL 3
    /// refuses by default. The server here answers the ClientHello with a TLS 1.2 ServerHello
    /// carrying no extension, the shape of a server that predates RFC 5746.
    #[tokio::test]
    async fn a_server_without_secure_renegotiation_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut client_hello = [0u8; 4096];
            let _ = server.read(&mut client_hello).await;
            // ServerHello: TLS 1.2, a fixed random, no session ID, TLS_RSA_WITH_AES_128_GCM_SHA256
            // (AES128-GCM-SHA256, which the connector offers), no compression, no extensions.
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[0x5a; 32]);
            body.extend_from_slice(&[0x00, 0x00, 0x9c, 0x00]);
            let mut handshake = vec![0x02, 0x00, 0x00, body.len() as u8];
            handshake.extend_from_slice(&body);
            let mut record = vec![0x16, 0x03, 0x03, 0x00, handshake.len() as u8];
            record.extend_from_slice(&handshake);
            let _ = server.write_all(&record).await;
            // Held open: a client that went on would wait for the certificate, not fail.
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let connector = super::Connector::new(None);
        let (callback, _) = recording(|ok| ok);
        let mut peer = peer(true, callback);
        peer.options.connection_timeout = Some(std::time::Duration::from_secs(2));
        let err = connect(client, &peer, None, &connector.ctx)
            .await
            .expect_err("a server without renegotiation_info is refused");
        server.abort();
        assert!(
            err.to_string()
                .contains("UNSAFE_LEGACY_RENEGOTIATION_DISABLED")
                || err
                    .to_string()
                    .contains("unsafe legacy renegotiation disabled"),
            "refused for its missing renegotiation_info, not another reason: {err}"
        );
    }

    #[tokio::test]
    async fn verify_callback_observes_verified_chain() {
        let (callback, calls) = recording(|ok| ok);
        handshake_with_fixture_server(&peer(true, callback))
            .await
            .unwrap();

        // the CA, then the leaf, each with the whole chain built
        assert_eq!(*calls.lock().unwrap(), [(true, 1, 2), (true, 0, 2)]);
    }

    #[tokio::test]
    async fn verify_callback_can_reject_verified_chain() {
        let (callback, calls) = recording(|_| false);
        let err = handshake_with_fixture_server(&peer(true, callback))
            .await
            .unwrap_err();

        // verification stops at the rejected CA
        assert_eq!(*calls.lock().unwrap(), [(true, 1, 2)]);
        assert!(err.to_string().contains("TLS connect() failed"), "{err}");
    }

    #[tokio::test]
    async fn verify_callback_runs_when_verification_is_off() {
        let (callback, calls) = recording(|_| false);
        let mut peer = peer(false, callback);
        peer.options.verify_cert = false;
        // the CA is not trusted, and even rejecting cannot fail the handshake
        handshake_with_fixture_server(&peer).await.unwrap();

        // the leaf's issuer is missing
        assert_eq!(*calls.lock().unwrap(), [(false, 0, 1)]);
    }

    #[tokio::test]
    async fn verify_callback_sees_hostname_mismatch_once() {
        let (callback, calls) = recording(|ok| ok);
        let mut peer = peer(true, callback);
        peer.sni = "other.test".to_string();
        handshake_with_fixture_server(&peer).await.unwrap_err();

        // the hostname is checked before the chain's signatures, so the leaf fails without an
        // earlier successful call
        assert_eq!(*calls.lock().unwrap(), [(false, 0, 2)]);
    }

    #[tokio::test]
    async fn verify_callback_runs_without_sni() {
        let (callback, calls) = recording(|ok| ok);
        let mut peer = peer(true, callback);
        peer.sni.clear();
        handshake_with_fixture_server(&peer).await.unwrap();

        assert_eq!(*calls.lock().unwrap(), [(true, 1, 2), (true, 0, 2)]);
    }

    /// Connects to `peer` with the default connector, with a local TLS server on the other end
    /// of a duplex, and returns the client's stream.
    async fn connect_locally(peer: &HttpPeer) -> SslStream<DuplexStream> {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        let dir = env!("CARGO_MANIFEST_DIR");
        acceptor
            .set_certificate_chain_file(format!("{dir}/tests/keys/server.crt"))
            .unwrap();
        acceptor
            .set_private_key_file(format!("{dir}/tests/keys/key.pem"), SslFiletype::PEM)
            .unwrap();
        let acceptor = acceptor.build();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { accept(&acceptor, server_io).await.unwrap() });

        let connector = Connector::new(None);
        let stream = connect(client_io, peer, None, &connector.ctx)
            .await
            .unwrap();
        server.await.unwrap();
        stream
    }

    #[tokio::test]
    async fn upstream_streams_coalesce_writes_only_when_the_peer_enables_it() {
        let mut peer = HttpPeer::new("127.0.0.1:443", true, "pingora.org".into()).unwrap();
        peer.options.verify_cert = false;
        assert!(!connect_locally(&peer).await.write_coalescing());

        peer.options.tls_write_coalescing = true;
        assert!(connect_locally(&peer).await.write_coalescing());
    }
}
