//! The HTTP client both [`crate::client::InstanceClient`] and
//! [`crate::fetch::UpdateFetcher`] start from, and the certificates it
//! trusts.
//!
//! * **macOS, Windows and Linux.** reqwest's rustls backend with the OS
//!   trust store (`rustls-native-certs`), plus the PEM file in
//!   [`ClientOptions::ca_file`], if any.
//! * **iOS.** `rustls-native-certs` reads the Security framework on macOS
//!   only; on iOS it looks in the Linux locations (`openssl-probe`), finds
//!   nothing, and every `https://` instance failed its handshake with
//!   `UnknownIssuer`. There the client verifies through the system instead
//!   (`rustls-platform-verifier`: `SecTrust` with the SSL policy for the
//!   instance's name), so the phone's own trust applies: the system roots,
//!   a root the user installed in a configuration profile and turned on in
//!   Certificate Trust Settings, and Apple's rules for TLS server
//!   certificates. `ca_file` roots are added to the system's.
//! * **Android.** `rustls-native-certs` only knows the Linux locations
//!   there too, none of which exist on Android. Android keeps its trusted
//!   roots as one PEM file per certificate, named `<subject hash>.<n>`, in
//!   `ANDROID_CA_DIRS`: the Conscrypt module's copy since Android 14,
//!   which an update of the module can change, and the system image's
//!   before. The client reads the first of them that holds certificates.
//!   That is the set an app targeting Android 7 or later trusts by default;
//!   certificates the user installed are not in it, as they are not for
//!   such an app.
//!
//! A failed handshake is still [`ClientError::Transport`], so it is retried
//! like any network failure, but [`ClientError::is_certificate`] tells it
//! apart and its message says the certificate couldn't be verified.

use crate::client::{load_ca_file, ClientError, ClientOptions};
#[cfg(any(target_os = "android", test))]
use rustls::pki_types::pem::PemObject;
#[cfg(any(target_os = "android", target_os = "ios", test))]
use rustls::pki_types::CertificateDer;
use std::time::Duration;
use url::Url;

/// Where Android keeps the system's trusted CA certificates, newest first.
#[cfg(target_os = "android")]
const ANDROID_CA_DIRS: [&str; 2] = [
    // Android 14 and later: updated with the Conscrypt module.
    "/apex/com.android.conscrypt/cacerts",
    // Android 13 and earlier (on 14 and later a copy that may be stale).
    "/system/etc/security/cacerts",
];

/// A certificate file larger than this is skipped (Android's are about
/// 5 KiB: the certificate and a text dump of it).
#[cfg(any(target_os = "android", test))]
const MAX_CA_FILE: u64 = 64 * 1024;
/// At most this many files are read from one directory (Android ships
/// about 150).
#[cfg(any(target_os = "android", test))]
const MAX_CA_FILES: usize = 2048;

/// The builder every client of the instance starts from: no redirects, the
/// connect timeout, the `User-Agent`, `https_only` for an `https://`
/// instance, and the trusted certificates.
pub(crate) fn builder(
    base: &Url,
    opts: &ClientOptions,
) -> Result<reqwest::ClientBuilder, ClientError> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(opts.timeout.min(Duration::from_secs(15)))
        .user_agent(opts.user_agent())
        .https_only(base.scheme() == "https");
    let extra_roots = match &opts.ca_file {
        Some(path) => load_ca_file(path)?,
        None => Vec::new(),
    };
    #[cfg(target_os = "ios")]
    {
        // A whole rustls configuration, so reqwest's own (the
        // `rustls-native-certs` lookup, which finds nothing here) is not
        // built at all.
        b = b.use_preconfigured_tls(apple_tls_config(extra_roots)?);
    }
    #[cfg(not(target_os = "ios"))]
    for der in extra_roots {
        let cert =
            reqwest::Certificate::from_der(&der).map_err(|e| ClientError::Build(e.to_string()))?;
        b = b.add_root_certificate(cert);
    }
    #[cfg(target_os = "android")]
    {
        let roots = load_android_roots(&ANDROID_CA_DIRS.map(std::path::Path::new));
        if roots.is_empty() && base.scheme() == "https" {
            return Err(ClientError::Build(format!(
                "found no trusted certificates in {}",
                ANDROID_CA_DIRS.join(" or ")
            )));
        }
        // Not the openssl-probe lookup, which finds nothing here.
        b = b.tls_built_in_native_certs(false);
        for cert in roots {
            b = b.add_root_certificate(cert);
        }
    }
    Ok(b)
}

/// The TLS configuration reqwest would build, with the system's verifier
/// in place of a root store: ring, TLS 1.2 and 1.3, SNI, and ALPN
/// `http/1.1` (the client has no HTTP/2). `extra_roots` are trusted as well
/// as the system's, not instead of them.
#[cfg(target_os = "ios")]
fn apple_tls_config(
    extra_roots: Vec<CertificateDer<'static>>,
) -> Result<rustls::ClientConfig, ClientError> {
    use std::sync::Arc;
    let build = |e: rustls::Error| ClientError::Build(e.to_string());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        rustls_platform_verifier::Verifier::new_with_extra_roots(extra_roots, provider.clone())
            .map_err(build)?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(build)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// The certificates in the first of `dirs` that holds any (see the module
/// documentation). A file that can't be read or parsed is skipped, as the
/// platform skips it.
#[cfg(any(target_os = "android", test))]
pub(crate) fn load_android_roots(dirs: &[&std::path::Path]) -> Vec<reqwest::Certificate> {
    for dir in dirs {
        let certs = load_ca_dir(dir);
        if !certs.is_empty() {
            return certs;
        }
    }
    Vec::new()
}

/// Every certificate in the `<hash>.<n>` files of `dir`.
#[cfg(any(target_os = "android", test))]
fn load_ca_dir(dir: &std::path::Path) -> Vec<reqwest::Certificate> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_ca_file_name)
        })
        .collect();
    // The same order every time, whatever the directory's.
    names.sort();
    names.truncate(MAX_CA_FILES);
    let mut certs = Vec::new();
    for path in names {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_CA_FILE {
            continue;
        }
        let Ok(pem) = std::fs::read(&path) else {
            continue;
        };
        // The PEM block follows a text dump of the certificate; the parser
        // skips everything outside `-----BEGIN CERTIFICATE-----` blocks.
        for der in CertificateDer::pem_slice_iter(&pem).filter_map(Result::ok) {
            // reqwest refuses to build a client if any root fails to parse
            // as a trust anchor, so check each here and leave out the ones
            // rustls can't use.
            if rustls::RootCertStore::empty().add(der.clone()).is_err() {
                continue;
            }
            if let Ok(cert) = reqwest::Certificate::from_der(der.as_ref()) {
                certs.push(cert);
            }
        }
    }
    certs
}

/// `<8 hex digits>.<digits>`, as `c_rehash` names certificate files.
#[cfg(any(target_os = "android", test))]
fn is_ca_file_name(name: &str) -> bool {
    let Some((hash, n)) = name.split_once('.') else {
        return false;
    };
    hash.len() == 8
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && !n.is_empty()
        && n.len() <= 3
        && n.bytes().all(|b| b.is_ascii_digit())
}

/// The rustls error under a transport error, if the connection failed in
/// TLS. hyper-rustls hands it up inside `io::Error`s (two, today), whose
/// own `source` skips the error they wrap, so an `io::Error` is opened
/// with `get_ref` instead.
pub(crate) fn rustls_error(e: &reqwest::Error) -> Option<&rustls::Error> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    // A bound, in case a chain ever loops.
    for _ in 0..16 {
        let err = cur?;
        if let Some(r) = err.downcast_ref::<rustls::Error>() {
            return Some(r);
        }
        cur = match err.downcast_ref::<std::io::Error>() {
            Some(io) => io
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => err.source(),
        };
    }
    None
}

/// The instance's certificate (or its absence) failed verification.
pub(crate) fn is_certificate_error(e: &reqwest::Error) -> bool {
    matches!(
        rustls_error(e),
        Some(
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::NoCertificatesPresented
                | rustls::Error::InvalidCertRevocationList(_)
        )
    )
}

/// A certificate refused as expired or not valid yet, by this device's
/// clock.
fn is_out_of_date(e: &rustls::Error) -> bool {
    use rustls::CertificateError as C;
    matches!(
        e,
        rustls::Error::InvalidCertificate(
            C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. }
        )
    )
}

/// What a transport error says to a person: a certificate that couldn't be
/// verified, or the network failure with its innermost cause (reqwest's own
/// message is only "error sending request for url (…)").
pub(crate) fn describe_transport(e: &reqwest::Error) -> String {
    if is_certificate_error(e) {
        let err = rustls_error(e);
        let why = err.map(ToString::to_string).unwrap_or_default();
        // Judged by this device's clock, which may be the thing that's
        // wrong: no answer got through to correct it.
        let dates = if err.is_some_and(is_out_of_date) {
            "; if this device's date and time are wrong, set them right"
        } else {
            ""
        };
        return format!("couldn't verify the instance's certificate ({why}){dates}");
    }
    let mut cause: Option<String> = None;
    let mut cur = std::error::Error::source(e);
    while let Some(err) = cur {
        cause = Some(err.to_string());
        cur = err.source();
    }
    match cause {
        Some(c) if !c.is_empty() => format!("network error talking to the instance: {e}: {c}"),
        _ => format!("network error talking to the instance: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InstanceClient;
    use faro_core::clock::SystemClock;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A CA and a `localhost` certificate it issued.
    struct Pki {
        ca_pem: String,
        leaf: CertificateDer<'static>,
        leaf_key: Vec<u8>,
    }

    fn pki() -> Pki {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(DnType::CommonName, "Faro test root");
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        Pki {
            ca_pem: ca.pem(),
            leaf: leaf.der().clone(),
            leaf_key: leaf_key.serialize_der(),
        }
    }

    /// A directory laid out as Android's `cacerts`: the CA as `<hash>.0`
    /// with the PEM block between text dumps, and files the loader must
    /// skip (another name, garbage, one too large).
    fn android_dir(pki: &Pki) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let body = format!(
            "Certificate:\n    Data:\n        Version: 3 (0x2)\n        Subject: CN = Faro test root\n\
             {}Certificate:\n    Signature Algorithm: ecdsa-with-SHA256\n\
             SHA1 Fingerprint=00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33\n",
            pki.ca_pem
        );
        std::fs::write(dir.path().join("5ed36f99.0"), body).unwrap();
        std::fs::write(dir.path().join("README"), &pki.ca_pem).unwrap();
        std::fs::write(
            dir.path().join("00000000.0"),
            "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let mut big = pki.ca_pem.clone();
        big.push_str(&"#".repeat(MAX_CA_FILE as usize));
        std::fs::write(dir.path().join("11111111.0"), big).unwrap();
        dir
    }

    /// Serves `200 {}` over TLS with `pki`'s `localhost` certificate.
    async fn tls_server(pki: &Pki) -> u16 {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key.clone())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        port
    }

    #[test]
    fn reads_an_android_ca_directory() {
        let pki = pki();
        let dir = android_dir(&pki);
        let missing = dir.path().join("missing");
        let empty = tempfile::tempdir().unwrap();
        // The first directory that holds certificates wins; missing and
        // empty ones are passed over; only the `<hash>.0` file that parses
        // is read.
        let roots = load_android_roots(&[&missing, empty.path(), dir.path()]);
        assert_eq!(roots.len(), 1);
        assert!(load_android_roots(&[&missing, empty.path()]).is_empty());
    }

    #[tokio::test]
    async fn android_roots_verify_the_instance() {
        let pki = pki();
        let dir = android_dir(&pki);
        let port = tls_server(&pki).await;
        let url = format!("https://localhost:{port}/");

        let mut b = reqwest::Client::builder().tls_built_in_native_certs(false);
        for cert in load_android_roots(&[dir.path()]) {
            b = b.add_root_certificate(cert);
        }
        let resp = b.build().unwrap().get(&url).send().await.unwrap();
        assert_eq!(resp.status(), 200);

        // Without them, as on Android before: the handshake fails, and it
        // says so.
        let client = reqwest::Client::builder()
            .tls_built_in_native_certs(false)
            .build()
            .unwrap();
        let e = client.get(&url).send().await.unwrap_err();
        assert!(is_certificate_error(&e), "{e:?}");
    }

    #[tokio::test]
    async fn a_certificate_failure_is_named() {
        let pki = pki();
        let port = tls_server(&pki).await;
        let base = Url::parse(&format!("https://localhost:{port}/")).unwrap();
        let clock = Arc::new(SystemClock::new());

        // Not trusted: the OS store doesn't know the test root.
        let client =
            InstanceClient::new(base.clone(), clock.clone(), &ClientOptions::default()).unwrap();
        let e = client.well_known().await.unwrap_err();
        assert!(e.is_certificate(), "{e:?}");
        assert!(e.is_transient());
        assert_eq!(e.failure(), crate::Failure::Certificate);
        let m = e.to_string();
        assert!(
            m.starts_with("couldn't verify the instance's certificate"),
            "{m}"
        );
        assert!(!m.contains("network error"), "{m}");

        // Trusted through `ca_file`: the handshake succeeds, and `{}` isn't
        // a well-known document.
        let ca = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca.path(), &pki.ca_pem).unwrap();
        let opts = ClientOptions {
            ca_file: Some(ca.path().to_owned()),
            ..ClientOptions::default()
        };
        let client = InstanceClient::new(base, clock, &opts).unwrap();
        let e = client.well_known().await.unwrap_err();
        assert!(matches!(e, ClientError::Json(_)), "{e:?}");
    }

    /// A certificate that isn't valid yet by this device's clock (as when
    /// the clock is far behind): the message says the date may be wrong.
    /// An untrusted one says nothing of dates.
    #[tokio::test]
    async fn a_certificate_out_of_date_points_at_the_clock() {
        let good = pki();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        leaf.not_before = rcgen::date_time_ymd(2099, 1, 1);
        leaf.not_after = rcgen::date_time_ymd(2100, 1, 1);
        let leaf = leaf.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let future = Pki {
            ca_pem: ca.pem(),
            leaf: leaf.der().clone(),
            leaf_key: leaf_key.serialize_der(),
        };
        for (pki, dates) in [(&future, true), (&good, false)] {
            let port = tls_server(pki).await;
            let base = Url::parse(&format!("https://localhost:{port}/")).unwrap();
            let ca = tempfile::NamedTempFile::new().unwrap();
            // Only the out-of-date one's root is trusted.
            std::fs::write(ca.path(), &future.ca_pem).unwrap();
            let opts = ClientOptions {
                ca_file: Some(ca.path().to_owned()),
                ..ClientOptions::default()
            };
            let client = InstanceClient::new(base, Arc::new(SystemClock::new()), &opts).unwrap();
            let e = client.well_known().await.unwrap_err();
            assert!(e.is_certificate(), "{e:?}");
            let m = e.to_string();
            assert_eq!(m.contains("date and time are wrong"), dates, "{m}");
        }
    }

    /// A `localhost` certificate signed by its own key: refused by the
    /// platform's trust (on iOS, by `SecTrust`), and named.
    #[tokio::test]
    async fn a_self_signed_certificate_is_refused() {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pki = Pki {
            ca_pem: cert.pem(),
            leaf: cert.der().clone(),
            leaf_key: key.serialize_der(),
        };
        let port = tls_server(&pki).await;
        let base = Url::parse(&format!("https://localhost:{port}/")).unwrap();
        let client = InstanceClient::new(
            base,
            Arc::new(SystemClock::new()),
            &ClientOptions::default(),
        )
        .unwrap();
        let e = client.well_known().await.unwrap_err();
        assert!(e.is_certificate(), "{e:?}");
        let m = e.to_string();
        assert!(
            m.starts_with("couldn't verify the instance's certificate"),
            "{m}"
        );
    }

    #[tokio::test]
    async fn a_network_failure_names_its_cause() {
        // A port nothing listens on.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let base = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let client = InstanceClient::new(
            base,
            Arc::new(SystemClock::new()),
            &ClientOptions::default(),
        )
        .unwrap();
        let e = client.well_known().await.unwrap_err();
        assert!(!e.is_certificate());
        assert_eq!(e.failure(), crate::Failure::Network);
        let m = e.to_string();
        assert!(
            m.starts_with("network error talking to the instance"),
            "{m}"
        );
        // reqwest's own message is only "error sending request for url";
        // the cause (refused) follows it.
        assert!(m.matches(':').count() >= 2, "{m}");
    }

    /// A public `https://` host, through the builder every client starts
    /// from and nothing but the platform's trust. It needs the network, so
    /// it is ignored; run it on the target being checked, for example on an
    /// iOS Simulator (DEVELOPMENT.md, "TLS on the iPhone"):
    ///
    /// ```text
    /// cargo test -p faro-client --lib -- --ignored trusts_a_public_host
    /// ```
    ///
    /// `FARO_TLS_PROBE_URL` names another host.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn trusts_a_public_host() {
        let url =
            std::env::var("FARO_TLS_PROBE_URL").unwrap_or_else(|_| "https://example.com/".into());
        let base = Url::parse(&url).unwrap();
        let client = builder(&base, &ClientOptions::default())
            .unwrap()
            .build()
            .unwrap();
        match client.get(base).send().await {
            Ok(resp) => println!("{url}: {}", resp.status()),
            Err(e) => panic!("{url}: {}", describe_transport(&e)),
        }
    }

    /// The other half of [`trusts_a_public_host`]: a public host with a
    /// self-signed certificate is refused, and named. Needs the network.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn refuses_a_public_self_signed_host() {
        let base = Url::parse("https://self-signed.badssl.com/").unwrap();
        let client = builder(&base, &ClientOptions::default())
            .unwrap()
            .build()
            .unwrap();
        let e = client.get(base.clone()).send().await.unwrap_err();
        println!("{base}: {}", describe_transport(&e));
        assert!(is_certificate_error(&e), "{e:?}");
    }

    #[test]
    fn android_file_names() {
        for ok in ["9d520b32.0", "a3418fda.1", "FFFFFFFF.12"] {
            assert!(is_ca_file_name(ok), "{ok}");
        }
        for bad in [
            "9d520b32",
            "9d520b3.0",
            "9d520b32.",
            "9d520b32.x",
            "ca.pem",
            "9d520b32.0.bak",
        ] {
            assert!(!is_ca_file_name(bad), "{bad}");
        }
    }
}
