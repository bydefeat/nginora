//! Regression test suite for all Wave 3B `nginora-admin` security remediations:
//! - `NGN-SEC-001`: Real OpenSSL TLS 1.2+ & mTLS handshake on remote/TLS `admin_api` TCP listeners,
//!   verified peer certificate DN/OU RBAC extraction, private key `0600` & keypair check.
//! - `NGN-SEC-015` & `NGN-SEC-042`: Unified `ControlPlaneCoordinator` signal entry points
//!   (`reload_from_disk_signal`, `prepare_tier2_upgrade`, `rollback_signal`, `with_hooks_and_overlay`)
//!   preserving `RuntimeOverlay` and honoring `CompileOptions` (`-p`, `-g`, `--strict`).
//! - `NGN-SEC-016`: `.conf` injection prevention on `POST /v1/upstreams/{name}/servers` and safe
//!   token quoting/escaping in `render_config_as_conf` (`format_conf_token`).
//! - `NGN-SEC-017` & `NGN-SEC-048`: Full `nginora_config::validate_ir` semantic/security validation
//!   on JSON IR payloads and `CompileOptions::for_api_push()` (`allow_includes: false`) on `.conf`.
//! - `NGN-SEC-031`, `NGN-SEC-033`, `NGN-SEC-075`: CSPRNG `O_EXCL`/`O_NOFOLLOW` `0600` overlay state
//!   persistence (rejecting symlinks), lazy non-blocking async overlay loading, atomic `0700` UDS
//!   staging directory (`bind` -> `chmod` -> `rename`), and `localhost:<port>` normalization.
//! - `NGN-SEC-037`: Real X.509 certificate + private key pair & SAN validation in
//!   `DefaultRuntimeHooks::upload_cert` and survival across `POST /v1/config/reload`.
//! - `NGN-SEC-038` & `NGN-SEC-039`: Cross-origin CSRF & DNS-rebinding middleware, `Cache-Control: no-store`
//!   + `X-Content-Type-Options: nosniff` headers, and per-route `64 KiB` / `1 MiB` body limits.
//! - `NGN-SEC-040`: SSRF & Control Plane socket isolation on `POST /v1/upstreams/{name}/servers`.
//! - `NGN-SEC-052`, `NGN-SEC-063`, `NGN-SEC-072`: Fixed-length SHA-256 `subtle::ConstantTimeEq`
//!   auth failing closed (`401`) on `None` peer, RustCrypto `sha2` length-prefixed `v2` audit hash
//!   chain with restart tail resumption, and `422` validation failure audit logging.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, to_bytes};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use nginora_admin::{
    ActorIdentity, AdminApiConfig, AdminBindTarget, AdminServer, AuditListResponse, AuditLog,
    AuditRecordInput, AuthConfig, BearerTokenSpec, CertListResponse, ConnectionPeer,
    ControlPlaneCoordinator, DefaultRuntimeHooks, ErrorEnvelope, Role, RuntimeOverlay,
    RuntimeSnapshot, ValidationResponse, build_admin_ssl_acceptor, format_conf_token,
    render_config_as_conf,
};
use nginora_config::{
    AcmeChallenge, AcmeConfig, CompileOptions, ListenConfig, LocationConfig, LocationModifier,
    MetricsConfig, NginoraConfig, ReloadTier, SecretString, ServerConfig, UpstreamConfig,
    UpstreamServerConfig, WafConfig, WafMode, WafRuleset,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{Ssl, SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_path(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "nginora-admin-sec-{}-{n}-{label}",
        std::process::id()
    ))
}

fn is_sandbox_perm_err(msg: &str) -> bool {
    msg.contains("Operation not permitted") || msg.contains("Permission denied")
}

struct TestPki {
    ca_cert: X509,
    ca_key: PKey<Private>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    viewer_cert: X509,
    viewer_key: PKey<Private>,
    admin_cert: X509,
    admin_key: PKey<Private>,
    untrusted_cert: X509,
    untrusted_key: PKey<Private>,
}

fn generate_test_pki() -> Result<TestPki, Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;

    // Trusted Root CA
    let ca_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut ca_name_b = X509NameBuilder::new()?;
    ca_name_b.append_entry_by_nid(Nid::COMMONNAME, "Nginora Control Plane Root CA")?;
    let ca_name = ca_name_b.build();
    let mut ca_b = X509::builder()?;
    ca_b.set_version(2)?;
    let s1 = BigNum::from_u32(1)?.to_asn1_integer()?;
    ca_b.set_serial_number(&s1)?;
    ca_b.set_subject_name(&ca_name)?;
    ca_b.set_issuer_name(&ca_name)?;
    ca_b.set_pubkey(&ca_key)?;
    ca_b.set_not_before(&not_before)?;
    ca_b.set_not_after(&not_after)?;
    ca_b.append_extension(BasicConstraints::new().critical().ca().build()?)?;
    ca_b.sign(&ca_key, MessageDigest::sha256())?;
    let ca_cert = ca_b.build();

    // Server leaf cert (`SAN: DNS:localhost, IP:127.0.0.1`)
    let srv_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut srv_name_b = X509NameBuilder::new()?;
    srv_name_b.append_entry_by_nid(Nid::COMMONNAME, "localhost")?;
    let srv_name = srv_name_b.build();
    let mut srv_b = X509::builder()?;
    srv_b.set_version(2)?;
    let s2 = BigNum::from_u32(2)?.to_asn1_integer()?;
    srv_b.set_serial_number(&s2)?;
    srv_b.set_subject_name(&srv_name)?;
    srv_b.set_issuer_name(&ca_name)?;
    srv_b.set_pubkey(&srv_key)?;
    srv_b.set_not_before(&not_before)?;
    srv_b.set_not_after(&not_after)?;
    let san = {
        let ctx = srv_b.x509v3_context(Some(&ca_cert), None);
        SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&ctx)?
    };
    srv_b.append_extension(san)?;
    srv_b.sign(&ca_key, MessageDigest::sha256())?;
    let srv_cert = srv_b.build();

    // Client cert 1: `CN=dash, OU=viewers` -> Role::Viewer
    let viewer_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut v_name_b = X509NameBuilder::new()?;
    v_name_b.append_entry_by_nid(Nid::COMMONNAME, "dash")?;
    v_name_b.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "viewers")?;
    let v_name = v_name_b.build();
    let mut v_b = X509::builder()?;
    v_b.set_version(2)?;
    let s3 = BigNum::from_u32(3)?.to_asn1_integer()?;
    v_b.set_serial_number(&s3)?;
    v_b.set_subject_name(&v_name)?;
    v_b.set_issuer_name(&ca_name)?;
    v_b.set_pubkey(&viewer_key)?;
    v_b.set_not_before(&not_before)?;
    v_b.set_not_after(&not_after)?;
    v_b.sign(&ca_key, MessageDigest::sha256())?;
    let viewer_cert = v_b.build();

    // Client cert 2: `CN=sre, OU=admins` -> Role::Admin
    let admin_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut a_name_b = X509NameBuilder::new()?;
    a_name_b.append_entry_by_nid(Nid::COMMONNAME, "sre")?;
    a_name_b.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "admins")?;
    let a_name = a_name_b.build();
    let mut a_b = X509::builder()?;
    a_b.set_version(2)?;
    let s4 = BigNum::from_u32(4)?.to_asn1_integer()?;
    a_b.set_serial_number(&s4)?;
    a_b.set_subject_name(&a_name)?;
    a_b.set_issuer_name(&ca_name)?;
    a_b.set_pubkey(&admin_key)?;
    a_b.set_not_before(&not_before)?;
    a_b.set_not_after(&not_after)?;
    a_b.sign(&ca_key, MessageDigest::sha256())?;
    let admin_cert = a_b.build();

    // Untrusted rogue CA + client cert (`OU=admins` signed by wrong CA!)
    let rogue_ca_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut r_name_b = X509NameBuilder::new()?;
    r_name_b.append_entry_by_nid(Nid::COMMONNAME, "Rogue Attacker")?;
    r_name_b.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "admins")?;
    let r_name = r_name_b.build();
    let untrusted_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut u_b = X509::builder()?;
    u_b.set_version(2)?;
    let s5 = BigNum::from_u32(5)?.to_asn1_integer()?;
    u_b.set_serial_number(&s5)?;
    u_b.set_subject_name(&r_name)?;
    u_b.set_issuer_name(&r_name)?;
    u_b.set_pubkey(&untrusted_key)?;
    u_b.set_not_before(&not_before)?;
    u_b.set_not_after(&not_after)?;
    u_b.sign(&rogue_ca_key, MessageDigest::sha256())?;
    let untrusted_cert = u_b.build();

    Ok(TestPki {
        ca_cert,
        ca_key,
        server_cert_pem: srv_cert.to_pem()?,
        server_key_pem: srv_key.private_key_to_pem_pkcs8()?,
        viewer_cert,
        viewer_key,
        admin_cert,
        admin_key,
        untrusted_cert,
        untrusted_key,
    })
}

fn generate_domain_cert_pem(dns_san: &str) -> Result<(String, String), Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let pkey = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut nb = X509NameBuilder::new()?;
    nb.append_entry_by_nid(Nid::COMMONNAME, dns_san)?;
    let name = nb.build();
    let mut b = X509::builder()?;
    b.set_version(2)?;
    let serial = BigNum::from_u32(77)?.to_asn1_integer()?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;
    b.set_serial_number(&serial)?;
    b.set_subject_name(&name)?;
    b.set_issuer_name(&name)?;
    b.set_pubkey(&pkey)?;
    b.set_not_before(&not_before)?;
    b.set_not_after(&not_after)?;
    let san = {
        let ctx = b.x509v3_context(None, None);
        SubjectAlternativeName::new().dns(dns_san).build(&ctx)?
    };
    b.append_extension(san)?;
    b.sign(&pkey, MessageDigest::sha256())?;
    let cert = b.build();
    Ok((
        String::from_utf8(cert.to_pem()?)?,
        String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?,
    ))
}

fn valid_base_config() -> NginoraConfig {
    let mut cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            email: "sec@example.com".to_owned(),
            challenge: AcmeChallenge::TlsAlpn01,
            ..AcmeConfig::default()
        }),
        metrics: Some(MetricsConfig {
            listen: "127.0.0.1:9100".to_owned(),
            path: "/metrics".to_owned(),
        }),
        ..NginoraConfig::default()
    };
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::Block,
        ruleset: WafRuleset::CrsCore,
        ..WafConfig::default()
    });
    cfg.http.upstreams.insert(
        "api_backend".to_owned(),
        UpstreamConfig {
            name: "api_backend".to_owned(),
            servers: vec![UpstreamServerConfig {
                addr: "198.51.100.10:8080".to_owned(),
                weight: 1,
                ..UpstreamServerConfig::default()
            }],
            ..UpstreamConfig::default()
        },
    );
    let mut srv = ServerConfig::default();
    srv.listens.push(ListenConfig {
        addr: "0.0.0.0:443".to_owned(),
        ssl: true,
        http2: true,
        default_server: true,
        ..ListenConfig::default()
    });
    srv.server_names = vec!["api.example.com".to_owned()];
    srv.locations.push(LocationConfig {
        modifier: LocationModifier::Prefix,
        pattern: "/".to_owned(),
        proxy_pass: Some("http://api_backend".to_owned()),
        ..LocationConfig::default()
    });
    cfg.http.servers.push(srv);
    cfg
}

fn admin_cfg_with_tokens() -> AdminApiConfig {
    AdminApiConfig {
        listen: "127.0.0.1:9443".to_owned(),
        bearer_tokens: vec![
            SecretString::new("viewer:tok-viewer-sec"),
            SecretString::new("operator:tok-operator-sec"),
            SecretString::new("admin:tok-admin-sec"),
        ],
        allow_api_config_push: true,
        rollback_history_size: 8,
        ..AdminApiConfig::default()
    }
}

#[tokio::test]
async fn sec_001_real_tls_and_mtls_handshake_rejects_plaintext_untrusted_and_enforces_cert_rbac()
-> TestResult {
    let pki = generate_test_pki()?;
    let ca_path = unique_tmp_path("ca.pem");
    let cert_path = unique_tmp_path("server-cert.pem");
    let key_path = unique_tmp_path("server-key.pem");
    let key_symlink = unique_tmp_path("server-key-link.pem");

    std::fs::write(&ca_path, pki.ca_cert.to_pem()?)?;
    std::fs::write(&cert_path, &pki.server_cert_pem)?;
    std::fs::write(&key_path, &pki.server_key_pem)?;

    // 1. Missing ssl_certificate -> rejected!
    let missing_cert_cfg = AdminApiConfig {
        ssl: true,
        ..AdminApiConfig::default()
    };
    assert!(build_admin_ssl_acceptor(&missing_cert_cfg).is_err());

    // 2. World-readable (0644) private key -> rejected!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))?;
        let insecure_key_cfg = AdminApiConfig {
            ssl: true,
            ssl_certificate: Some(cert_path.display().to_string()),
            ssl_certificate_key: Some(SecretString::new(key_path.display().to_string())),
            ..AdminApiConfig::default()
        };
        assert!(build_admin_ssl_acceptor(&insecure_key_cfg).is_err());

        // Harden to 0600, then verify symlink key is ALSO rejected!
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
        std::os::unix::fs::symlink(&key_path, &key_symlink)?;
        let symlink_key_cfg = AdminApiConfig {
            ssl: true,
            ssl_certificate: Some(cert_path.display().to_string()),
            ssl_certificate_key: Some(SecretString::new(key_symlink.display().to_string())),
            ..AdminApiConfig::default()
        };
        assert!(build_admin_ssl_acceptor(&symlink_key_cfg).is_err());
    }

    // 3. Mismatched cert + key (using CA private key with server leaf cert) -> rejected!
    let wrong_key_path = unique_tmp_path("wrong-key.pem");
    std::fs::write(&wrong_key_path, pki.ca_key.private_key_to_pem_pkcs8()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrong_key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let mismatch_cfg = AdminApiConfig {
        ssl: true,
        ssl_certificate: Some(cert_path.display().to_string()),
        ssl_certificate_key: Some(SecretString::new(wrong_key_path.display().to_string())),
        ..AdminApiConfig::default()
    };
    assert!(build_admin_ssl_acceptor(&mismatch_cfg).is_err());

    // 4. Valid TLS 1.2+ + mTLS (`ssl_verify_client: true`) configuration
    let mtls_cfg = AdminApiConfig {
        listen: "0.0.0.0:9443".to_owned(),
        ssl: true,
        ssl_certificate: Some(cert_path.display().to_string()),
        ssl_certificate_key: Some(SecretString::new(key_path.display().to_string())),
        ssl_client_certificate: Some(ca_path.display().to_string()),
        ssl_verify_client: true,
        ..AdminApiConfig::default()
    };
    let acceptor = Arc::new(build_admin_ssl_acceptor(&mtls_cfg)?);
    let snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        mtls_cfg,
        None,
    ));

    // 4a. Plaintext HTTP sent to TLS endpoint MUST fail handshake and execute zero routes
    {
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            srv.serve_tls_io(server_io, "198.51.100.50:40001".to_owned(), &acc)
                .await;
        });
        let _ = client_io
            .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = client_io.read_to_end(&mut buf).await;
        srv_task.await?;
        let text = String::from_utf8_lossy(&buf);
        assert!(
            !text.contains("HTTP/1.1 200"),
            "plaintext HTTP must never succeed on TLS listener"
        );
    }

    // 4b. TLS client WITHOUT client certificate MUST fail mTLS handshake
    {
        let mut cb = SslConnector::builder(SslMethod::tls_client())?;
        cb.cert_store_mut().add_cert(pki.ca_cert.clone())?;
        cb.set_verify(SslVerifyMode::PEER);
        let no_cert_connector = cb.build();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            srv.serve_tls_io(server_io, "198.51.100.50:40002".to_owned(), &acc)
                .await;
        });
        let ssl: Ssl = no_cert_connector.configure()?.into_ssl("localhost")?;
        let mut tls_client = tokio_openssl::SslStream::new(ssl, client_io)?;
        let hs = Pin::new(&mut tls_client).connect().await;
        if hs.is_ok() {
            // In TLS 1.3, post-ServerHello client cert rejection surfaces on first read/write
            let _ = tls_client
                .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            let read_res = tls_client.read_to_end(&mut buf).await;
            assert!(read_res.is_err() || buf.is_empty());
        }
        drop(tls_client);
        srv_task.await?;
    }

    // 4c. TLS client with UNTRUSTED rogue client cert (`OU=admins` signed by rogue CA) MUST fail!
    {
        let mut cb = SslConnector::builder(SslMethod::tls_client())?;
        cb.cert_store_mut().add_cert(pki.ca_cert.clone())?;
        cb.set_verify(SslVerifyMode::PEER);
        cb.set_certificate(&pki.untrusted_cert)?;
        cb.set_private_key(&pki.untrusted_key)?;
        let rogue_connector = cb.build();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            srv.serve_tls_io(server_io, "198.51.100.50:40003".to_owned(), &acc)
                .await;
        });
        let ssl: Ssl = rogue_connector.configure()?.into_ssl("localhost")?;
        let mut tls_client = tokio_openssl::SslStream::new(ssl, client_io)?;
        let hs = Pin::new(&mut tls_client).connect().await;
        if hs.is_ok() {
            let _ = tls_client
                .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            let read_res = tls_client.read_to_end(&mut buf).await;
            assert!(read_res.is_err() || buf.is_empty());
        }
        drop(tls_client);
        srv_task.await?;
    }

    // 4d. Trusted client cert `CN=dash, OU=viewers` -> Role::Viewer (200 on GET, 403 on POST reload)
    {
        let mut cb = SslConnector::builder(SslMethod::tls_client())?;
        cb.cert_store_mut().add_cert(pki.ca_cert.clone())?;
        cb.set_verify(SslVerifyMode::PEER);
        cb.set_certificate(&pki.viewer_cert)?;
        cb.set_private_key(&pki.viewer_key)?;
        let viewer_connector = cb.build();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            srv.serve_tls_io(server_io, "198.51.100.50:40004".to_owned(), &acc)
                .await;
        });
        let ssl: Ssl = viewer_connector.configure()?.into_ssl("localhost")?;
        let mut tls_client = tokio_openssl::SslStream::new(ssl, client_io)?;
        Pin::new(&mut tls_client).connect().await?;
        tls_client
            .write_all(
                b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nX-Nginora-Admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let mut resp = Vec::new();
        tls_client.read_to_end(&mut resp).await?;
        srv_task.await?;
        assert!(String::from_utf8(resp)?.starts_with("HTTP/1.1 403 Forbidden"));
    }

    // 4e. Trusted client cert `CN=sre, OU=admins` -> Role::Admin (200 on POST reload, advances epoch!)
    {
        let mut cb = SslConnector::builder(SslMethod::tls_client())?;
        cb.cert_store_mut().add_cert(pki.ca_cert.clone())?;
        cb.set_verify(SslVerifyMode::PEER);
        cb.set_certificate(&pki.admin_cert)?;
        cb.set_private_key(&pki.admin_key)?;
        let admin_connector = cb.build();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            srv.serve_tls_io(server_io, "198.51.100.50:40005".to_owned(), &acc)
                .await;
        });
        let ssl: Ssl = admin_connector.configure()?.into_ssl("localhost")?;
        let mut tls_client = tokio_openssl::SslStream::new(ssl, client_io)?;
        Pin::new(&mut tls_client).connect().await?;
        tls_client
            .write_all(
                b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nX-Nginora-Admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let mut resp = Vec::new();
        tls_client.read_to_end(&mut resp).await?;
        srv_task.await?;
        let resp_str = String::from_utf8(resp)?;
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK for OU=admins client cert, got: {resp_str}"
        );
        assert_eq!(snap.load().epoch, 2);
    }

    let _ = std::fs::remove_file(&ca_path);
    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_file(&key_symlink);
    let _ = std::fs::remove_file(&wrong_key_path);
    Ok(())
}

#[tokio::test]
async fn sec_015_and_042_unified_signal_coordinator_preserves_overlay_and_honors_compile_options()
-> TestResult {
    let conf_path = unique_tmp_path("nginora.conf");
    let initial_conf = r#"
events {
    worker_connections 1024;
}
http {
    waf {
        mode block;
        ruleset crs_core;
    }
    upstream api_backend {
        server 198.51.100.10:8080;
    }
    server {
        listen 127.0.0.1:8080 default_server;
        server_name api.example.com;
        location / {
            proxy_pass http://api_backend;
        }
    }
}
"#;
    std::fs::write(&conf_path, initial_conf)?;

    let compile_opts = CompileOptions {
        prefix_dir: Some(std::env::temp_dir()),
        global_directives: Some("pid /tmp/nginora-custom-flag.pid;".to_owned()),
        strict: true,
        allow_includes: true,
        ..CompileOptions::default()
    };
    let compiled = nginora_config::validate_file_with_options(&conf_path, &compile_opts)
        .map_err(|f| format!("validate_file_with_options failed: {:?}", f.diagnostics))?;
    assert_eq!(
        compiled.output.config.main.pid,
        "/tmp/nginora-custom-flag.pid"
    );

    let snap = RuntimeSnapshot::bootstrap(1, compiled.output.config).into_shared();
    let hooks = Arc::new(DefaultRuntimeHooks::new().with_compile_options(compile_opts));
    let coord = Arc::new(ControlPlaneCoordinator::with_hooks(
        Arc::clone(&snap),
        admin_cfg_with_tokens(),
        Some(conf_path.clone()),
        hooks,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();

    // 1. Operator adds dynamic WAF IP ban (`203.0.113.88/32`) -> epoch 2
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(AUTHORIZATION, "Bearer tok-operator-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"cidr":"203.0.113.88/32","ttl_seconds":3600,"reason":"incident-42"}"#,
        ))?;
    let resp = router.clone().oneshot(req).await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(snap.load().epoch, 2);

    // 2. Edit disk `.conf` (Tier-1 change: `server_tokens on;`) and invoke `reload_from_disk_signal()`
    let updated_conf = initial_conf.replacen("http {", "http {\n    server_tokens on;", 1);
    std::fs::write(&conf_path, &updated_conf)?;

    let (signal_reload, signal_diff) = coord.reload_from_disk_signal().await?;
    assert_eq!(signal_reload.epoch, 3);
    assert_eq!(signal_reload.tier, ReloadTier::Tier1Soft);
    assert_eq!(signal_diff.tier, ReloadTier::Tier1Soft);

    // Verify:
    // (a) Disk Tier-1 change (`server_tokens on;`) is active
    // (b) CLI `-g "pid /tmp/nginora-custom-flag.pid;"` (`NGN-SEC-042`) was honored!
    // (c) Dynamic `RuntimeOverlay` WAF ban (`203.0.113.88/32`) was NOT wiped by SIGHUP (`NGN-SEC-015`)!
    let snap3 = snap.load_full();
    assert!(snap3.config.http.server_tokens);
    assert_eq!(snap3.config.main.pid, "/tmp/nginora-custom-flag.pid");
    let active_overlay = coord.current_overlay().await;
    assert!(active_overlay.ip_bans.contains_key("203.0.113.88/32"));
    assert_eq!(coord.waf_status().await.active_bans, 1);

    // 3. Edit disk `.conf` with Tier-2 listener change (`listen 127.0.0.1:9090`):
    //    `reload_from_disk_signal` rejects with `NGN-E0401`, while `prepare_tier2_upgrade` returns
    //    both the validated candidate config AND the active `RuntimeOverlay` for handoff!
    let tier2_conf = updated_conf.replacen("127.0.0.1:8080", "127.0.0.1:9090", 1);
    std::fs::write(&conf_path, &tier2_conf)?;
    let err = coord
        .reload_from_disk_signal()
        .await
        .err()
        .ok_or("expected NGN-E0401")?;
    assert_eq!(err.to_envelope().error.code, "NGN-E0401");
    assert_eq!(snap.load().epoch, 3);

    let (tier2_cfg, handoff_overlay, diff) = coord.prepare_tier2_upgrade().await?;
    assert_eq!(diff.tier, ReloadTier::Tier2Upgrade);
    assert_eq!(tier2_cfg.main.pid, "/tmp/nginora-custom-flag.pid");
    assert!(handoff_overlay.ip_bans.contains_key("203.0.113.88/32"));

    // 4. `SIGUSR1` unified `rollback_signal(None)` rolls back epoch 3 -> epoch 4 cleanly
    let rb = coord.rollback_signal(None).await?;
    assert_eq!(rb.epoch, 4);
    assert!(!snap.load().config.http.server_tokens);
    assert!(
        coord
            .current_overlay()
            .await
            .ip_bans
            .contains_key("203.0.113.88/32")
    );

    let _ = std::fs::remove_file(&conf_path);
    Ok(())
}

#[tokio::test]
async fn sec_016_017_040_048_conf_injection_json_ir_validation_api_no_include_and_ssrf_guards()
-> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        admin_cfg_with_tokens(),
        None,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();

    // --- NGN-SEC-016: `.conf` injection via dynamic upstream address rejected + safe renderer ---
    for injected_addr in [
        "198.51.100.5:8080;\n}\nadmin_api {\nlisten 0.0.0.0:9999;",
        "198.51.100.5:8080 weight=99",
        "\"198.51.100.5:8080\"",
        "198.51.100.5:8080\r\n#injected",
    ] {
        let payload = serde_json::json!({ "addr": injected_addr, "weight": 1 }).to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/upstreams/api_backend/servers")
            .header(AUTHORIZATION, "Bearer tok-admin-sec")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload))?;
        let resp = router.clone().oneshot(req).await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "injection payload '{injected_addr}' must be rejected with 422"
        );
    }

    // Safe `.conf` token escaping even if synthetic IR fields contain metacharacters
    let quoted = format_conf_token("bad; }\nadmin_api { listen 0.0.0.0:9999; } #");
    assert!(quoted.starts_with('"') && quoted.ends_with('"'));
    assert!(!quoted.contains('\n'));
    let mut synthetic_cfg = valid_base_config();
    synthetic_cfg.main.pid = "/tmp/weird; }\nadmin_api { listen 0.0.0.0:9999; }.pid".to_owned();
    let rendered_conf = render_config_as_conf(&synthetic_cfg);
    let reparsed =
        nginora_config::compile_from_str_with_options(&rendered_conf, &CompileOptions::default())
            .map_err(|f| format!("compile_from_str_with_options failed: {:?}", f.diagnostics))?;
    assert!(
        reparsed.output.config.admin_api.is_none(),
        "escaped token must never inject a top-level admin_api block into rendered .conf"
    );
    assert_eq!(
        reparsed.output.config.main.pid,
        "/tmp/weird; }\nadmin_api { listen 0.0.0.0:9999; }.pid"
    );

    // --- NGN-SEC-017: JSON IR validation catches semantic/security violations ---
    let mut bad_json_cfg = valid_base_config();
    bad_json_cfg.admin_api = Some(AdminApiConfig {
        listen: "0.0.0.0:9443".to_owned(),
        ssl: false,
        ..AdminApiConfig::default()
    });
    let bad_json_str = serde_json::to_string(&bad_json_cfg)?;

    let val_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/validate")
        .header(AUTHORIZATION, "Bearer tok-viewer-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(bad_json_str.clone()))?;
    let val_resp = router.clone().oneshot(val_req).await?;
    assert_eq!(val_resp.status(), StatusCode::OK);
    let val_body: ValidationResponse =
        serde_json::from_slice(&to_bytes(val_resp.into_body(), usize::MAX).await?)?;
    assert!(!val_body.valid);
    assert!(val_body.errors.iter().any(|e| e.code == "NGN-E0140"));

    let rel_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(bad_json_str))?;
    let rel_resp = router.clone().oneshot(rel_req).await?;
    assert_eq!(rel_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // --- NGN-SEC-048: API-pushed `.conf` blocks `include` filesystem reads ---
    let pushed_conf_with_include = r#"
include "/etc/passwd";
events { worker_connections 1024; }
http {}
"#;
    let inc_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/validate")
        .header(AUTHORIZATION, "Bearer tok-viewer-sec")
        .header(CONTENT_TYPE, "text/x-nginx-conf")
        .body(Body::from(pushed_conf_with_include))?;
    let inc_resp = router.clone().oneshot(inc_req).await?;
    let inc_val: ValidationResponse =
        serde_json::from_slice(&to_bytes(inc_resp.into_body(), usize::MAX).await?)?;
    assert!(!inc_val.valid);
    assert!(inc_val.errors.iter().any(|e| e.code == "NGN-E0101"));

    // --- NGN-SEC-040: SSRF & Control Plane socket isolation on `add_upstream_server` ---
    for ssrf_target in [
        "169.254.169.254:80",
        "[::ffff:169.254.169.254]:80",
        "[fe80::1]:8080",
        "0.0.0.0:80",
        "metadata.google.internal:80",
        "127.0.0.1:9443", // admin_api.listen
        "127.0.0.1:9100", // metrics.listen
        "127.0.0.1:8080", // default_upstream_deny_cidrs (127.0.0.0/8)
        "10.0.0.5:8080",  // default_upstream_deny_cidrs (10.0.0.0/8)
        "localhost:8080",
        "unix:/run/nginora/admin.sock",
        "unix:/run/nginora/upgrade.sock",
        "unix:/var/run/docker.sock",
        "unix:/tmp/../etc/nginora.sock",
    ] {
        let payload = serde_json::json!({ "addr": ssrf_target, "weight": 1 }).to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/upstreams/api_backend/servers")
            .header(AUTHORIZATION, "Bearer tok-operator-sec")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload))?;
        let resp = router.clone().oneshot(req).await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "SSRF / control-plane target '{ssrf_target}' must be blocked with 422"
        );
    }

    // Legitimate external/routable backend succeeds (`201 Created`)
    let ok_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/upstreams/api_backend/servers")
        .header(AUTHORIZATION, "Bearer tok-operator-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"addr":"198.51.100.25:8080","weight":2}"#))?;
    let ok_resp = router.oneshot(ok_req).await?;
    assert_eq!(ok_resp.status(), StatusCode::CREATED);

    Ok(())
}

#[tokio::test]
async fn sec_031_033_075_atomic_overlay_symlink_guard_uds_staging_and_localhost_norm() -> TestResult
{
    // 1. NGN-SEC-075: `localhost:<port>` normalizes to `127.0.0.1:<port>`
    let target = AdminBindTarget::from_config("localhost:9443", None, false)?;
    assert_eq!(
        target,
        AdminBindTarget::Tcp {
            addr: "127.0.0.1:9443".parse()?,
            ssl: false,
        }
    );

    // 2. NGN-SEC-031: Symlink planted at `overlay_state_file` MUST NOT clobber victim file
    let victim_path = unique_tmp_path("victim-secret.txt");
    let symlink_overlay = unique_tmp_path("overlay-link.json");
    std::fs::write(&victim_path, "IMMUTABLE_VICTIM_CONTENT")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim_path, &symlink_overlay)?;

    let mut symlink_admin_cfg = admin_cfg_with_tokens();
    symlink_admin_cfg.overlay_state_file = Some(symlink_overlay.display().to_string());
    let snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord_bad = Arc::new(ControlPlaneCoordinator::new(snap, symlink_admin_cfg, None));
    let router_bad = AdminServer::new(coord_bad).router();

    let ban_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(AUTHORIZATION, "Bearer tok-operator-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"cidr":"203.0.113.1/32","ttl_seconds":60,"reason":"test"}"#,
        ))?;
    let ban_resp = router_bad.oneshot(ban_req).await?;
    assert_eq!(ban_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        std::fs::read_to_string(&victim_path)?,
        "IMMUTABLE_VICTIM_CONTENT"
    );

    // 3. NGN-SEC-031 + NGN-SEC-075: Clean `overlay_state_file` is written atomically with `0600`
    //    and lazily loaded via `spawn_blocking` on a fresh `ControlPlaneCoordinator`!
    let clean_overlay_path = unique_tmp_path("clean-overlay.json");
    let mut clean_admin_cfg = admin_cfg_with_tokens();
    clean_admin_cfg.overlay_state_file = Some(clean_overlay_path.display().to_string());
    let snap_clean = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord_clean = Arc::new(ControlPlaneCoordinator::new(
        snap_clean,
        clean_admin_cfg.clone(),
        None,
    ));
    let router_clean = AdminServer::new(coord_clean).router();
    let ok_ban = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(AUTHORIZATION, "Bearer tok-operator-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"cidr":"203.0.113.99/32","ttl_seconds":3600,"reason":"persisted"}"#,
        ))?;
    assert_eq!(
        router_clean.oneshot(ok_ban).await?.status(),
        StatusCode::CREATED
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&clean_overlay_path)?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "overlay.json must be mode 0600, got {mode:04o}"
        );
    }

    // Re-instantiate coordinator over persisted `clean_overlay_path`: lazy non-blocking load restores ban!
    let snap_restarted = RuntimeSnapshot::bootstrap(10, valid_base_config()).into_shared();
    let coord_restarted = Arc::new(ControlPlaneCoordinator::with_hooks_and_overlay(
        snap_restarted,
        clean_admin_cfg,
        None,
        RuntimeOverlay::default(),
        Arc::new(DefaultRuntimeHooks::new()),
    ));
    let restored_overlay = coord_restarted.current_overlay().await;
    assert!(restored_overlay.ip_bans.contains_key("203.0.113.99/32"));

    // 4. NGN-SEC-033: Symlink at UDS target path is refused without unlinking victim; clean UDS
    //    uses atomic `0700` staging dir with `0660` permissions!
    let sock_symlink = unique_tmp_path("symlink-admin.sock");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim_path, &sock_symlink)?;
    let uds_snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let uds_coord = Arc::new(ControlPlaneCoordinator::new(
        uds_snap,
        admin_cfg_with_tokens(),
        None,
    ));
    let symlink_bind_res = AdminServer::new(Arc::clone(&uds_coord))
        .spawn_unix(sock_symlink.clone(), 0o660)
        .await;
    assert!(symlink_bind_res.is_err());
    assert_eq!(
        std::fs::read_to_string(&victim_path)?,
        "IMMUTABLE_VICTIM_CONTENT"
    );

    let clean_sock_dir = unique_tmp_path("uds-dir");
    let clean_sock = clean_sock_dir.join("admin.sock");
    match AdminServer::new(uds_coord)
        .spawn_unix(clean_sock.clone(), 0o660)
        .await
    {
        Ok(handle) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let sock_mode =
                    std::fs::symlink_metadata(&clean_sock)?.permissions().mode() & 0o777;
                assert_eq!(sock_mode, 0o660);
                // Ensure staging `.s-*` directory was already removed
                for entry in std::fs::read_dir(&clean_sock_dir)? {
                    let entry = entry?;
                    assert!(
                        !entry.file_name().to_string_lossy().starts_with(".s-"),
                        "staging directory must be cleaned up immediately after rename"
                    );
                }
            }
            handle.shutdown();
        }
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {}
        Err(err) => return Err(err.into()),
    }

    let _ = std::fs::remove_file(&symlink_overlay);
    let _ = std::fs::remove_file(&sock_symlink);
    let _ = std::fs::remove_file(&victim_path);
    let _ = std::fs::remove_file(&clean_overlay_path);
    let _ = std::fs::remove_file(&clean_sock);
    let _ = std::fs::remove_dir(&clean_sock_dir);
    Ok(())
}

#[tokio::test]
async fn sec_037_cert_upload_validation_and_reload_preservation() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let hooks = Arc::new(DefaultRuntimeHooks::new());
    let coord = Arc::new(ControlPlaneCoordinator::with_hooks(
        Arc::clone(&snap),
        admin_cfg_with_tokens(),
        None,
        Arc::clone(&hooks) as Arc<dyn nginora_admin::RuntimeHooks>,
    ));
    let router = AdminServer::new(coord).router();

    // 1. Synthetic / malformed PEM -> 422 (NEVER 201 `"uploaded.local"`!)
    let stub_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/certs/upload")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"fullchain_pem":"-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----","privkey_pem":"-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----","domains":["api.example.com"]}"#,
        ))?;
    assert_eq!(
        router.clone().oneshot(stub_req).await?.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // 2. Mismatched cert + key -> 422
    let (cert_a, _key_a) = generate_domain_cert_pem("api.example.com")?;
    let (_cert_b, key_b) = generate_domain_cert_pem("other.example.com")?;
    let mismatch_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/certs/upload")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "fullchain_pem": cert_a,
                "privkey_pem": key_b,
                "domains": ["api.example.com"],
            })
            .to_string(),
        ))?;
    assert_eq!(
        router.clone().oneshot(mismatch_req).await?.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // 3. Domain mismatch (`domains` claims `wrong.example.com`, SAN only has `api.example.com`) -> 422
    let (valid_cert, valid_key) = generate_domain_cert_pem("api.example.com")?;
    let domain_mismatch_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/certs/upload")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "fullchain_pem": valid_cert,
                "privkey_pem": valid_key,
                "domains": ["wrong.example.com"],
            })
            .to_string(),
        ))?;
    assert_eq!(
        router.clone().oneshot(domain_mismatch_req).await?.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // 4. Valid X.509 cert + matching key + matching SAN -> 201 Created AND survives reload!
    let ok_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/certs/upload")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "fullchain_pem": valid_cert,
                "privkey_pem": valid_key,
                "domains": ["api.example.com"],
            })
            .to_string(),
        ))?;
    assert_eq!(
        router.clone().oneshot(ok_req).await?.status(),
        StatusCode::CREATED
    );

    // Trigger config reload -> epoch advances and uploaded cert remains active in `RuntimeSnapshot`!
    let reload_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(reload_req).await?.status(),
        StatusCode::OK
    );

    let list_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/certs")
        .header(AUTHORIZATION, "Bearer tok-viewer-sec")
        .body(Body::empty())?;
    let list_resp = router.oneshot(list_req).await?;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let certs: CertListResponse =
        serde_json::from_slice(&to_bytes(list_resp.into_body(), usize::MAX).await?)?;
    assert_eq!(certs.certs.len(), 1);
    assert_eq!(certs.certs.first().map(|c| c.source.as_str()), Some("api"));
    assert!(
        hooks
            .compiler()
            .cert_store
            .load()
            .resolve_sni(Some("api.example.com"))
            .is_some()
    );

    Ok(())
}

#[tokio::test]
async fn sec_038_039_csrf_dns_rebinding_security_headers_and_body_limits() -> TestResult {
    let mut loopback_cfg = AdminApiConfig {
        listen: "127.0.0.1:9443".to_owned(),
        ..AdminApiConfig::default()
    };
    loopback_cfg.bearer_tokens.clear();
    let auth = AuthConfig {
        tokens: vec![BearerTokenSpec::new(
            SecretString::new("tok-admin-sec"),
            Role::Admin,
            "admin",
        )],
        uds_default_role: Role::Admin,
        uds_uid_roles: Vec::new(),
        allow_unauthenticated_loopback: true,
        require_mtls: false,
        mtls_default_role: Role::Viewer,
        mtls_subject_roles: Vec::new(),
    };
    let snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(snap, loopback_cfg, None).with_auth(auth));
    let router = AdminServer::new(coord).router();

    // 1. Response security headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`)
    let ok_get = Request::builder()
        .method(Method::GET)
        .uri("/v1/health")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .body(Body::empty())?;
    let ok_resp = router.clone().oneshot(ok_get).await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        ok_resp
            .headers()
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    // 2. Browser `Origin` header -> 403 Forbidden (`NGN-E0403`)
    let origin_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(ORIGIN, "https://evil.example")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(origin_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 3. Browser `Sec-Fetch-Site: cross-site` -> 403 Forbidden
    let sfs_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/status")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header("Sec-Fetch-Site", "cross-site")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(sfs_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 4. DNS Rebinding guard: Loopback TCP peer with non-loopback `Host` -> 403 Forbidden
    let mut rebind_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/health")
        .header(HOST, "rebind-attacker.example:9443")
        .body(Body::empty())?;
    rebind_req.extensions_mut().insert(ConnectionPeer::Tcp {
        remote_addr: "127.0.0.1:50000".to_owned(),
        mtls_client: None,
    });
    assert_eq!(
        router.clone().oneshot(rebind_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 5. Simple form `Content-Type: application/x-www-form-urlencoded` -> 403 Forbidden
    let form_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("cidr=203.0.113.1/32"))?;
    assert_eq!(
        router.clone().oneshot(form_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 6. Ambient loopback TCP `POST` (with empty `tokens` and `allow_unauthenticated_loopback: true`)
    //    without `Content-Type: application/json` or `X-Nginora-Admin` -> 403 Forbidden;
    //    WITH `X-Nginora-Admin: 1` -> 200 OK!
    let mut ambient_cfg = AdminApiConfig {
        listen: "127.0.0.1:9443".to_owned(),
        ..AdminApiConfig::default()
    };
    ambient_cfg.bearer_tokens.clear();
    let ambient_auth = AuthConfig {
        tokens: Vec::new(),
        uds_default_role: Role::Admin,
        uds_uid_roles: Vec::new(),
        allow_unauthenticated_loopback: true,
        require_mtls: false,
        mtls_default_role: Role::Viewer,
        mtls_subject_roles: Vec::new(),
    };
    let ambient_snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let ambient_coord = Arc::new(
        ControlPlaneCoordinator::new(ambient_snap, ambient_cfg, None).with_auth(ambient_auth),
    );
    let ambient_router = AdminServer::new(ambient_coord).router();

    let mut bare_tcp_post = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(HOST, "127.0.0.1:9443")
        .body(Body::empty())?;
    bare_tcp_post.extensions_mut().insert(ConnectionPeer::Tcp {
        remote_addr: "127.0.0.1:50001".to_owned(),
        mtls_client: None,
    });
    assert_eq!(
        ambient_router
            .clone()
            .oneshot(bare_tcp_post)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    let mut header_tcp_post = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(HOST, "127.0.0.1:9443")
        .header("X-Nginora-Admin", "1")
        .body(Body::empty())?;
    header_tcp_post
        .extensions_mut()
        .insert(ConnectionPeer::Tcp {
            remote_addr: "127.0.0.1:50002".to_owned(),
            mtls_client: None,
        });
    assert_eq!(
        ambient_router.oneshot(header_tcp_post).await?.status(),
        StatusCode::OK
    );

    // 7. NGN-SEC-039: Per-route body limits (64 KiB on `/v1/waf/bans`, 1 MiB on `/v1/config/validate`)
    let oversized_control = format!(
        r#"{{"cidr":"203.0.113.5/32","reason":"{}"}}"#,
        "A".repeat(70 * 1024)
    );
    let big_ban_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(oversized_control))?;
    assert_eq!(
        router.clone().oneshot(big_ban_req).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let oversized_conf = format!(
        "# {}\nevents {{}}\nhttp {{}}\n",
        "B".repeat(1024 * 1024 + 4096)
    );
    let big_val_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/validate")
        .header(AUTHORIZATION, "Bearer tok-admin-sec")
        .header(CONTENT_TYPE, "text/x-nginx-conf")
        .body(Body::from(oversized_conf))?;
    assert_eq!(
        router.oneshot(big_val_req).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    Ok(())
}

#[tokio::test]
async fn sec_052_063_072_constant_time_auth_fail_closed_none_peer_and_audit_chain_resumption()
-> TestResult {
    // 1. NGN-SEC-052: Empty `bearer_tokens` + `None` `ConnectionPeer` MUST fail closed (`401`)!
    let mut empty_tok_cfg = AdminApiConfig::default();
    empty_tok_cfg.bearer_tokens.clear();
    let snap = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord_no_tok = Arc::new(ControlPlaneCoordinator::new(snap, empty_tok_cfg, None));
    let router_no_tok = AdminServer::new(coord_no_tok).router();

    let unauth_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/health")
        .body(Body::empty())?;
    assert_eq!(
        router_no_tok.clone().oneshot(unauth_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // Empty / whitespace Bearer token config entry MUST NEVER authenticate empty `Bearer ` header
    let bad_tok_cfg = AdminApiConfig {
        bearer_tokens: vec![SecretString::new(""), SecretString::new("admin:   ")],
        ..AdminApiConfig::default()
    };
    let snap2 = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord_bad_tok = Arc::new(ControlPlaneCoordinator::new(snap2, bad_tok_cfg, None));
    let router_bad_tok = AdminServer::new(coord_bad_tok).router();
    let empty_bearer_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/health")
        .header(AUTHORIZATION, "Bearer ")
        .body(Body::empty())?;
    assert_eq!(
        router_bad_tok.oneshot(empty_bearer_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. NGN-SEC-063 & NGN-SEC-072: Audit log length-prefixed `v2` canonical hash, `pid` inclusion,
    //    and restart tail resumption across `AuditLog` instances!
    let audit_path = unique_tmp_path("resumed-audit.jsonl");
    let actor_with_pipes = ActorIdentity {
        role: Role::Admin,
        transport: "uds".to_owned(),
        subject: Some("uid=0|gid=0;injected".to_owned()),
        uid: Some(0),
        gid: Some(0),
        pid: Some(4242),
    };

    {
        let log1 = AuditLog::new(Some(audit_path.clone()));
        let e1 = log1
            .record(AuditRecordInput {
                actor: actor_with_pipes.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 201,
                prev_epoch: 1,
                new_epoch: 2,
                summary: "ban|with|pipes;and;semicolons".to_owned(),
            })
            .await?;
        let e2 = log1
            .record(AuditRecordInput {
                actor: actor_with_pipes.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/reload".to_owned(),
                status: 200,
                prev_epoch: 2,
                new_epoch: 3,
                summary: "reload #1".to_owned(),
            })
            .await?;
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
    }

    // Simulate process restart: open a brand-new `AuditLog` pointing at the same `audit_path`
    let log2 = AuditLog::new(Some(audit_path.clone()));
    let e3 = log2
        .record(AuditRecordInput {
            actor: actor_with_pipes,
            method: "PATCH".to_owned(),
            path: "/v1/waf/mode".to_owned(),
            status: 200,
            prev_epoch: 3,
            new_epoch: 4,
            summary: "post-restart entry".to_owned(),
        })
        .await?;
    assert_eq!(
        e3.seq, 3,
        "restarted AuditLog must resume sequence at 3 (not reset to 1)"
    );

    let disk_jsonl = std::fs::read_to_string(&audit_path)?;
    let verify = AuditLog::verify_jsonl_str(&disk_jsonl)?;
    assert!(verify.valid);
    assert_eq!(verify.checked_entries, 3);

    // Tampering `pid` from `4242` to `9999` MUST break `v2` hash verification!
    let tampered_pid = disk_jsonl.replacen("\"pid\":4242", "\"pid\":9999", 1);
    let verify_tampered = AuditLog::verify_jsonl_str(&tampered_pid)?;
    assert!(!verify_tampered.valid);
    assert_eq!(verify_tampered.first_invalid_seq, Some(1));

    // 3. NGN-SEC-063: Rejected `422` mutations in `create_waf_ban` and `patch_waf_mode` are audited!
    let audit_422_path = unique_tmp_path("audit-422.jsonl");
    let mut cfg_422 = admin_cfg_with_tokens();
    cfg_422.audit_log = Some(audit_422_path.display().to_string());
    let snap3 = RuntimeSnapshot::bootstrap(1, valid_base_config()).into_shared();
    let coord_422 = Arc::new(ControlPlaneCoordinator::new(snap3, cfg_422, None));
    let router_422 = AdminServer::new(coord_422).router();

    let bad_ban = Request::builder()
        .method(Method::POST)
        .uri("/v1/waf/bans")
        .header(AUTHORIZATION, "Bearer tok-operator-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"cidr":"not-an-ip-cidr"}"#))?;
    let bad_ban_resp = router_422.clone().oneshot(bad_ban).await?;
    assert_eq!(bad_ban_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let env: ErrorEnvelope =
        serde_json::from_slice(&to_bytes(bad_ban_resp.into_body(), usize::MAX).await?)?;
    assert_eq!(env.error.code, "NGN-E0103");

    let bad_mode = Request::builder()
        .method(Method::PATCH)
        .uri("/v1/waf/mode")
        .header(AUTHORIZATION, "Bearer tok-operator-sec")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"scope":"   ","mode":"block"}"#))?;
    assert_eq!(
        router_422.clone().oneshot(bad_mode).await?.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let audit_get = Request::builder()
        .method(Method::GET)
        .uri("/v1/audit?limit=10")
        .header(AUTHORIZATION, "Bearer tok-viewer-sec")
        .body(Body::empty())?;
    let audit_resp = router_422.oneshot(audit_get).await?;
    let audit_list: AuditListResponse =
        serde_json::from_slice(&to_bytes(audit_resp.into_body(), usize::MAX).await?)?;
    assert!(audit_list.verification.valid);
    assert_eq!(audit_list.entries.len(), 2);
    assert!(audit_list.entries.iter().all(|e| e.status == 422));

    let _ = std::fs::remove_file(&audit_path);
    let _ = std::fs::remove_file(&audit_422_path);
    Ok(())
}
