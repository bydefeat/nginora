#![forbid(unsafe_code)]

//! Unit and mock integration tests for `nginora-acme` Wave 1B deliverables:
//! - AWS Route53 SigV4 (`AWS4-HMAC-SHA256`) signing & official AWS test vector verification
//! - RSA-2048 and RSA-4096 key generation & PKCS#10 CSR signing (`openssl` -> `rcgen`)
//! - External Account Binding (EAB) JWS generation & verification (`instant-acme`)
//! - Explicit `zone_id` / `webhook_url`, optional `WebhookDnsProvider` token, & `AcmeManager::reconfigure()`

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use nginora_acme::{
    AcmeChallenge, AcmeConfig, AcmeError, AcmeKeyType, AcmeManager, Alpn01ChallengeMap,
    AwsSigV4Credentials, AwsSigV4SigningParams, BoxFuture, CertPersistence, Dns01Provider,
    Dns01ProviderConfig, DnsHttpRequest, DnsHttpResponse, DnsHttpTransport,
    ExternalAccountBindingConfig, Http01ChallengeMap, InstantAcmeClient, Route53DnsProvider,
    WebhookDnsProvider, build_dns01_provider, build_dns01_provider_with_env, generate_csr,
    generate_csr_async, sha256_pure, sign_aws_sigv4_request, sign_mock_certificate_chain,
};
use nginora_config::{DurationSpec, NginoraConfig, SecretString, ServerConfig};
use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
use openssl::x509::X509Req;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, SanType,
};
use sha2::Sha256;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("nginora_acme_pro_{label}_{pid}_{seq}"));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RecordingDnsTransport {
    requests: Arc<ArcSwap<Vec<DnsHttpRequest>>>,
}

impl RecordingDnsTransport {
    fn new() -> Self {
        Self {
            requests: Arc::new(ArcSwap::from_pointee(Vec::new())),
        }
    }

    fn recorded(&self) -> Vec<DnsHttpRequest> {
        (**self.requests.load()).clone()
    }
}

impl DnsHttpTransport for RecordingDnsTransport {
    fn redirects_disabled(&self) -> bool {
        true
    }

    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>> {
        let req_clone = request.clone();
        self.requests.rcu(|cur| {
            let mut next = (**cur).clone();
            next.push(req_clone.clone());
            next
        });
        let body = if request.url.contains("/dns_records") && request.method == "POST" {
            r#"{"success":true,"result":{"id":"cf_rec_01"}}"#.to_owned()
        } else {
            "<ChangeResourceRecordSetsResponse/>".to_owned()
        };
        Box::pin(async move { Ok(DnsHttpResponse { status: 200, body }) })
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// ============================================================================
// 1. AWS Route53 SigV4 (`AWS4-HMAC-SHA256`) Tests
// ============================================================================

#[test]
fn aws_sigv4_matches_official_aws_test_vector() -> TestResult {
    // Official AWS General Reference SigV4 test vector (IAM GET /?Action=ListUsers&Version=2010-05-08):
    // AccessKey: AKIDEXAMPLE
    // SecretKey: wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
    // Date: 20150830T123600Z, Region: us-east-1, Service: iam
    let creds = AwsSigV4Credentials {
        access_key_id: "AKIDEXAMPLE".to_owned(),
        secret_access_key: SecretString::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
        session_token: None,
    };

    let signed = sign_aws_sigv4_request(
        "GET",
        "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
        &[(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )],
        b"",
        &creds,
        AwsSigV4SigningParams {
            region: "us-east-1",
            service: "iam",
            amz_date: "20150830T123600Z",
            include_content_sha256: false,
        },
    )?;

    assert_eq!(
        signed.canonical_request,
        "GET\n/\nAction=ListUsers&Version=2010-05-08\ncontent-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        signed.string_to_sign,
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\nf536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
    );
    assert_eq!(
        signed.signature,
        "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    );
    assert_eq!(
        signed.authorization,
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    );

    Ok(())
}

#[test]
fn aws_sigv4_route53_get_and_post_with_session_token_and_redaction() -> TestResult {
    let creds = AwsSigV4Credentials::parse_from_token(&SecretString::new(
        "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY:FwoGZXIvYXdzSessionToken",
    ))?
    .ok_or("expected parsed SigV4 credentials")?;
    assert_eq!(creds.access_key_id, "AKIAIOSFODNN7EXAMPLE");
    assert_eq!(
        creds.secret_access_key.expose(),
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    );
    assert_eq!(
        creds.session_token.as_ref().map(SecretString::expose),
        Some("FwoGZXIvYXdzSessionToken")
    );

    // Malformed colon-separated tokens are strictly rejected.
    assert!(AwsSigV4Credentials::parse_from_token(&SecretString::new(":secret")).is_err());
    assert!(AwsSigV4Credentials::parse_from_token(&SecretString::new("AKIA:")).is_err());
    assert!(AwsSigV4Credentials::parse_from_token(&SecretString::new("a:b:c:d")).is_err());

    // Env fallback parses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN.
    let env_map: HashMap<&str, &str> = [
        ("AWS_ACCESS_KEY_ID", "AKIAENVEXAMPLE"),
        ("AWS_SECRET_ACCESS_KEY", "secretEnvKeyValue"),
        ("AWS_SESSION_TOKEN", "sessionEnvTok"),
    ]
    .into_iter()
    .collect();
    let from_env = AwsSigV4Credentials::from_env_with(|k| env_map.get(k).map(|v| (*v).to_owned()))?
        .ok_or("expected AWS env credentials")?;
    assert_eq!(from_env.access_key_id, "AKIAENVEXAMPLE");
    assert_eq!(
        from_env.session_token.as_ref().map(SecretString::expose),
        Some("sessionEnvTok")
    );

    // Test GET and POST Route53 canonical requests with `x-amz-date`, `x-amz-content-sha256`,
    // and `x-amz-security-token`.
    let transport = Arc::new(RecordingDnsTransport::new());
    let r53 = Route53DnsProvider::try_new(
        "Z123456789",
        SecretString::new(
            "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY:FwoGZXIvYXdzSessionToken",
        ),
        Duration::ZERO,
        Arc::clone(&transport) as Arc<dyn DnsHttpTransport>,
    )?;

    let get_req = r53.build_signed_request(
        "GET",
        "https://route53.amazonaws.com/2013-04-01/hostedzone/Z123456789/rrset?name=_acme-challenge.example.com.&type=TXT".to_owned(),
        &[],
        None,
        "20261214T050000Z",
    )?;
    assert!(get_req.bearer_token.is_none());
    assert_eq!(
        find_header(&get_req.headers, "x-amz-date"),
        Some("20261214T050000Z")
    );
    assert_eq!(
        find_header(&get_req.headers, "x-amz-content-sha256"),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        find_header(&get_req.headers, "x-amz-security-token"),
        Some("FwoGZXIvYXdzSessionToken")
    );
    let get_auth = find_header(&get_req.headers, "Authorization")
        .ok_or("missing Authorization header on GET")?;
    assert!(get_auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261214/us-east-1/route53/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
    ));

    // Debug output MUST redact both secret key and session token.
    let dbg = format!("{get_req:?}");
    assert!(!dbg.contains("FwoGZXIvYXdzSessionToken"));
    assert!(!dbg.contains("wJalrXUtnFEMI"));
    assert!(dbg.contains("[REDACTED]"));

    let xml_body = "<ChangeResourceRecordSetsRequest/>".to_owned();
    let expected_body_hash = hex::encode(sha256_pure(xml_body.as_bytes()));
    let post_req = r53.build_signed_request(
        "POST",
        "https://route53.amazonaws.com/2013-04-01/hostedzone/Z123456789/rrset".to_owned(),
        &[("Content-Type", "application/xml")],
        Some(xml_body),
        "20261214T050000Z",
    )?;
    assert!(post_req.bearer_token.is_none());
    assert_eq!(
        find_header(&post_req.headers, "x-amz-content-sha256"),
        Some(expected_body_hash.as_str())
    );
    let post_auth = find_header(&post_req.headers, "Authorization")
        .ok_or("missing Authorization header on POST")?;
    assert!(post_auth.contains(
        "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
    ));

    Ok(())
}

#[tokio::test]
async fn route53_present_cleanup_and_list_dispatch_sigv4_headers() -> TestResult {
    let transport = Arc::new(RecordingDnsTransport::new());
    let r53 = Route53DnsProvider::try_new(
        "Z0099887766",
        SecretString::new("AKIDTEST123:superSecretSigningKey987"),
        Duration::ZERO,
        Arc::clone(&transport) as Arc<dyn DnsHttpTransport>,
    )?;

    r53.present_txt_record("_acme-challenge.example.com", "base64urlTxtToken1")
        .await?;
    let _rsp = r53.list_txt_records("_acme-challenge.example.com").await?;
    r53.cleanup_txt_record("_acme-challenge.example.com", "base64urlTxtToken1")
        .await?;

    let reqs = transport.recorded();
    assert_eq!(reqs.len(), 3);
    for req in &reqs {
        assert!(req.bearer_token.is_none());
        assert!(!req.follow_redirects);
        assert!(find_header(&req.headers, "x-amz-date").is_some());
        assert!(find_header(&req.headers, "x-amz-content-sha256").is_some());
        assert!(find_header(&req.headers, "x-amz-security-token").is_none());
        let auth = find_header(&req.headers, "Authorization")
            .ok_or("missing SigV4 Authorization header")?;
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST123/"));
        assert!(auth.contains("/us-east-1/route53/aws4_request"));
    }
    assert_eq!(reqs.first().map(|r| r.method.as_str()), Some("POST"));
    assert_eq!(reqs.get(1).map(|r| r.method.as_str()), Some("GET"));
    assert_eq!(reqs.get(2).map(|r| r.method.as_str()), Some("POST"));
    Ok(())
}

// ============================================================================
// 2. RSA-2048 & RSA-4096 Key Generation & CSR Tests
// ============================================================================

#[tokio::test]
async fn rsa_2048_and_rsa_4096_generate_valid_pkcs8_keys_and_verified_csrs() -> TestResult {
    assert_eq!(AcmeKeyType::parse("rsa-2048")?, AcmeKeyType::Rsa2048);
    assert_eq!(AcmeKeyType::parse("rsa-4096")?, AcmeKeyType::Rsa4096);
    assert_eq!(AcmeKeyType::Rsa2048.as_str(), "rsa-2048");
    assert_eq!(AcmeKeyType::Rsa4096.as_str(), "rsa-4096");

    // RSA-2048 sync CSR generation
    let csr_2048 = generate_csr(
        &[
            "rsa2048.example.com".to_owned(),
            "www.rsa2048.example.com".to_owned(),
        ],
        AcmeKeyType::Rsa2048,
        None,
    )?;
    assert_eq!(csr_2048.key_type, AcmeKeyType::Rsa2048);
    assert!(
        csr_2048
            .privkey_pem
            .expose()
            .contains("-----BEGIN PRIVATE KEY-----")
    );
    assert!(!format!("{csr_2048:?}").contains("PRIVATE KEY"));

    let pkey_2048 = PKey::private_key_from_pem(csr_2048.privkey_pem.expose().as_bytes())?;
    let rsa_2048 = pkey_2048.rsa()?;
    assert_eq!(rsa_2048.size() * 8, 2048);

    let req_2048 = X509Req::from_der(&csr_2048.csr_der)?;
    assert!(req_2048.verify(&pkey_2048)?);

    // RSA-4096 async CSR generation (offloaded to spawn_blocking)
    let csr_4096 = generate_csr_async(
        vec![
            "rsa4096.example.com".to_owned(),
            "*.rsa4096.example.com".to_owned(),
        ],
        AcmeKeyType::Rsa4096,
        None,
    )
    .await?;
    assert_eq!(csr_4096.key_type, AcmeKeyType::Rsa4096);
    assert!(
        csr_4096
            .privkey_pem
            .expose()
            .contains("-----BEGIN PRIVATE KEY-----")
    );

    let pkey_4096 = PKey::private_key_from_pem(csr_4096.privkey_pem.expose().as_bytes())?;
    let rsa_4096 = pkey_4096.rsa()?;
    assert_eq!(rsa_4096.size() * 8, 4096);

    let req_4096 = X509Req::from_der(&csr_4096.csr_der)?;
    assert!(req_4096.verify(&pkey_4096)?);

    // Full mock certificate chain issuance works for both RSA-2048 and RSA-4096.
    let issued_2048 = sign_mock_certificate_chain(
        &["rsa2048.example.com".to_owned()],
        AcmeKeyType::Rsa2048,
        Duration::from_secs(30 * 86_400),
        "Nginora RSA Test CA",
    )?;
    assert_eq!(issued_2048.key_type, "rsa-2048");

    let issued_4096 = sign_mock_certificate_chain(
        &["rsa4096.example.com".to_owned()],
        AcmeKeyType::Rsa4096,
        Duration::from_secs(30 * 86_400),
        "Nginora RSA Test CA",
    )?;
    assert_eq!(issued_4096.key_type, "rsa-4096");

    Ok(())
}

// ============================================================================
// 3. External Account Binding (EAB) JWS Payload & Account Creation Tests
// ============================================================================

#[tokio::test]
async fn eab_config_validation_and_jws_signature_verification() -> TestResult {
    // Reject empty kid, empty key, or invalid base64url.
    assert!(
        ExternalAccountBindingConfig::new("", SecretString::new("aGVsbG8"))
            .to_external_account_key()
            .is_err()
    );
    assert!(
        ExternalAccountBindingConfig::new("kid-1", SecretString::new(""))
            .to_external_account_key()
            .is_err()
    );
    assert!(
        ExternalAccountBindingConfig::new("kid-1", SecretString::new("not!valid!base64"))
            .to_external_account_key()
            .is_err()
    );

    // Accepts both padded and unpadded base64url.
    let raw_hmac_secret = b"0123456789abcdef0123456789abcdef";
    let padded_b64url = base64::engine::general_purpose::URL_SAFE.encode(raw_hmac_secret);
    let eab_cfg =
        ExternalAccountBindingConfig::new("eab-kid-prod-01", SecretString::new(padded_b64url));
    assert_eq!(eab_cfg.decode_hmac_key()?, raw_hmac_secret);
    assert!(!format!("{eab_cfg:?}").contains(&URL_SAFE_NO_PAD.encode(raw_hmac_secret)));

    // Env loader test
    let env_map: HashMap<&str, &str> = [
        ("NGINORA_ACME_EAB_KID", "env-kid-99"),
        ("NGINORA_ACME_EAB_HMAC_KEY", "c2VjcmV0X2tleV8xMjM"),
    ]
    .into_iter()
    .collect();
    let loaded_env =
        ExternalAccountBindingConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_owned()))?
            .ok_or("expected EAB config from env")?;
    assert_eq!(loaded_env.kid, "env-kid-99");

    // Spin up a local TLS mock ACME server to capture the real `externalAccountBinding` JWS
    // produced by `InstantAcmeClient::get_or_create_account`.
    let tmp = TempDirGuard::new("eab")?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Nginora EAB Mock Root");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()])?;
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key)?;

    let ca_pem_path = tmp.path().join("ca.pem");
    let srv_cert_path = tmp.path().join("srv.pem");
    let srv_key_path = tmp.path().join("srv.key");
    fs::write(&ca_pem_path, ca_cert.pem())?;
    fs::write(&srv_cert_path, srv_cert.pem())?;
    fs::write(&srv_key_path, srv_key.serialize_pem())?;

    let mut acceptor_builder = SslAcceptor::mozilla_intermediate(SslMethod::tls())?;
    acceptor_builder.set_private_key_file(&srv_key_path, SslFiletype::PEM)?;
    acceptor_builder.set_certificate_chain_file(&srv_cert_path)?;
    let acceptor = Arc::new(acceptor_builder.build());

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(false)?;
    let port = listener.local_addr()?.port();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let captured_new_account_body: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let captured_ref = Arc::clone(&captured_new_account_body);

    let srv_thread = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok((tcp, _)) = listener.accept() else {
                break;
            };
            if stop_srv.load(Ordering::Relaxed) {
                break;
            }
            let Ok(mut tls) = acceptor.accept(tcp) else {
                continue;
            };
            let mut reader = BufReader::new(&mut tls);
            let mut req_line = String::new();
            match reader.read_line(&mut req_line) {
                Ok(0) | Err(_) => continue,
                Ok(_) => {}
            }
            let mut content_len = 0usize;
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" || hdr == "\n" {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
                continue;
            }
            let body_str = String::from_utf8_lossy(&body_buf).into_owned();
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let method = parts.first().copied().unwrap_or("");
            let target = parts.get(1).copied().unwrap_or("");

            let stream = reader.get_mut();
            if method == "GET" && target == "/directory" {
                let dir_json = format!(
                    r#"{{"newNonce":"https://127.0.0.1:{port}/new-nonce","newAccount":"https://127.0.0.1:{port}/new-account","newOrder":"https://127.0.0.1:{port}/new-order"}}"#
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    dir_json.len(),
                    dir_json
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if target == "/new-nonce" {
                let resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nReplay-Nonce: eab-test-nonce-001\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            } else if method == "POST" && target == "/new-account" {
                if let Ok(mut guard) = captured_ref.lock() {
                    *guard = Some(body_str);
                }
                let acct_json = r#"{"status":"valid"}"#;
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nConnection: close\r\nLocation: https://127.0.0.1:{port}/acct/eab-1\r\nReplay-Nonce: eab-test-nonce-002\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    acct_json.len(),
                    acct_json
                );
                let _ = stream.write_all(resp.as_bytes());
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                );
            }
            let _ = stream.flush();
        }
    });

    let store_dir = tmp.path().join("acme_store");
    let client = InstantAcmeClient::new(
        CertPersistence::new(&store_dir),
        Http01ChallengeMap::new(),
        Alpn01ChallengeMap::new(),
        None,
    )
    .with_custom_ca_root(&ca_pem_path)
    .with_external_account_binding(eab_cfg);

    let acme_cfg = AcmeConfig {
        email: "ops@example.com".to_owned(),
        directory: format!("https://127.0.0.1:{port}/directory"),
        storage: store_dir.to_string_lossy().into_owned(),
        ..AcmeConfig::default()
    };
    let account = client.get_or_create_account(&acme_cfg).await?;
    drop(account);
    drop(client);

    stop_flag.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = srv_thread.join();

    // Parse the captured /new-account JWS and verify the embedded `externalAccountBinding` JWS!
    let raw_req_json = captured_new_account_body
        .lock()
        .map_err(|_| "mutex poisoned")?
        .clone()
        .ok_or("mock ACME server did not capture POST /new-account")?;
    let outer_jws: serde_json::Value = serde_json::from_str(&raw_req_json)?;
    let outer_payload_b64 = outer_jws
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or("missing outer JWS payload")?;
    let outer_payload_bytes = URL_SAFE_NO_PAD.decode(outer_payload_b64)?;
    let outer_payload: serde_json::Value = serde_json::from_slice(&outer_payload_bytes)?;

    let eab_jws = outer_payload
        .get("externalAccountBinding")
        .ok_or("missing externalAccountBinding field in newAccount payload")?;
    let eab_protected_b64 = eab_jws
        .get("protected")
        .and_then(|v| v.as_str())
        .ok_or("missing EAB protected header")?;
    let eab_payload_b64 = eab_jws
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or("missing EAB payload")?;
    let eab_sig_b64 = eab_jws
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or("missing EAB signature")?;

    let eab_protected: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(eab_protected_b64)?)?;
    assert_eq!(
        eab_protected.get("alg").and_then(|v| v.as_str()),
        Some("HS256")
    );
    assert_eq!(
        eab_protected.get("kid").and_then(|v| v.as_str()),
        Some("eab-kid-prod-01")
    );
    assert_eq!(
        eab_protected.get("url").and_then(|v| v.as_str()),
        Some(format!("https://127.0.0.1:{port}/new-account").as_str())
    );
    assert!(eab_protected.get("nonce").is_none());

    let eab_jwk: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(eab_payload_b64)?)?;
    assert_eq!(eab_jwk.get("kty").and_then(|v| v.as_str()), Some("EC"));
    assert_eq!(eab_jwk.get("crv").and_then(|v| v.as_str()), Some("P-256"));

    // Verify the HMAC-SHA256 signature over "{protected}.{payload}".
    let mut mac = Hmac::<Sha256>::new_from_slice(raw_hmac_secret)?;
    mac.update(format!("{eab_protected_b64}.{eab_payload_b64}").as_bytes());
    let expected_sig = mac.finalize().into_bytes();
    let actual_sig = URL_SAFE_NO_PAD.decode(eab_sig_b64)?;
    assert_eq!(actual_sig.as_slice(), expected_sig.as_slice());

    Ok(())
}

// ============================================================================
// 4. Webhook/Zone Config, Optional Webhook Token & `AcmeManager::reconfigure()`
// ============================================================================

#[tokio::test]
async fn dns01_provider_factory_supports_explicit_config_env_fallback_and_optional_webhook_token()
-> TestResult {
    let transport = Arc::new(RecordingDnsTransport::new());
    let transport_dyn: Arc<dyn DnsHttpTransport> = Arc::clone(&transport) as _;

    // 1. Explicit `zone_id` for Cloudflare & Route53 without any env vars.
    let cf = build_dns01_provider_with_env(
        "cloudflare",
        Some(&SecretString::new("cf_secret_tok")),
        &Dns01ProviderConfig {
            zone_id: Some("cf_explicit_zone_1".to_owned()),
            webhook_url: None,
            propagation_wait: Some(Duration::ZERO),
        },
        Arc::clone(&transport_dyn),
        |_| None,
    )?;
    assert_eq!(cf.provider_name(), "cloudflare");
    cf.present_txt_record("_acme-challenge.cf.example.com", "val1")
        .await?;

    let r53 = build_dns01_provider_with_env(
        "route53",
        Some(&SecretString::new("AKIAR53:secretR53Key")),
        &Dns01ProviderConfig {
            zone_id: Some("ZEXPLICIT123".to_owned()),
            webhook_url: None,
            propagation_wait: Some(Duration::ZERO),
        },
        Arc::clone(&transport_dyn),
        |_| None,
    )?;
    assert_eq!(r53.provider_name(), "route53");
    r53.present_txt_record("_acme-challenge.r53.example.com", "val2")
        .await?;

    // 2. Webhook provider works with explicit `webhook_url` and NO `dns_token` (`None`).
    let wh_no_tok = build_dns01_provider_with_env(
        "webhook",
        None,
        &Dns01ProviderConfig {
            zone_id: None,
            webhook_url: Some("https://dns-hook.example.com/acme".to_owned()),
            propagation_wait: Some(Duration::ZERO),
        },
        Arc::clone(&transport_dyn),
        |_| None,
    )?;
    assert_eq!(wh_no_tok.provider_name(), "webhook");
    wh_no_tok
        .present_txt_record("_acme-challenge.wh.example.com", "val3")
        .await?;

    // 3. Env var fallback works when explicit `zone_id` / `webhook_url` are omitted (`None`).
    let env_map: HashMap<&str, &str> = [
        ("NGINORA_ACME_CLOUDFLARE_ZONE_ID", "cf_env_zone_99"),
        ("NGINORA_ACME_ROUTE53_ZONE_ID", "ZENV998877"),
        (
            "NGINORA_ACME_WEBHOOK_URL",
            "https://env-hook.example.com/dns",
        ),
        ("AWS_ACCESS_KEY_ID", "AKIAENVKEY1"),
        ("AWS_SECRET_ACCESS_KEY", "envSecretKey1"),
    ]
    .into_iter()
    .collect();

    let cf_env = build_dns01_provider_with_env(
        "cloudflare",
        Some(&SecretString::new("cf_tok")),
        &Dns01ProviderConfig {
            propagation_wait: Some(Duration::ZERO),
            ..Dns01ProviderConfig::default()
        },
        Arc::clone(&transport_dyn),
        |k| env_map.get(k).map(|v| (*v).to_owned()),
    )?;
    cf_env
        .present_txt_record("_acme-challenge.envcf.example.com", "val4")
        .await?;

    let r53_env = build_dns01_provider_with_env(
        "route53",
        None,
        &Dns01ProviderConfig {
            propagation_wait: Some(Duration::ZERO),
            ..Dns01ProviderConfig::default()
        },
        Arc::clone(&transport_dyn),
        |k| env_map.get(k).map(|v| (*v).to_owned()),
    )?;
    r53_env
        .present_txt_record("_acme-challenge.envr53.example.com", "val5")
        .await?;

    let wh_env = build_dns01_provider_with_env(
        "webhook",
        Some(&SecretString::new("wh_tok")),
        &Dns01ProviderConfig {
            propagation_wait: Some(Duration::ZERO),
            ..Dns01ProviderConfig::default()
        },
        Arc::clone(&transport_dyn),
        |k| env_map.get(k).map(|v| (*v).to_owned()),
    )?;
    wh_env
        .present_txt_record("_acme-challenge.envwh.example.com", "val6")
        .await?;

    // Also verify public `build_dns01_provider` entry point handles explicit webhook URL without token.
    let wh_direct = build_dns01_provider(
        "webhook",
        None,
        &Dns01ProviderConfig {
            zone_id: None,
            webhook_url: Some("https://direct-hook.example.com/acme".to_owned()),
            propagation_wait: Some(Duration::ZERO),
        },
        Arc::clone(&transport_dyn),
    )?;
    assert_eq!(wh_direct.provider_name(), "webhook");

    // Verify `WebhookDnsProvider::try_from_config` directly without token.
    let wh_from_cfg = WebhookDnsProvider::try_from_config(
        Some("https://cfg-hook.example.com/acme"),
        None,
        Duration::ZERO,
        Arc::clone(&transport_dyn),
    )?;
    assert_eq!(wh_from_cfg.provider_name(), "webhook");

    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 6);
    // Request 0: Cloudflare explicit zone
    assert!(
        recorded
            .first()
            .is_some_and(|r| r.url.contains("/zones/cf_explicit_zone_1/dns_records"))
    );
    // Request 1: Route53 explicit zone + SigV4
    assert!(
        recorded
            .get(1)
            .is_some_and(|r| r.url.contains("/hostedzone/ZEXPLICIT123/rrset/"))
    );
    // Request 2: Webhook explicit URL with NO bearer_token
    let wh_req = recorded.get(2).ok_or("missing webhook request")?;
    assert_eq!(wh_req.url, "https://dns-hook.example.com/acme");
    assert!(wh_req.bearer_token.is_none());
    // Request 3..5: env-resolved targets
    assert!(
        recorded
            .get(3)
            .is_some_and(|r| r.url.contains("/zones/cf_env_zone_99/dns_records"))
    );
    assert!(
        recorded
            .get(4)
            .is_some_and(|r| r.url.contains("/hostedzone/ZENV998877/rrset/"))
    );
    assert_eq!(
        recorded.get(5).map(|r| r.url.as_str()),
        Some("https://env-hook.example.com/dns")
    );

    Ok(())
}

#[test]
fn acme_manager_reconfigure_rebuilds_client_and_solver_on_settings_change() -> TestResult {
    let tmp = TempDirGuard::new("reconfigure")?;
    let transport = Arc::new(RecordingDnsTransport::new());
    let transport_dyn: Arc<dyn DnsHttpTransport> = Arc::clone(&transport) as _;

    let mut cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            email: "ops@example.com".to_owned(),
            directory: "https://acme-staging-v02.api.letsencrypt.org/directory".to_owned(),
            storage: tmp.path().to_string_lossy().into_owned(),
            challenge: AcmeChallenge::Http01,
            renew_before: DurationSpec::from_secs(30 * 86_400),
            key_type: "ecdsa-p256".to_owned(),
            dns_token: None,
            ..AcmeConfig::default()
        }),
        ..NginoraConfig::default()
    };
    cfg.http.servers.push(ServerConfig {
        server_names: vec!["app.example.com".to_owned()],
        acme_enabled: true,
        ..ServerConfig::default()
    });

    let mgr = AcmeManager::builder(cfg.acme.clone().unwrap_or_default())
        .with_domain_groups(vec![vec!["app.example.com".to_owned()]])
        .with_dns_http_transport(Arc::clone(&transport_dyn))
        .with_dns01_config(Dns01ProviderConfig {
            zone_id: Some("zone_init_1".to_owned()),
            webhook_url: Some("https://hook-1.example.com/dns".to_owned()),
            propagation_wait: Some(Duration::ZERO),
        })
        .build();

    assert_eq!(mgr.client_generation(), 1);
    assert!(mgr.current_dns01_provider().is_none());
    assert!(mgr.current_eab_config().is_none());

    // 1. Domain-only / renew_before-only change MUST NOT rebuild client/solver.
    cfg.http.servers.push(ServerConfig {
        server_names: vec!["api.example.com".to_owned()],
        acme_enabled: true,
        ..ServerConfig::default()
    });
    if let Some(acme) = cfg.acme.as_mut() {
        acme.renew_before = DurationSpec::from_secs(20 * 86_400);
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 1);
    assert_eq!(mgr.managed_domain_groups().len(), 2);

    // 2. Changing `directory` URL rebuilds the underlying ACME client.
    if let Some(acme) = cfg.acme.as_mut() {
        acme.directory = "https://acme-v02.api.letsencrypt.org/directory".to_owned();
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 2);

    // 3. Changing `challenge` type (`http-01` -> `tls-alpn-01`) rebuilds client.
    if let Some(acme) = cfg.acme.as_mut() {
        acme.challenge = AcmeChallenge::TlsAlpn01;
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 3);
    assert!(mgr.current_dns01_provider().is_none());

    // 4. Changing `challenge` to `dns-01 cloudflare` builds the Cloudflare solver + client.
    if let Some(acme) = cfg.acme.as_mut() {
        acme.challenge = AcmeChallenge::Dns01 {
            provider: "cloudflare".to_owned(),
        };
        acme.dns_token = Some(SecretString::new("cf_tok_v1"));
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 4);
    assert_eq!(
        mgr.current_dns01_provider()
            .as_ref()
            .map(|p| p.provider_name()),
        Some("cloudflare")
    );

    // 5. Changing `dns_token` rebuilds client & solver.
    if let Some(acme) = cfg.acme.as_mut() {
        acme.dns_token = Some(SecretString::new("cf_tok_v2"));
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 5);
    assert_eq!(
        mgr.current_dns01_provider()
            .as_ref()
            .map(|p| p.provider_name()),
        Some("cloudflare")
    );

    // 6. Changing `dns_provider` (`cloudflare` -> `route53` -> `webhook`) rebuilds solver + client.
    if let Some(acme) = cfg.acme.as_mut() {
        acme.challenge = AcmeChallenge::Dns01 {
            provider: "route53".to_owned(),
        };
        acme.dns_token = Some(SecretString::new("AKIARECONFIG:secretReconfig"));
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 6);
    assert_eq!(
        mgr.current_dns01_provider()
            .as_ref()
            .map(|p| p.provider_name()),
        Some("route53")
    );

    if let Some(acme) = cfg.acme.as_mut() {
        acme.challenge = AcmeChallenge::Dns01 {
            provider: "webhook".to_owned(),
        };
        acme.dns_token = None;
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 7);
    assert_eq!(
        mgr.current_dns01_provider()
            .as_ref()
            .map(|p| p.provider_name()),
        Some("webhook")
    );

    // 7. Changing EAB settings via `reconfigure_with_options` rebuilds client.
    let eab_v1 = ExternalAccountBindingConfig::new("kid-v1", SecretString::new("c2VjcmV0MQ"));
    let rebuilt =
        mgr.reconfigure_with_options(&cfg, Some(eab_v1.clone()), mgr.current_dns01_config())?;
    assert!(rebuilt);
    assert_eq!(mgr.client_generation(), 8);
    assert_eq!(mgr.current_eab_config(), Some(eab_v1));

    // Re-applying identical EAB + config returns `Ok(false)` and does NOT rebuild.
    let rebuilt_again =
        mgr.reconfigure_with_options(&cfg, mgr.current_eab_config(), mgr.current_dns01_config())?;
    assert!(!rebuilt_again);
    assert_eq!(mgr.client_generation(), 8);

    // 8. Changing `AcmeConfig` EAB / `dns_zone_id` / `dns_webhook_url` via `reconfigure(&cfg)` rebuilds.
    if let Some(acme) = cfg.acme.as_mut() {
        acme.eab_kid = Some("kid-from-acmecfg".to_owned());
        acme.eab_hmac_key = Some(SecretString::new("c2VjcmV0Mg"));
        acme.dns_webhook_url = Some("https://hook-from-cfg.example.com/dns".to_owned());
    }
    mgr.reconfigure(&cfg);
    assert_eq!(mgr.client_generation(), 9);
    assert_eq!(
        mgr.current_eab_config().map(|e| e.kid),
        Some("kid-from-acmecfg".to_owned())
    );

    Ok(())
}
