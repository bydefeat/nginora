#![forbid(unsafe_code)]

//! Security regression suite for `nginora-acme` covering:
//! - `NGN-SEC-040`: `https://`, SSRF IP/host blocklist, and redirect-disabled transport in DNS-01 providers
//! - `NGN-SEC-062`: Strict RFC 1123 DNS labels, base64url TXT validation, `[A-Za-z0-9_-]+` provider IDs, and Route53 XML escaping
//! - `NGN-SEC-064`: `account.json` preservation on `from_credentials` failure + `renew_domain_now` managed-domain allowlist & cooldowns
//! - `NGN-SEC-070`: `symlink_metadata` / `O_NOFOLLOW` symlink rejection + `nix::fcntl::Flock` `(dev, ino)` race-proof leases
//! - `NGN-SEC-072`: RustCrypto `sha2::Sha256` NIST FIPS 180-4 test vectors

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nginora_acme::{
    AcmeChallenge, AcmeConfig, AcmeError, AcmeKeyType, AcmeManager, Alpn01ChallengeMap, BoxFuture,
    CertPersistence, CloudflareDnsProvider, Dns01Provider, DnsHttpRequest, DnsHttpResponse,
    DnsHttpTransport, Http01ChallengeMap, InstantAcmeClient, MockAcmeCaClient, Route53DnsProvider,
    WebhookDnsProvider, dns01_record_fqdn, escape_xml_text, sha256_pure,
    sign_mock_certificate_chain, verify_secret_file_mode_0600,
};
use nginora_config::SecretString;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let seq = SEC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("nginora_acme_sec_{label}_{pid}_{seq}"));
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

struct MockDnsTransport {
    allow_redirects: bool,
    response_status: u16,
    response_body: String,
}

impl MockDnsTransport {
    fn strict_ok(body: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            allow_redirects: false,
            response_status: 200,
            response_body: body.into(),
        })
    }
}

impl DnsHttpTransport for MockDnsTransport {
    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>> {
        let follow = request.follow_redirects;
        let status = self.response_status;
        let body = self.response_body.clone();
        Box::pin(async move {
            if follow {
                return Err(AcmeError::Config(
                    "DNS-01 request must always set follow_redirects = false".to_owned(),
                ));
            }
            Ok(DnsHttpResponse { status, body })
        })
    }

    fn redirects_disabled(&self) -> bool {
        !self.allow_redirects
    }
}

#[tokio::test]
async fn sec_040_dns_providers_enforce_https_ssrf_and_redirect_disabled() -> TestResult {
    let transport: Arc<dyn DnsHttpTransport> = MockDnsTransport::strict_ok(r#"{"ok":true}"#);
    let tok = Some(SecretString::new("dns_secret_token"));

    // Plaintext HTTP, cloud metadata, loopback, RFC1918, IPv4-mapped IPv6, and localhost MUST fail.
    for forbidden_url in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://dns-hook.example.com/acme",
        "https://127.0.0.1:8443/acme",
        "https://10.0.0.15/acme",
        "https://192.168.1.1/acme",
        "https://[::1]:8443/acme",
        "https://[::ffff:169.254.169.254]/acme",
        "https://localhost:8443/acme",
        "https://api.localhost/acme",
        "https://user:pass@dns-hook.example.com/acme",
        "unix:/run/nginora/admin.sock",
    ] {
        let res = WebhookDnsProvider::try_new(
            forbidden_url,
            tok.clone(),
            Duration::ZERO,
            Arc::clone(&transport),
        );
        assert!(
            res.is_err(),
            "expected WebhookDnsProvider::try_new to reject `{forbidden_url}`"
        );
    }

    // Custom base URLs on Cloudflare & Route53 also enforce https:// + SSRF blocklist.
    let cf = CloudflareDnsProvider::try_new(
        "zone_123",
        SecretString::new("cf_tok"),
        Duration::ZERO,
        Arc::clone(&transport),
    )?;
    assert!(
        cf.try_with_api_base_url("http://api.cloudflare.com/client/v4")
            .is_err()
    );

    let r53 = Route53DnsProvider::try_new(
        "Z12345",
        SecretString::new("r53_tok"),
        Duration::ZERO,
        Arc::clone(&transport),
    )?;
    assert!(
        r53.try_with_endpoint_base_url("https://169.254.169.254/2013-04-01")
            .is_err()
    );

    // Transport that has HTTP redirects enabled MUST be rejected.
    let redirect_enabled_transport: Arc<dyn DnsHttpTransport> = Arc::new(MockDnsTransport {
        allow_redirects: true,
        response_status: 200,
        response_body: "{}".to_owned(),
    });
    assert!(
        WebhookDnsProvider::try_new(
            "https://dns-hook.example.com/acme",
            tok.clone(),
            Duration::ZERO,
            redirect_enabled_transport,
        )
        .is_err()
    );

    // 302 redirect response is never treated as success.
    let redirect_rsp_transport: Arc<dyn DnsHttpTransport> = Arc::new(MockDnsTransport {
        allow_redirects: false,
        response_status: 302,
        response_body: String::new(),
    });
    let wh = WebhookDnsProvider::try_new(
        "https://dns-hook.example.com/acme",
        tok,
        Duration::ZERO,
        redirect_rsp_transport,
    )?;
    assert!(
        wh.present_txt_record("_acme-challenge.example.com", "valid_Base64url-Digest_1")
            .await
            .is_err()
    );

    Ok(())
}

#[tokio::test]
async fn sec_062_dns_fqdn_xml_injection_and_provider_path_ids() -> TestResult {
    // Strict DNS label validation in `dns01_record_fqdn` rejects XML/URL metacharacters & malformed labels.
    for bad_domain in [
        "<script>.example.com",
        "foo&bar.example.com",
        "foo\"bar.example.com",
        "foo'bar.example.com",
        "foo?bar.example.com",
        "foo#bar.example.com",
        "bad_underscore.example.com",
        "-leading.example.com",
        "trailing-.example.com",
        "empty..label.com",
        "192.168.1.1",
    ] {
        assert!(
            dns01_record_fqdn(bad_domain).is_err(),
            "expected dns01_record_fqdn to reject `{bad_domain}`"
        );
    }

    assert_eq!(
        escape_xml_text("<tag attr=\"a&b\">'x'</tag>"),
        "&lt;tag attr=&quot;a&amp;b&quot;&gt;&apos;x&apos;&lt;/tag&gt;"
    );

    // Route53 rejects XML metacharacters in both `record_fqdn` and `txt_value`, and rejects invalid `hosted_zone_id`.
    let transport: Arc<dyn DnsHttpTransport> = MockDnsTransport::strict_ok("<ok/>");
    assert!(
        Route53DnsProvider::try_new(
            "Z123/../evil",
            SecretString::new("tok"),
            Duration::ZERO,
            Arc::clone(&transport),
        )
        .is_err()
    );

    let r53 = Route53DnsProvider::try_new(
        "Z123456ABC",
        SecretString::new("tok"),
        Duration::ZERO,
        Arc::clone(&transport),
    )?;
    assert!(
        r53.present_txt_record(
            "_acme-challenge.<inject>.example.com",
            "valid_Base64url_Value"
        )
        .await
        .is_err()
    );
    assert!(
        r53.present_txt_record(
            "_acme-challenge.example.com",
            "bad</Value><Value>injected&xml"
        )
        .await
        .is_err()
    );

    // Cloudflare rejects invalid `zone_id` AND rejects malicious `result.id` returned in JSON.
    assert!(
        CloudflareDnsProvider::try_new(
            "zone?admin=true",
            SecretString::new("tok"),
            Duration::ZERO,
            Arc::clone(&transport),
        )
        .is_err()
    );

    let poisoned_cf_transport: Arc<dyn DnsHttpTransport> =
        MockDnsTransport::strict_ok(r#"{"success":true,"result":{"id":"../../other_zone"}}"#);
    let cf = CloudflareDnsProvider::try_new(
        "valid_zone_01",
        SecretString::new("tok"),
        Duration::ZERO,
        poisoned_cf_transport,
    )?;
    assert!(
        cf.present_txt_record("_acme-challenge.example.com", "valid_Base64url_Value")
            .await
            .is_err()
    );

    Ok(())
}

#[tokio::test]
async fn sec_064_account_json_preserved_on_ca_failure_and_renew_allowlist_cooldown() -> TestResult {
    let tmp = TempDirGuard::new("sec064")?;
    let store_dir = tmp.path().join("acme");
    let persistence = CertPersistence::new(&store_dir);

    // 1. Persist valid `account.json` and point `InstantAcmeClient` at an unreachable directory port.
    // `get_or_create_account` MUST return `Err` and MUST NOT overwrite `account.json`!
    const SAVED_CREDS: &str = r#"{"id":"https://acme.example.test/acct/preserve-me","key_pkcs8":"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH","directory":"https://127.0.0.1:1/directory"}"#;
    persistence
        .save_account_json(SecretString::new(SAVED_CREDS))
        .await?;

    let client = InstantAcmeClient::new(
        persistence.clone(),
        Http01ChallengeMap::new(),
        Alpn01ChallengeMap::new(),
        None,
    );
    let unreachable_cfg = AcmeConfig {
        email: "ops@example.com".to_owned(),
        directory: "https://127.0.0.1:1/directory".to_owned(),
        storage: store_dir.to_string_lossy().into_owned(),
        ..AcmeConfig::default()
    };

    let acct_res = client.get_or_create_account(&unreachable_cfg).await;
    assert!(
        acct_res.is_err(),
        "expected unreachable ACME directory to fail closed on `from_credentials`"
    );

    let after_failure = persistence
        .load_account_json()
        .await?
        .ok_or("account.json must remain present on disk")?;
    assert_eq!(
        after_failure.expose(),
        SAVED_CREDS,
        "account.json must remain byte-for-byte untouched on transient CA error"
    );

    // 2. `AcmeManager::renew_domain_now` enforces managed-domain allowlist & per-domain cooldown.
    let http01 = Http01ChallengeMap::new();
    let alpn01 = Alpn01ChallengeMap::new();
    let mock_ca = Arc::new(MockAcmeCaClient::new(http01.clone(), alpn01.clone(), None));
    let mgr = AcmeManager::builder(AcmeConfig {
        storage: tmp.path().join("mgr_store").to_string_lossy().into_owned(),
        challenge: AcmeChallenge::Http01,
        ..AcmeConfig::default()
    })
    .with_domain_groups(vec![vec!["managed.example.com".to_owned()]])
    .with_http01_map(http01)
    .with_alpn01_map(alpn01)
    .with_order_client(Arc::clone(&mock_ca) as Arc<dyn nginora_acme::AcmeOrderClient>)
    .with_manual_renew_cooldown(Duration::from_secs(3))
    .build();

    // Unconfigured domain is rejected before hitting CA.
    let unmanaged_err = mgr.renew_domain_now("attacker.unmanaged.test").await;
    assert!(matches!(
        unmanaged_err,
        Err(AcmeError::DomainNotManaged { .. })
    ));
    assert_eq!(mock_ca.issued_count(), 0);

    // First manual renewal succeeds; immediate second call hits cooldown; after cooldown expires, succeeds.
    let started = std::time::Instant::now();
    let _first = mgr.renew_domain_now("managed.example.com").await?;
    assert_eq!(mock_ca.issued_count(), 1);

    let cooldown_err = mgr.renew_domain_now("managed.example.com").await;
    assert!(matches!(
        cooldown_err,
        Err(AcmeError::RenewalCooldown { .. })
    ));
    assert_eq!(mock_ca.issued_count(), 1);

    let remaining = Duration::from_secs(3)
        .saturating_sub(started.elapsed())
        .saturating_add(Duration::from_millis(150));
    tokio::time::sleep(remaining).await;
    let _second = mgr.renew_domain_now("managed.example.com").await?;
    assert_eq!(mock_ca.issued_count(), 2);

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn sec_070_storage_rejects_symlinks_and_flock_guards_active_leases() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDirGuard::new("sec070")?;
    let store_dir = tmp.path().join("acme_store");
    let persistence = CertPersistence::new(&store_dir);

    let cert = sign_mock_certificate_chain(
        &["sym.example.com".to_owned()],
        AcmeKeyType::EcdsaP256,
        Duration::from_secs(30 * 86_400),
        "Symlink Guard CA",
    )?;
    persistence.save_certificate(cert).await?;

    // Target secret file with valid 0600 permissions outside the cert dir.
    let external_secret = tmp.path().join("external_0600.pem");
    fs::write(&external_secret, "EXTERNAL_KEY_DATA")?;
    fs::set_permissions(&external_secret, fs::Permissions::from_mode(0o600))?;

    // Replace `privkey.pem` with a symlink to the `0600` file -> MUST fail closed with SymlinkRejected!
    let cert_dir = persistence.cert_dir_for("sym.example.com")?;
    let privkey_path = cert_dir.join("privkey.pem");
    fs::remove_file(&privkey_path)?;
    symlink(&external_secret, &privkey_path)?;

    assert!(matches!(
        verify_secret_file_mode_0600(&privkey_path),
        Err(AcmeError::SymlinkRejected { .. })
    ));
    assert!(matches!(
        persistence.load_certificate("sym.example.com").await,
        Err(AcmeError::SymlinkRejected { .. })
    ));

    // Planted symlink directory inside `<store>/certs/` is rejected by `load_all_certificates`.
    fs::remove_file(&privkey_path)?;
    let planted_dir_link = store_dir.join("certs").join("planted.example.com");
    symlink(tmp.path(), &planted_dir_link)?;
    assert!(matches!(
        persistence.load_all_certificates().await,
        Err(AcmeError::SymlinkRejected { .. })
    ));
    fs::remove_file(&planted_dir_link)?;

    // Kernel advisory `Flock` prevents unlinking/stealing an active lease even when `lease_ttl` is 0s!
    let active_lease = persistence
        .try_acquire_lease("sym.example.com", Duration::ZERO)
        .await?;
    let contender = persistence
        .try_acquire_lease("sym.example.com", Duration::ZERO)
        .await;
    assert!(
        matches!(contender, Err(AcmeError::LeaseBusy { .. })),
        "contender must not unlink or steal an active Flock lease even when lease_ttl == 0"
    );

    active_lease.release().await?;
    let reacquired = persistence
        .try_acquire_lease("sym.example.com", Duration::ZERO)
        .await?;
    reacquired.release().await?;

    Ok(())
}

#[test]
fn sec_072_sha256_matches_nist_fips_180_4_vectors() {
    // Empty input ""
    assert_eq!(
        sha256_pure(b""),
        [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ]
    );
    // Multi-block NIST vector: "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    assert_eq!(
        sha256_pure(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        [
            0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
            0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
            0x19, 0xdb, 0x06, 0xc1,
        ]
    );
}
