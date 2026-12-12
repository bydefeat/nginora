//! Atomic `0700` / `0600` certificate and ACME account persistence (`CertPersistence`).
//!
//! All disk I/O runs exclusively inside `tokio::task::spawn_blocking` so Pingora and Tokio
//! async worker threads are never blocked. Private keys and ACME account credentials are wrapped
//! in [`SecretString`] and rejected on load if group/world-accessible (`mode & 0o077 != 0`).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nginora_config::SecretString;
use serde::{Deserialize, Serialize};

use crate::challenge::normalize_sni_domain;
use crate::error::AcmeError;
use crate::x509::parse_leaf_cert_metadata_from_pem;

/// Monotonic counter ensuring unique `.tmp.<pid>.<seq>` filenames during concurrent atomic writes.
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// On-disk metadata stored alongside `fullchain.pem` and `privkey.pem` at
/// `certs/<domain>/meta.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCertMeta {
    /// Primary domain key for this certificate bundle.
    pub primary_domain: String,
    /// Full list of DNS Subject Alternative Names covered by the certificate.
    pub domains: Vec<String>,
    /// Unix timestamp (UTC seconds) when Nginora persisted this certificate.
    pub issued_at_unix: i64,
    /// X.509 `notBefore` Unix timestamp (UTC seconds).
    pub not_before_unix: i64,
    /// X.509 `notAfter` Unix timestamp (UTC seconds).
    pub not_after_unix: i64,
    /// Certificate issuer Common Name.
    pub issuer: String,
    /// Key algorithm identifier (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`).
    pub key_type: String,
}

/// Complete issued TLS certificate bundle in memory, ready for atomic `CertStore` publication.
///
/// `privkey_pem` is stored as [`SecretString`] so debug logging and Admin API serialization
/// always output `"[REDACTED]"`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedCertificate {
    /// Primary domain name.
    pub primary_domain: String,
    /// All DNS Subject Alternative Names covered by this certificate.
    pub domains: Vec<String>,
    /// Full PEM certificate chain (`leaf` + intermediates).
    pub fullchain_pem: String,
    /// PEM-encoded PKCS#8 private key (`"[REDACTED]"` in `Debug`/`Display`/`Serialize`).
    pub privkey_pem: SecretString,
    /// Issuance Unix timestamp (UTC seconds).
    pub issued_at_unix: i64,
    /// X.509 `notBefore` Unix timestamp (UTC seconds).
    pub not_before_unix: i64,
    /// X.509 `notAfter` Unix timestamp (UTC seconds).
    pub not_after_unix: i64,
    /// Certificate issuer Common Name.
    pub issuer: String,
    /// Key algorithm identifier (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`).
    pub key_type: String,
}

impl fmt::Debug for IssuedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCertificate")
            .field("primary_domain", &self.primary_domain)
            .field("domains", &self.domains)
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("issuer", &self.issuer)
            .field("key_type", &self.key_type)
            .field("privkey_pem", &self.privkey_pem)
            .finish()
    }
}

impl IssuedCertificate {
    /// Constructs an [`IssuedCertificate`] by parsing `not_before`, `not_after`, and `issuer`
    /// directly from the leaf X.509 certificate in `fullchain_pem`.
    pub fn from_pem_bundle(
        domains: Vec<String>,
        fullchain_pem: String,
        privkey_pem: SecretString,
        key_type: impl Into<String>,
        issued_at_unix: i64,
    ) -> Result<Self, AcmeError> {
        let primary_domain = domains.first().cloned().ok_or_else(|| {
            AcmeError::Config("certificate requires at least one domain".to_owned())
        })?;
        let parsed = parse_leaf_cert_metadata_from_pem(&fullchain_pem)?;
        Ok(Self {
            primary_domain,
            domains,
            fullchain_pem,
            privkey_pem,
            issued_at_unix,
            not_before_unix: parsed.not_before_unix,
            not_after_unix: parsed.not_after_unix,
            issuer: parsed.issuer,
            key_type: key_type.into(),
        })
    }

    /// Remaining seconds before expiry at `now_unix` (`0` if already expired).
    #[must_use]
    pub fn remaining_secs(&self, now_unix: i64) -> u64 {
        if self.not_after_unix <= now_unix {
            0
        } else {
            u64::try_from(self.not_after_unix.saturating_sub(now_unix)).unwrap_or(0)
        }
    }

    /// Total validity window in seconds (`not_after - not_before`).
    #[must_use]
    pub fn total_lifetime_secs(&self) -> u64 {
        if self.not_after_unix <= self.not_before_unix {
            0
        } else {
            u64::try_from(self.not_after_unix.saturating_sub(self.not_before_unix)).unwrap_or(0)
        }
    }

    /// Determines whether this certificate should be renewed at `now_unix` according to
    /// `docs/WAF_ACME_AND_ADMIN_API.md` §2.3:
    /// - Already expired (`now_unix >= not_after_unix`), OR
    /// - Remaining lifetime `< renew_before` (default `30d`), OR
    /// - Remaining lifetime `< 33%` of total certificate lifetime (supporting short-lived 6-day ACME profiles).
    #[must_use]
    pub fn needs_renewal(&self, now_unix: i64, renew_before: Duration) -> bool {
        if now_unix >= self.not_after_unix {
            return true;
        }
        let remaining = self.remaining_secs(now_unix);
        if remaining < renew_before.as_secs() {
            return true;
        }
        let total = self.total_lifetime_secs();
        if total == 0 {
            return true;
        }
        remaining.saturating_mul(100) < total.saturating_mul(33)
    }

    /// Produces a non-secret summary suitable for `GET /v1/certs` and Prometheus expiry gauges.
    #[must_use]
    pub fn summary(&self, now_unix: i64) -> CertificateSummary {
        let rem_secs = self.remaining_secs(now_unix);
        CertificateSummary {
            primary_domain: self.primary_domain.clone(),
            domains: self.domains.clone(),
            issuer: self.issuer.clone(),
            not_before_unix: self.not_before_unix,
            not_after_unix: self.not_after_unix,
            days_remaining: rem_secs / 86_400,
            source: "acme".to_owned(),
            key_type: self.key_type.clone(),
        }
    }

    fn to_meta(&self) -> StoredCertMeta {
        StoredCertMeta {
            primary_domain: self.primary_domain.clone(),
            domains: self.domains.clone(),
            issued_at_unix: self.issued_at_unix,
            not_before_unix: self.not_before_unix,
            not_after_unix: self.not_after_unix,
            issuer: self.issuer.clone(),
            key_type: self.key_type.clone(),
        }
    }
}

/// Redacted certificate metadata returned to `nginora-admin` (`GET /v1/certs`) and `nginora-cli`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateSummary {
    /// Primary certificate domain.
    pub primary_domain: String,
    /// Covered Subject Alternative Names.
    pub domains: Vec<String>,
    /// Issuer Common Name.
    pub issuer: String,
    /// `notBefore` Unix timestamp (seconds).
    pub not_before_unix: i64,
    /// `notAfter` Unix timestamp (seconds).
    pub not_after_unix: i64,
    /// Whole days remaining before expiration.
    pub days_remaining: u64,
    /// Certificate source (`"acme"`).
    pub source: String,
    /// Key algorithm (`"ecdsa-p256"`, etc.).
    pub key_type: String,
}

/// Sanitizes a domain name into a safe single-component directory name under `certs/`,
/// mapping leading `*.` wildcards to `_wildcard_.` and rejecting traversal characters.
pub fn sanitize_domain_dir_name(domain: &str) -> Result<String, AcmeError> {
    let norm = normalize_sni_domain(domain);
    if norm.is_empty()
        || norm == "."
        || norm == ".."
        || norm.contains("..")
        || norm.contains('/')
        || norm.contains('\\')
        || norm.contains('\0')
    {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "domain contains forbidden path characters".to_owned(),
        });
    }

    let mapped = if let Some(rest) = norm.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err(AcmeError::InvalidDomain {
                domain: domain.to_owned(),
                reason: "malformed wildcard domain".to_owned(),
            });
        }
        format!("_wildcard_.{rest}")
    } else if norm.contains('*') {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "wildcard `*` is only permitted as a leading `*.` label".to_owned(),
        });
    } else {
        norm
    };

    if !mapped
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "domain contains non-hostname characters".to_owned(),
        });
    }

    Ok(mapped)
}

/// Permission-hardened (`0700` dirs, `0600` files) atomic ACME storage manager.
///
/// Layout (`docs/WAF_ACME_AND_ADMIN_API.md` §2.3):
/// - `<root>/account.json` (`0600`)
/// - `<root>/certs/<domain>/fullchain.pem` (`0600`)
/// - `<root>/certs/<domain>/privkey.pem` (`0600`)
/// - `<root>/certs/<domain>/meta.json` (`0600`)
#[derive(Debug, Clone)]
pub struct CertPersistence {
    root: PathBuf,
}

impl CertPersistence {
    /// Creates a [`CertPersistence`] handle rooted at `storage_dir`.
    #[must_use]
    pub fn new(storage_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: storage_dir.into(),
        }
    }

    /// Returns the base ACME storage directory path.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    /// Returns the path to `account.json`.
    #[must_use]
    pub fn account_path(&self) -> PathBuf {
        self.root.join("account.json")
    }

    /// Returns the directory path for a specific domain (`<root>/certs/<sanitized_domain>`).
    pub fn cert_dir_for(&self, primary_domain: &str) -> Result<PathBuf, AcmeError> {
        let dir_name = sanitize_domain_dir_name(primary_domain)?;
        Ok(self.root.join("certs").join(dir_name))
    }

    /// Ensures `<root>` and `<root>/certs` exist with strict `0700` permissions on `spawn_blocking`.
    pub async fn ensure_initialized(&self) -> Result<(), AcmeError> {
        let root = self.root.clone();
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            ensure_dir_0700(&root.join("certs"))?;
            Ok(())
        })
        .await
    }

    /// Atomically persists serialized `instant_acme::AccountCredentials` JSON (`SecretString`)
    /// to `<root>/account.json` with mode `0600`.
    pub async fn save_account_json(&self, credentials_json: SecretString) -> Result<(), AcmeError> {
        let root = self.root.clone();
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            let path = root.join("account.json");
            atomic_write_0600(&path, credentials_json.expose().as_bytes())
        })
        .await
    }

    /// Loads `<root>/account.json` if it exists, rejecting group/world-accessible permissions
    /// (`mode & 0o077 != 0`).
    pub async fn load_account_json(&self) -> Result<Option<SecretString>, AcmeError> {
        let path = self.account_path();
        run_blocking(move || {
            if !path.exists() {
                return Ok(None);
            }
            verify_secret_file_mode_0600(&path)?;
            let content = fs::read_to_string(&path).map_err(|e| AcmeError::io(&path, e))?;
            Ok(Some(SecretString::new(content)))
        })
        .await
    }

    /// Atomically writes `fullchain.pem`, `privkey.pem`, and `meta.json` with `0600` permissions
    /// inside `<root>/certs/<domain>/` (`0700`).
    pub async fn save_certificate(&self, cert: IssuedCertificate) -> Result<(), AcmeError> {
        let root = self.root.clone();
        let cert_dir = self.cert_dir_for(&cert.primary_domain)?;
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            ensure_dir_0700(&root.join("certs"))?;
            ensure_dir_0700(&cert_dir)?;

            let meta_bytes = serde_json::to_vec_pretty(&cert.to_meta())?;
            // Write private key first with strict 0600 mode, then fullchain, then meta commit marker.
            atomic_write_0600(
                &cert_dir.join("privkey.pem"),
                cert.privkey_pem.expose().as_bytes(),
            )?;
            atomic_write_0600(
                &cert_dir.join("fullchain.pem"),
                cert.fullchain_pem.as_bytes(),
            )?;
            atomic_write_0600(&cert_dir.join("meta.json"), &meta_bytes)?;
            Ok(())
        })
        .await
    }

    /// Loads a persisted certificate bundle for `primary_domain` if present on disk, verifying
    /// `0600` permissions on `privkey.pem`.
    pub async fn load_certificate(
        &self,
        primary_domain: &str,
    ) -> Result<Option<IssuedCertificate>, AcmeError> {
        let cert_dir = self.cert_dir_for(primary_domain)?;
        let fallback_domain = normalize_sni_domain(primary_domain);
        run_blocking(move || load_cert_from_dir_sync(&cert_dir, Some(&fallback_domain))).await
    }

    /// Scans `<root>/certs/*` on `spawn_blocking` and loads all persisted certificate bundles.
    pub async fn load_all_certificates(&self) -> Result<Vec<IssuedCertificate>, AcmeError> {
        let certs_root = self.root.join("certs");
        run_blocking(move || {
            if !certs_root.exists() {
                return Ok(Vec::new());
            }
            let entries = fs::read_dir(&certs_root).map_err(|e| AcmeError::io(&certs_root, e))?;
            let mut loaded = Vec::new();
            for entry_res in entries {
                let entry = entry_res.map_err(|e| AcmeError::io(&certs_root, e))?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let dir_name = entry.file_name().to_str().map(|name| {
                    name.strip_prefix("_wildcard_.")
                        .map_or_else(|| name.to_owned(), |rest| format!("*.{rest}"))
                });
                if let Some(cert) = load_cert_from_dir_sync(&path, dir_name.as_deref())? {
                    loaded.push(cert);
                }
            }
            loaded.sort_by(|a, b| a.primary_domain.cmp(&b.primary_domain));
            Ok(loaded)
        })
        .await
    }

    /// Attempts to acquire an atomic filesystem renewal lease lock for `primary_domain`
    /// (`docs/WAF_ACME_AND_ADMIN_API.md` §2.3 Multi-Node HA Coordination).
    ///
    /// Automatically reclaims crashed-node locks older than `lease_ttl`.
    pub async fn try_acquire_lease(
        &self,
        primary_domain: &str,
        lease_ttl: Duration,
    ) -> Result<DomainLeaseGuard, AcmeError> {
        let root = self.root.clone();
        let cert_dir = self.cert_dir_for(primary_domain)?;
        let domain_label = primary_domain.to_owned();
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            ensure_dir_0700(&root.join("certs"))?;
            ensure_dir_0700(&cert_dir)?;

            let lock_path = cert_dir.join(".renewal.lock");
            if lock_path.exists()
                && let Ok(meta) = fs::metadata(&lock_path)
                && let Ok(modified) = meta.modified()
                && let Ok(age) = SystemTime::now().duration_since(modified)
                && age >= lease_ttl
            {
                let _ = fs::remove_file(&lock_path);
            }

            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }

            match opts.open(&lock_path) {
                Ok(mut file) => {
                    let now_secs = current_unix_timestamp();
                    let payload = format!("pid={}\nts={now_secs}\n", std::process::id());
                    file.write_all(payload.as_bytes())
                        .map_err(|e| AcmeError::io(&lock_path, e))?;
                    file.sync_all().map_err(|e| AcmeError::io(&lock_path, e))?;
                    Ok(DomainLeaseGuard { lock_path })
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(AcmeError::LeaseBusy {
                        domain: domain_label,
                    })
                }
                Err(err) => Err(AcmeError::io(&lock_path, err)),
            }
        })
        .await
    }
}

/// Handle representing an acquired per-domain renewal lockfile; call [`DomainLeaseGuard::release`]
/// after renewal finishes.
#[derive(Debug)]
pub struct DomainLeaseGuard {
    lock_path: PathBuf,
}

impl DomainLeaseGuard {
    /// Releases the lockfile asynchronously on `spawn_blocking`.
    pub async fn release(self) -> Result<(), AcmeError> {
        let path = self.lock_path;
        run_blocking(move || {
            if path.exists() {
                fs::remove_file(&path).map_err(|e| AcmeError::io(&path, e))?;
            }
            Ok(())
        })
        .await
    }
}

/// Returns current UTC Unix timestamp in seconds.
#[must_use]
pub fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn run_blocking<F, T>(func: F) -> Result<T, AcmeError>
where
    F: FnOnce() -> Result<T, AcmeError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(func)
        .await
        .map_err(|err| AcmeError::BlockingTask(err.to_string()))?
}

fn load_cert_from_dir_sync(
    cert_dir: &Path,
    fallback_domain: Option<&str>,
) -> Result<Option<IssuedCertificate>, AcmeError> {
    let fullchain_path = cert_dir.join("fullchain.pem");
    let privkey_path = cert_dir.join("privkey.pem");
    let meta_path = cert_dir.join("meta.json");

    if !fullchain_path.exists() || !privkey_path.exists() {
        return Ok(None);
    }

    verify_secret_file_mode_0600(&privkey_path)?;

    let fullchain_pem =
        fs::read_to_string(&fullchain_path).map_err(|e| AcmeError::io(&fullchain_path, e))?;
    let privkey_raw =
        fs::read_to_string(&privkey_path).map_err(|e| AcmeError::io(&privkey_path, e))?;
    let privkey_pem = SecretString::new(privkey_raw);

    if meta_path.exists() {
        let meta_raw = fs::read_to_string(&meta_path).map_err(|e| AcmeError::io(&meta_path, e))?;
        let meta: StoredCertMeta = serde_json::from_str(&meta_raw)?;
        return Ok(Some(IssuedCertificate {
            primary_domain: meta.primary_domain,
            domains: meta.domains,
            fullchain_pem,
            privkey_pem,
            issued_at_unix: meta.issued_at_unix,
            not_before_unix: meta.not_before_unix,
            not_after_unix: meta.not_after_unix,
            issuer: meta.issuer,
            key_type: meta.key_type,
        }));
    }

    // Reconstruct metadata directly from X.509 DER if meta.json is absent.
    let domain = fallback_domain
        .ok_or_else(|| AcmeError::CertParse("missing meta.json and fallback domain".to_owned()))?
        .to_owned();
    let cert = IssuedCertificate::from_pem_bundle(
        vec![domain],
        fullchain_pem,
        privkey_pem,
        "ecdsa-p256",
        current_unix_timestamp(),
    )?;
    Ok(Some(cert))
}

fn ensure_dir_0700(dir: &Path) -> Result<(), AcmeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|e| AcmeError::io(dir, e))?;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| AcmeError::io(dir, e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| AcmeError::io(dir, e))?;
    }
    Ok(())
}

/// Verifies that a sensitive file (`privkey.pem` or `account.json`) has no group/world permission
/// bits set (`mode & 0o077 == 0`), matching `docs/SECURITY.md` §2.
pub fn verify_secret_file_mode_0600(path: &Path) -> Result<(), AcmeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|e| AcmeError::io(path, e))?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(AcmeError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Atomically writes `contents` to `target_path` by creating a sibling `.tmp.<pid>.<seq>` file
/// with `0600` permissions BEFORE writing any bytes, flushing via `sync_all()`, and renaming over
/// `target_path`.
fn atomic_write_0600(target_path: &Path, contents: &[u8]) -> Result<(), AcmeError> {
    let parent = target_path.parent().ok_or_else(|| {
        AcmeError::io(
            target_path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory"),
        )
    })?;
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("acme_secret");

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_result = (|| -> Result<(), AcmeError> {
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| AcmeError::io(&tmp_path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| AcmeError::io(&tmp_path, e))?;
        }
        file.write_all(contents)
            .map_err(|e| AcmeError::io(&tmp_path, e))?;
        file.sync_all().map_err(|e| AcmeError::io(&tmp_path, e))?;
        drop(file);

        fs::rename(&tmp_path, target_path).map_err(|e| AcmeError::io(target_path, e))?;

        // Best-effort directory metadata fsync on Unix for crash durability.
        #[cfg(unix)]
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}
