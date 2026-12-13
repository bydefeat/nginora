//! High-level `AcmeManager`, lock-free `AcmeCertRegistry`, `CertStoreUpdateSink`, and ACME
//! configuration semantic checks (`NGN-E0145`).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use nginora_config::{
    AcmeChallenge, AcmeConfig, Diagnostic, DiagnosticCode, ListenConfig, NginoraConfig,
};

use crate::challenge::{Alpn01ChallengeMap, Http01ChallengeMap, normalize_sni_domain};
use crate::client::{AcmeOrderClient, InstantAcmeClient};
use crate::dns::Dns01Provider;
use crate::error::AcmeError;
use crate::storage::{CertPersistence, CertificateSummary, IssuedCertificate};

/// Default per-domain cooldown (`5 minutes`) enforced on out-of-band `renew_domain_now` requests
/// to prevent exhausting Let's Encrypt duplicate/failed-validation rate limits (`NGN-SEC-064`).
pub const DEFAULT_MANUAL_RENEW_COOLDOWN: Duration = Duration::from_secs(5 * 60);

/// Callback sink notified whenever `nginora-acme` loads, issues, or renews a TLS certificate.
///
/// Invoked from Control Plane / background tasks (never on Data Plane worker threads), allowing
/// `nginora-proxy` to compile `X509` + `PKey` and atomically swap `ArcSwap<CertStore>` without
/// introducing a circular crate dependency.
pub trait CertStoreUpdateSink: Send + Sync + 'static {
    /// Atomically publishes `cert` into the live TLS certificate store.
    fn on_certificate_updated(&self, cert: Arc<IssuedCertificate>) -> Result<(), AcmeError>;
}

/// Closure adapter implementing [`CertStoreUpdateSink`].
pub struct FnCertUpdateSink<F> {
    func: F,
}

impl<F> FnCertUpdateSink<F>
where
    F: Fn(Arc<IssuedCertificate>) -> Result<(), AcmeError> + Send + Sync + 'static,
{
    /// Wraps `func` as a [`CertStoreUpdateSink`].
    #[must_use]
    pub const fn new(func: F) -> Self {
        Self { func }
    }
}

impl<F> CertStoreUpdateSink for FnCertUpdateSink<F>
where
    F: Fn(Arc<IssuedCertificate>) -> Result<(), AcmeError> + Send + Sync + 'static,
{
    fn on_certificate_updated(&self, cert: Arc<IssuedCertificate>) -> Result<(), AcmeError> {
        (self.func)(cert)
    }
}

/// Lock-free certificate registry backed by [`ArcSwap`], indexed both by primary domain and
/// by every covered Subject Alternative Name (`exact` or `*.wildcard`).
#[derive(Clone, Debug, Default)]
pub struct AcmeCertRegistry {
    by_primary: Arc<ArcSwap<HashMap<String, Arc<IssuedCertificate>>>>,
    by_domain: Arc<ArcSwap<HashMap<String, Arc<IssuedCertificate>>>>,
}

impl AcmeCertRegistry {
    /// Creates an empty lock-free [`AcmeCertRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_primary: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            by_domain: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    /// Publishes `cert` atomically via [`ArcSwap::rcu`].
    pub fn publish(&self, cert: Arc<IssuedCertificate>) {
        let primary_key = normalize_sni_domain(&cert.primary_domain);
        let cert_for_primary = Arc::clone(&cert);
        self.by_primary.rcu(|cur| {
            let mut next = (**cur).clone();
            next.insert(primary_key.clone(), Arc::clone(&cert_for_primary));
            next
        });

        self.by_domain.rcu(|cur| {
            let mut next = (**cur).clone();
            for dom in &cert.domains {
                next.insert(normalize_sni_domain(dom), Arc::clone(&cert));
            }
            next
        });
    }

    /// Looks up an issued certificate by exact SAN or wildcard pattern (`*.example.com`)
    /// in lock-free $O(1)$ time.
    #[must_use]
    pub fn lookup_domain(&self, sni_domain: &str) -> Option<Arc<IssuedCertificate>> {
        let norm = normalize_sni_domain(sni_domain);
        let guard = self.by_domain.load();
        if let Some(exact) = guard.get(&norm) {
            return Some(Arc::clone(exact));
        }
        // RFC 9525 single-label wildcard fallback: `api.example.com` -> `*.example.com`
        if let Some((first_label, parent)) = norm.split_once('.')
            && !first_label.is_empty()
            && parent.contains('.')
        {
            let wildcard_key = format!("*.{parent}");
            if let Some(wild) = guard.get(&wildcard_key) {
                return Some(Arc::clone(wild));
            }
        }
        None
    }

    /// Looks up a certificate bundle by its primary domain key.
    #[must_use]
    pub fn get_primary(&self, primary_domain: &str) -> Option<Arc<IssuedCertificate>> {
        let key = normalize_sni_domain(primary_domain);
        self.by_primary.load().get(&key).cloned()
    }

    /// Returns a sorted snapshot of all distinct loaded ACME certificate bundles.
    #[must_use]
    pub fn list_all(&self) -> Vec<Arc<IssuedCertificate>> {
        let guard = self.by_primary.load();
        let mut certs: Vec<Arc<IssuedCertificate>> = guard.values().cloned().collect();
        certs.sort_by(|a, b| a.primary_domain.cmp(&b.primary_domain));
        certs
    }

    /// Returns the number of distinct certificate bundles currently loaded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_primary.load().len()
    }

    /// Returns `true` if no ACME certificates are currently loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_primary.load().is_empty()
    }
}

/// Snapshot of Prometheus-compatible ACME operational counters and per-domain expiry timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeMetricsSnapshot {
    /// Total successful ACME certificate issuances/renewals (`nginora_acme_renewals_total`).
    pub renewals_succeeded_total: u64,
    /// Total failed ACME issuance/renewal attempts (`nginora_acme_renewal_errors_total`).
    pub renewal_errors_total: u64,
    /// Per-domain `not_after` Unix timestamps (`nginora_tls_cert_expiry_timestamp_seconds{domain}`).
    pub cert_expiry_timestamps: Vec<(String, i64)>,
}

/// Validates ACME configuration invariants against `NginoraConfig`, including `NGN-E0145`
/// (`challenge http-01` enabled without any plaintext port-80 listener) and wildcard `dns-01`
/// enforcement.
#[must_use]
pub fn validate_acme_config(config: &NginoraConfig) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let domain_groups = extract_acme_domain_groups(config);
    if domain_groups.is_empty() {
        return diagnostics;
    }

    let Some(acme) = &config.acme else {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0101,
            "`acme on;` is enabled on one or more `server` blocks, but no top-level `acme {}` block is configured",
            None,
            Some("Add an `acme { email ops@example.com; ... }` block in the main context.".to_owned()),
        ));
        return diagnostics;
    };

    if matches!(acme.challenge, AcmeChallenge::Http01) && !has_plaintext_port_80_listener(config) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0145,
            "ACME `challenge http-01` requires at least one plaintext port 80 listener",
            None,
            Some(
                "Add `listen 80;` to a `server` block or switch to `challenge tls-alpn-01;` on port 443."
                    .to_owned(),
            ),
        ));
    }

    for group in &domain_groups {
        for domain in group {
            if domain.starts_with("*.") && !matches!(acme.challenge, AcmeChallenge::Dns01 { .. }) {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "wildcard ACME server_name `{domain}` requires `challenge dns-01 <provider>;`"
                    ),
                    None,
                    Some(
                        "Configure `challenge dns-01 cloudflare;` (or `route53` / `webhook`)."
                            .to_owned(),
                    ),
                ));
            }
        }
    }

    diagnostics
}

/// Extracts deduplicated, normalized domain groups from all `server` blocks with `acme_enabled == true`.
#[must_use]
pub fn extract_acme_domain_groups(config: &NginoraConfig) -> Vec<Vec<String>> {
    let mut seen_groups = BTreeSet::new();
    let mut groups = Vec::new();

    for server in &config.http.servers {
        if !server.acme_enabled {
            continue;
        }
        let mut names = Vec::new();
        for raw_name in &server.server_names {
            let trimmed = raw_name.trim();
            // Skip catch-all `_`, empty names, and regex `~` server_names for ACME orders.
            if trimmed.is_empty() || trimmed == "_" || trimmed.starts_with('~') {
                continue;
            }
            let norm = normalize_sni_domain(trimmed);
            if !norm.is_empty() && !names.contains(&norm) {
                names.push(norm);
            }
        }
        if !names.is_empty() && seen_groups.insert(names.clone()) {
            groups.push(names);
        }
    }

    groups
}

fn has_plaintext_port_80_listener(config: &NginoraConfig) -> bool {
    config
        .http
        .servers
        .iter()
        .flat_map(|s| &s.listens)
        .any(is_plaintext_port_80)
}

fn is_plaintext_port_80(listen: &ListenConfig) -> bool {
    if listen.ssl || listen.addr.starts_with("unix:") {
        return false;
    }
    let addr = listen.addr.trim();
    addr == "80" || addr.ends_with(":80")
}

/// Builder for [`AcmeManager`].
pub struct AcmeManagerBuilder {
    acme_config: AcmeConfig,
    domain_groups: Vec<Vec<String>>,
    http01: Http01ChallengeMap,
    alpn01: Alpn01ChallengeMap,
    registry: AcmeCertRegistry,
    dns01: Option<Arc<dyn Dns01Provider>>,
    client: Option<Arc<dyn AcmeOrderClient>>,
    update_sink: Option<Arc<dyn CertStoreUpdateSink>>,
    lease_ttl: Duration,
    manual_renew_cooldown: Duration,
}

impl AcmeManagerBuilder {
    /// Starts building an [`AcmeManager`] from `acme_config`.
    #[must_use]
    pub fn new(acme_config: AcmeConfig) -> Self {
        Self {
            acme_config,
            domain_groups: Vec::new(),
            http01: Http01ChallengeMap::new(),
            alpn01: Alpn01ChallengeMap::new(),
            registry: AcmeCertRegistry::new(),
            dns01: None,
            client: None,
            update_sink: None,
            lease_ttl: Duration::from_secs(15 * 60),
            manual_renew_cooldown: DEFAULT_MANUAL_RENEW_COOLDOWN,
        }
    }

    /// Populates `acme_config` and `domain_groups` directly from a full [`NginoraConfig`].
    #[must_use]
    pub fn from_nginora_config(config: &NginoraConfig) -> Self {
        let acme = config.acme.clone().unwrap_or_default();
        let groups = extract_acme_domain_groups(config);
        Self::new(acme).with_domain_groups(groups)
    }

    /// Sets the initial managed domain groups (each `Vec<String>` corresponds to one certificate's SANs).
    #[must_use]
    pub fn with_domain_groups(mut self, groups: Vec<Vec<String>>) -> Self {
        let normalized_groups = groups
            .into_iter()
            .map(|g| {
                g.into_iter()
                    .map(|d| normalize_sni_domain(&d))
                    .filter(|d| !d.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|g| !g.is_empty())
            .collect();
        self.domain_groups = normalized_groups;
        self
    }

    /// Shares an existing [`Http01ChallengeMap`] with `NginoraProxy`.
    #[must_use]
    pub fn with_http01_map(mut self, map: Http01ChallengeMap) -> Self {
        self.http01 = map;
        self
    }

    /// Shares an existing [`Alpn01ChallengeMap`] with `NginoraTlsAccept`.
    #[must_use]
    pub fn with_alpn01_map(mut self, map: Alpn01ChallengeMap) -> Self {
        self.alpn01 = map;
        self
    }

    /// Shares an existing [`AcmeCertRegistry`].
    #[must_use]
    pub fn with_cert_registry(mut self, registry: AcmeCertRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Registers a pluggable [`Dns01Provider`] for `dns-01` challenges.
    #[must_use]
    pub fn with_dns01_provider(mut self, provider: Arc<dyn Dns01Provider>) -> Self {
        self.dns01 = Some(provider);
        self
    }

    /// Overrides the ACME CA order client (defaults to [`InstantAcmeClient`]; inject
    /// [`crate::MockAcmeCaClient`] for offline tests).
    #[must_use]
    pub fn with_order_client(mut self, client: Arc<dyn AcmeOrderClient>) -> Self {
        self.client = Some(client);
        self
    }

    /// Attaches a lock-free [`CertStoreUpdateSink`] notified whenever certificates load or rotate.
    #[must_use]
    pub fn with_update_sink(mut self, sink: Arc<dyn CertStoreUpdateSink>) -> Self {
        self.update_sink = Some(sink);
        self
    }

    /// Configures the filesystem lockfile lease TTL for multi-node HA renewal coordination.
    #[must_use]
    pub const fn with_lease_ttl(mut self, ttl: Duration) -> Self {
        self.lease_ttl = ttl;
        self
    }

    /// Configures the per-domain cooldown enforced on `renew_domain_now` (`NGN-SEC-064`,
    /// defaults to [`DEFAULT_MANUAL_RENEW_COOLDOWN`]).
    #[must_use]
    pub const fn with_manual_renew_cooldown(mut self, cooldown: Duration) -> Self {
        self.manual_renew_cooldown = cooldown;
        self
    }

    /// Finalizes and constructs the [`AcmeManager`].
    #[must_use]
    pub fn build(self) -> AcmeManager {
        let persistence = CertPersistence::new(&self.acme_config.storage);
        let client = self.client.unwrap_or_else(|| {
            Arc::new(InstantAcmeClient::new(
                persistence.clone(),
                self.http01.clone(),
                self.alpn01.clone(),
                self.dns01.clone(),
            ))
        });

        AcmeManager {
            config: ArcSwap::from_pointee(self.acme_config),
            domain_groups: ArcSwap::from_pointee(self.domain_groups),
            http01: self.http01,
            alpn01: self.alpn01,
            registry: self.registry,
            persistence,
            client,
            update_sink: self.update_sink,
            lease_ttl: self.lease_ttl,
            manual_renew_cooldown: self.manual_renew_cooldown,
            manual_renew_last: tokio::sync::Mutex::new(HashMap::new()),
            renewals_succeeded_total: AtomicU64::new(0),
            renewal_errors_total: AtomicU64::new(0),
        }
    }
}

/// Central Control Plane Automated TLS coordinator (`nginora-acme`).
///
/// Safe to share via `Arc<AcmeManager>` across `RenewalScheduler`, `nginora-admin`
/// (`GET /v1/certs`, `POST /v1/certs/{domain}/renew`), and `nginora-proxy`.
pub struct AcmeManager {
    config: ArcSwap<AcmeConfig>,
    domain_groups: ArcSwap<Vec<Vec<String>>>,
    http01: Http01ChallengeMap,
    alpn01: Alpn01ChallengeMap,
    registry: AcmeCertRegistry,
    persistence: CertPersistence,
    client: Arc<dyn AcmeOrderClient>,
    update_sink: Option<Arc<dyn CertStoreUpdateSink>>,
    lease_ttl: Duration,
    manual_renew_cooldown: Duration,
    /// Control-Plane cooldown map guarding `renew_domain_now` against CA rate-limit exhaustion (`NGN-SEC-064`).
    manual_renew_last: tokio::sync::Mutex<HashMap<String, Instant>>,
    renewals_succeeded_total: AtomicU64,
    renewal_errors_total: AtomicU64,
}

impl std::fmt::Debug for AcmeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeManager")
            .field("storage", &self.persistence.root_dir())
            .field("loaded_certs", &self.registry.len())
            .field("manual_renew_cooldown", &self.manual_renew_cooldown)
            .field(
                "renewals_succeeded_total",
                &self.renewals_succeeded_total.load(Ordering::Relaxed),
            )
            .field(
                "renewal_errors_total",
                &self.renewal_errors_total.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl AcmeManager {
    /// Creates an [`AcmeManagerBuilder`].
    #[must_use]
    pub fn builder(acme_config: AcmeConfig) -> AcmeManagerBuilder {
        AcmeManagerBuilder::new(acme_config)
    }

    /// Returns the lock-free HTTP-01 challenge registry for `ProxyHttp::request_filter`.
    #[must_use]
    pub fn http01_challenges(&self) -> &Http01ChallengeMap {
        &self.http01
    }

    /// Returns the lock-free TLS-ALPN-01 challenge registry for `NginoraTlsAccept`.
    #[must_use]
    pub fn alpn01_challenges(&self) -> &Alpn01ChallengeMap {
        &self.alpn01
    }

    /// Returns the lock-free [`AcmeCertRegistry`].
    #[must_use]
    pub fn cert_registry(&self) -> &AcmeCertRegistry {
        &self.registry
    }

    /// Returns the [`CertPersistence`] handle (`0700` / `0600` disk store).
    #[must_use]
    pub fn persistence(&self) -> &CertPersistence {
        &self.persistence
    }

    /// Returns the currently active [`AcmeConfig`] snapshot.
    #[must_use]
    pub fn current_config(&self) -> Arc<AcmeConfig> {
        self.config.load_full()
    }

    /// Returns the currently managed domain groups.
    #[must_use]
    pub fn managed_domain_groups(&self) -> Arc<Vec<Vec<String>>> {
        self.domain_groups.load_full()
    }

    /// Atomically updates the active [`AcmeConfig`] and managed virtual-host domains during a
    /// Tier-1 soft reload (`SIGHUP` or `POST /v1/config/reload`).
    pub fn reconfigure(&self, nginora_config: &NginoraConfig) {
        if let Some(acme) = &nginora_config.acme {
            self.config.store(Arc::new(acme.clone()));
        }
        let groups = extract_acme_domain_groups(nginora_config);
        self.domain_groups.store(Arc::new(groups));
    }

    /// Loads all previously issued `0600` certificates from disk on startup (`spawn_blocking`),
    /// populates [`AcmeCertRegistry`], and notifies [`CertStoreUpdateSink`] so valid certs are
    /// served immediately without unnecessary CA requests.
    pub async fn bootstrap_from_disk(&self) -> Result<usize, AcmeError> {
        self.persistence.ensure_initialized().await?;
        let certs = self.persistence.load_all_certificates().await?;
        let count = certs.len();
        for cert in certs {
            let shared = Arc::new(cert);
            self.registry.publish(Arc::clone(&shared));
            if let Some(sink) = &self.update_sink {
                sink.on_certificate_updated(shared)?;
            }
        }
        Ok(count)
    }

    /// Returns non-secret certificate summaries for `GET /v1/certs` and `nginora acme list`.
    #[must_use]
    pub fn certificate_summaries(&self, now_unix: i64) -> Vec<CertificateSummary> {
        self.registry
            .list_all()
            .into_iter()
            .map(|c| c.summary(now_unix))
            .collect()
    }

    /// Collects current Prometheus counter and expiry gauge values.
    #[must_use]
    pub fn metrics_snapshot(&self) -> AcmeMetricsSnapshot {
        let expiries = self
            .registry
            .list_all()
            .into_iter()
            .flat_map(|cert| {
                let ts = cert.not_after_unix;
                cert.domains
                    .iter()
                    .map(move |d| (d.clone(), ts))
                    .collect::<Vec<_>>()
            })
            .collect();

        AcmeMetricsSnapshot {
            renewals_succeeded_total: self.renewals_succeeded_total.load(Ordering::Relaxed),
            renewal_errors_total: self.renewal_errors_total.load(Ordering::Relaxed),
            cert_expiry_timestamps: expiries,
        }
    }

    /// Checks whether `domains` requires issuance or renewal at `now_unix`, and if so, issues,
    /// atomically persists (`0600`), and hot-swaps the certificate.
    ///
    /// Returns `Ok(None)` if an up-to-date certificate is already loaded.
    pub async fn ensure_group_valid(
        &self,
        domains: &[String],
        now_unix: i64,
    ) -> Result<Option<Arc<IssuedCertificate>>, AcmeError> {
        let primary = domains
            .first()
            .ok_or_else(|| AcmeError::Config("empty ACME domain group".to_owned()))?;
        let cfg = self.config.load_full();
        let renew_before = cfg.renew_before.as_duration();

        // Fast lock-free check against in-memory registry (or disk if not yet loaded).
        let existing = if let Some(in_mem) = self.registry.get_primary(primary) {
            Some(in_mem)
        } else if let Some(on_disk) = self.persistence.load_certificate(primary).await? {
            let shared = Arc::new(on_disk);
            self.registry.publish(Arc::clone(&shared));
            if let Some(sink) = &self.update_sink {
                sink.on_certificate_updated(Arc::clone(&shared))?;
            }
            Some(shared)
        } else {
            None
        };

        if let Some(cert) = existing {
            let covers_all = domains
                .iter()
                .all(|d| cert.domains.iter().any(|cd| cd.eq_ignore_ascii_case(d)));
            if covers_all && !cert.needs_renewal(now_unix, renew_before) {
                return Ok(None);
            }
        }

        let issued = self.issue_and_publish(domains).await?;
        Ok(Some(issued))
    }

    /// Evaluates all managed `acme on;` domain groups at `now_unix` and issues/renews any missing
    /// or expiring certificates.
    pub async fn reconcile_all_at(
        &self,
        now_unix: i64,
    ) -> Vec<(String, Result<Option<Arc<IssuedCertificate>>, AcmeError>)> {
        let groups = self.domain_groups.load_full();
        let mut outcomes = Vec::with_capacity(groups.len());
        for group in groups.iter() {
            let label = group.first().cloned().unwrap_or_default();
            let res = self.ensure_group_valid(group, now_unix).await;
            outcomes.push((label, res));
        }
        outcomes
    }

    /// Triggers an immediate out-of-band certificate renewal for `domain`
    /// (`POST /v1/certs/{domain}/renew` and `nginora acme renew`).
    ///
    /// Enforces both the configured `acme on;` managed-domain allowlist and per-domain cooldown
    /// (`NGN-SEC-064`).
    pub async fn renew_domain_now(
        &self,
        domain: &str,
    ) -> Result<Arc<IssuedCertificate>, AcmeError> {
        let norm = normalize_sni_domain(domain);
        if norm.is_empty() {
            return Err(AcmeError::InvalidDomain {
                domain: domain.to_owned(),
                reason: "domain cannot be empty".to_owned(),
            });
        }

        let groups = self.domain_groups.load_full();
        let target_domains = groups
            .iter()
            .find(|g| g.iter().any(|d| d == &norm))
            .cloned()
            .ok_or_else(|| AcmeError::DomainNotManaged { domain: norm })?;

        let primary = target_domains
            .first()
            .cloned()
            .ok_or_else(|| AcmeError::Config("empty ACME domain list".to_owned()))?;

        if !self.manual_renew_cooldown.is_zero() {
            let now = Instant::now();
            let mut cooldowns = self.manual_renew_last.lock().await;
            if let Some(&last_at) = cooldowns.get(&primary) {
                let elapsed = now.saturating_duration_since(last_at);
                if elapsed < self.manual_renew_cooldown {
                    return Err(AcmeError::RenewalCooldown {
                        domain: primary,
                        retry_after: self.manual_renew_cooldown.saturating_sub(elapsed),
                    });
                }
            }
            // Bound map size to currently configured groups before recording timestamp.
            if cooldowns.len() > groups.len().saturating_add(16) {
                cooldowns.retain(|k, _| groups.iter().any(|g| g.first() == Some(k)));
            }
            cooldowns.insert(primary, now);
        }

        self.issue_and_publish(&target_domains).await
    }

    async fn issue_and_publish(
        &self,
        domains: &[String],
    ) -> Result<Arc<IssuedCertificate>, AcmeError> {
        let primary = domains
            .first()
            .ok_or_else(|| AcmeError::Config("empty ACME domain list".to_owned()))?;
        let lease = self
            .persistence
            .try_acquire_lease(primary, self.lease_ttl)
            .await?;

        let cfg = self.config.load_full();
        let order_res = self.client.issue_certificate(&cfg, domains).await;

        let publish_res = match order_res {
            Ok(cert) => {
                if let Err(err) = self.persistence.save_certificate(cert.clone()).await {
                    self.renewal_errors_total.fetch_add(1, Ordering::Relaxed);
                    Err(err)
                } else {
                    let shared = Arc::new(cert);
                    self.registry.publish(Arc::clone(&shared));
                    if let Some(sink) = &self.update_sink
                        && let Err(err) = sink.on_certificate_updated(Arc::clone(&shared))
                    {
                        self.renewal_errors_total.fetch_add(1, Ordering::Relaxed);
                        let _ = lease.release().await;
                        return Err(err);
                    }
                    self.renewals_succeeded_total
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::info!(
                        primary_domain = %shared.primary_domain,
                        not_after_unix = shared.not_after_unix,
                        "ACME certificate issued and atomically hot-swapped"
                    );
                    Ok(shared)
                }
            }
            Err(err) => {
                self.renewal_errors_total.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    primary_domain = %primary,
                    error = %err,
                    "ACME certificate issuance/renewal failed"
                );
                Err(err)
            }
        };

        let _ = lease.release().await;
        publish_res
    }
}
