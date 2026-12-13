//! Cross-thread FastCGI keepalive connection pool (`FCGI_KEEP_CONN`).
//!
//! Uses `tokio::sync::Mutex` strictly around O(1) idle deque pop/push operations (never held
//! across socket I/O `.await` points) and atomic counters for lock-free observability.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::error::FastCgiError;
use crate::params::DEFAULT_CONNECT_TIMEOUT;
use crate::transport::{FastCgiEndpoint, FastCgiStream};

/// Default per-endpoint maximum concurrent active FastCGI connections (`NGN-SEC-068`).
pub const DEFAULT_MAX_ACTIVE_PER_ENDPOINT: usize = 256;

/// Configuration for [`FastCgiPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastCgiPoolConfig {
    /// Maximum idle keepalive connections retained per FastCGI endpoint (default `64`).
    pub max_idle_per_endpoint: usize,
    /// Maximum idle duration before an unused connection is evicted (default `60s`).
    pub idle_timeout: Duration,
    /// Default connect timeout for new connections (default `10s`).
    pub connect_timeout: Duration,
    /// Maximum FastCGI requests served on a single keepalive connection before recycling
    /// (`0` = unlimited, default `1000`).
    pub max_requests_per_conn: u64,
    /// Optional per-endpoint active connection cap enforced via a non-blocking semaphore
    /// (default `Some(256)`). When saturated, [`FastCgiPool::acquire`] fails fast with
    /// [`FastCgiError::PoolOverloaded`] (`503 Service Unavailable`).
    pub max_active_per_endpoint: Option<usize>,
}

impl Default for FastCgiPoolConfig {
    fn default() -> Self {
        Self {
            max_idle_per_endpoint: 64,
            idle_timeout: Duration::from_secs(60),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_requests_per_conn: 1000,
            max_active_per_endpoint: Some(DEFAULT_MAX_ACTIVE_PER_ENDPOINT),
        }
    }
}

impl FastCgiPoolConfig {
    /// Overrides the per-endpoint concurrent active connection cap (`max_active_per_endpoint`).
    #[must_use]
    pub const fn with_max_active_per_endpoint(mut self, cap: Option<usize>) -> Self {
        self.max_active_per_endpoint = cap;
        self
    }
}

/// Point-in-time snapshot of [`FastCgiPool`] telemetry counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FastCgiPoolStats {
    /// Total requests that reused a warm pooled connection.
    pub pool_hits: u64,
    /// Total requests that opened a fresh backend connection.
    pub pool_misses: u64,
    /// Total connections created.
    pub connections_created: u64,
    /// Total connections returned cleanly to the idle pool.
    pub connections_returned: u64,
    /// Total stale, expired, or overflow idle connections evicted.
    pub connections_evicted: u64,
    /// Currently checked-out active connections.
    pub active_connections: usize,
}

#[derive(Debug)]
struct PoolMetrics {
    pool_hits: AtomicU64,
    pool_misses: AtomicU64,
    connections_created: AtomicU64,
    connections_returned: AtomicU64,
    connections_evicted: AtomicU64,
    active_connections: AtomicUsize,
}

impl Default for PoolMetrics {
    fn default() -> Self {
        Self {
            pool_hits: AtomicU64::new(0),
            pool_misses: AtomicU64::new(0),
            connections_created: AtomicU64::new(0),
            connections_returned: AtomicU64::new(0),
            connections_evicted: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
        }
    }
}

impl PoolMetrics {
    fn snapshot(&self) -> FastCgiPoolStats {
        FastCgiPoolStats {
            pool_hits: self.pool_hits.load(Ordering::Relaxed),
            pool_misses: self.pool_misses.load(Ordering::Relaxed),
            connections_created: self.connections_created.load(Ordering::Relaxed),
            connections_returned: self.connections_returned.load(Ordering::Relaxed),
            connections_evicted: self.connections_evicted.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug)]
struct IdleConn {
    stream: FastCgiStream,
    last_used: Instant,
    requests_served: u64,
}

#[derive(Debug)]
struct EndpointPool {
    idle: Mutex<VecDeque<IdleConn>>,
    active_permits: Option<Arc<Semaphore>>,
    max_active_limit: Option<usize>,
}

impl EndpointPool {
    fn new(max_active_per_endpoint: Option<usize>) -> Self {
        Self {
            idle: Mutex::new(VecDeque::new()),
            active_permits: max_active_per_endpoint.map(|cap| Arc::new(Semaphore::new(cap))),
            max_active_limit: max_active_per_endpoint,
        }
    }
}

#[derive(Debug)]
struct FastCgiPoolInner {
    config: FastCgiPoolConfig,
    endpoints: Mutex<HashMap<FastCgiEndpoint, Arc<EndpointPool>>>,
    metrics: PoolMetrics,
}

/// RAII token tracking an in-flight active connection and its optional per-endpoint semaphore
/// permit so both `active_connections` and the permit are always released even if a request future
/// is cancelled or a response stream is dropped early.
#[derive(Debug)]
struct ActiveConnGuard {
    inner: Arc<FastCgiPoolInner>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.inner
            .metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// A checked-out FastCGI connection obtained from [`FastCgiPool`].
#[derive(Debug)]
pub struct PooledConnection {
    stream: Option<FastCgiStream>,
    endpoint: FastCgiEndpoint,
    endpoint_pool: Option<Arc<EndpointPool>>,
    reused: bool,
    requests_served: u64,
    _active_guard: ActiveConnGuard,
}

impl PooledConnection {
    /// Returns a mutable reference to the underlying TCP or UDS transport.
    pub fn stream_mut(&mut self) -> Result<&mut FastCgiStream, FastCgiError> {
        self.stream.as_mut().ok_or_else(|| {
            FastCgiError::Protocol("pooled FastCGI stream already consumed".to_owned())
        })
    }

    /// Takes ownership of the underlying [`FastCgiStream`] so it can be split for concurrent
    /// full-duplex streaming while keeping the pool's active connection guard alive.
    pub fn take_stream(&mut self) -> Result<FastCgiStream, FastCgiError> {
        self.stream.take().ok_or_else(|| {
            FastCgiError::Protocol("pooled FastCGI stream already consumed".to_owned())
        })
    }

    /// Restores a reunited [`FastCgiStream`] prior to calling [`Self::release`].
    pub fn restore_stream(&mut self, stream: FastCgiStream) {
        self.stream = Some(stream);
    }

    /// Returns `true` if this connection was reused from the idle keepalive pool.
    #[must_use]
    pub const fn is_reused(&self) -> bool {
        self.reused
    }

    /// Returns the number of completed requests previously served by this connection.
    #[must_use]
    pub const fn requests_served(&self) -> u64 {
        self.requests_served
    }

    /// Returns the endpoint this connection is attached to.
    #[must_use]
    pub fn endpoint(&self) -> &FastCgiEndpoint {
        &self.endpoint
    }

    /// Returns this connection to its [`FastCgiPool`] if `reusable` is `true` and pool limits
    /// permit; otherwise drops the socket cleanly.
    pub async fn release(mut self, reusable: bool) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        let pool_inner = Arc::clone(&self._active_guard.inner);

        if !reusable || pool_inner.config.max_idle_per_endpoint == 0 {
            return;
        }

        let next_count = self.requests_served.saturating_add(1);
        let max_reqs = pool_inner.config.max_requests_per_conn;
        if max_reqs > 0 && next_count >= max_reqs {
            pool_inner
                .metrics
                .connections_evicted
                .fetch_add(1, Ordering::Relaxed);
            return;
        }

        if !stream.is_idle_healthy() {
            pool_inner
                .metrics
                .connections_evicted
                .fetch_add(1, Ordering::Relaxed);
            return;
        }

        let Some(ep_pool) = self.endpoint_pool.take() else {
            return;
        };

        let mut deque = ep_pool.idle.lock().await;
        while deque.len() >= pool_inner.config.max_idle_per_endpoint {
            if deque.pop_front().is_some() {
                pool_inner
                    .metrics
                    .connections_evicted
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        deque.push_back(IdleConn {
            stream,
            last_used: Instant::now(),
            requests_served: next_count,
        });
        drop(deque);

        pool_inner
            .metrics
            .connections_returned
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Shared cross-thread FastCGI keepalive connection pool supporting both TCP and Unix Domain
/// Sockets.
///
/// Cheap to clone (`Arc`-backed) and safe to share across all Pingora Tokio worker threads.
#[derive(Debug, Clone)]
pub struct FastCgiPool {
    inner: Arc<FastCgiPoolInner>,
}

impl Default for FastCgiPool {
    fn default() -> Self {
        Self::new(FastCgiPoolConfig::default())
    }
}

impl FastCgiPool {
    /// Creates a new cross-thread [`FastCgiPool`] with the supplied configuration.
    #[must_use]
    pub fn new(config: FastCgiPoolConfig) -> Self {
        Self {
            inner: Arc::new(FastCgiPoolInner {
                config,
                endpoints: Mutex::new(HashMap::new()),
                metrics: PoolMetrics::default(),
            }),
        }
    }

    /// Returns the pool configuration.
    #[must_use]
    pub fn config(&self) -> &FastCgiPoolConfig {
        &self.inner.config
    }

    /// Returns a point-in-time snapshot of pool hit/miss/eviction metrics.
    #[must_use]
    pub fn stats(&self) -> FastCgiPoolStats {
        self.inner.metrics.snapshot()
    }

    /// Returns the current number of idle pooled connections for `endpoint`.
    pub async fn idle_count(&self, endpoint: &FastCgiEndpoint) -> usize {
        let ep_pool = {
            let map = self.inner.endpoints.lock().await;
            map.get(endpoint).cloned()
        };
        match ep_pool {
            Some(pool) => pool.idle.lock().await.len(),
            None => 0,
        }
    }

    /// Acquires a connection for `endpoint`, preferring a warm idle keepalive socket when
    /// `allow_reuse` is `true` and falling back to opening a new TCP/UDS connection.
    ///
    /// If `max_active_per_endpoint` is configured and already saturated, fails fast with
    /// [`FastCgiError::PoolOverloaded`] (`503`).
    pub async fn acquire(
        &self,
        endpoint: &FastCgiEndpoint,
        connect_timeout: Duration,
        allow_reuse: bool,
    ) -> Result<PooledConnection, FastCgiError> {
        let ep_pool = self.get_or_create_endpoint_pool(endpoint).await;

        let permit = match &ep_pool.active_permits {
            Some(sem) => {
                let owned = Arc::clone(sem).try_acquire_owned().map_err(|_| {
                    FastCgiError::PoolOverloaded {
                        limit: ep_pool.max_active_limit.unwrap_or(0),
                    }
                })?;
                Some(owned)
            }
            None => None,
        };

        if allow_reuse && self.inner.config.max_idle_per_endpoint > 0 {
            let now = Instant::now();
            let idle_timeout = self.inner.config.idle_timeout;

            let maybe_warm = {
                let mut deque = ep_pool.idle.lock().await;
                let mut found = None;
                // LIFO pop keeps the warmest socket active and lets older sockets expire cleanly.
                while let Some(candidate) = deque.pop_back() {
                    let expired =
                        now.saturating_duration_since(candidate.last_used) >= idle_timeout;
                    if expired || !candidate.stream.is_idle_healthy() {
                        self.inner
                            .metrics
                            .connections_evicted
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    found = Some(candidate);
                    break;
                }
                found
            };

            if let Some(warm) = maybe_warm {
                self.inner.metrics.pool_hits.fetch_add(1, Ordering::Relaxed);
                self.inner
                    .metrics
                    .active_connections
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(PooledConnection {
                    stream: Some(warm.stream),
                    endpoint: endpoint.clone(),
                    endpoint_pool: Some(ep_pool),
                    reused: true,
                    requests_served: warm.requests_served,
                    _active_guard: ActiveConnGuard {
                        inner: Arc::clone(&self.inner),
                        _permit: permit,
                    },
                });
            }
        }

        // Open a fresh connection outside any pool lock (if connect fails, `permit` drops here).
        self.inner
            .metrics
            .pool_misses
            .fetch_add(1, Ordering::Relaxed);
        let stream = FastCgiStream::connect(endpoint, connect_timeout).await?;
        self.inner
            .metrics
            .connections_created
            .fetch_add(1, Ordering::Relaxed);
        self.inner
            .metrics
            .active_connections
            .fetch_add(1, Ordering::Relaxed);

        Ok(PooledConnection {
            stream: Some(stream),
            endpoint: endpoint.clone(),
            endpoint_pool: Some(ep_pool),
            reused: false,
            requests_served: 0,
            _active_guard: ActiveConnGuard {
                inner: Arc::clone(&self.inner),
                _permit: permit,
            },
        })
    }

    /// Removes all expired idle connections across every endpoint.
    pub async fn prune_expired(&self) -> usize {
        let pools: Vec<Arc<EndpointPool>> = {
            let map = self.inner.endpoints.lock().await;
            map.values().cloned().collect()
        };
        let now = Instant::now();
        let idle_timeout = self.inner.config.idle_timeout;
        let mut evicted = 0usize;

        for ep_pool in pools {
            let mut deque = ep_pool.idle.lock().await;
            let before = deque.len();
            deque.retain(|conn| {
                now.saturating_duration_since(conn.last_used) < idle_timeout
                    && conn.stream.is_idle_healthy()
            });
            evicted = evicted.saturating_add(before.saturating_sub(deque.len()));
        }

        if evicted > 0 {
            self.inner
                .metrics
                .connections_evicted
                .fetch_add(evicted as u64, Ordering::Relaxed);
        }
        evicted
    }

    async fn get_or_create_endpoint_pool(&self, endpoint: &FastCgiEndpoint) -> Arc<EndpointPool> {
        let mut map = self.inner.endpoints.lock().await;
        if let Some(existing) = map.get(endpoint) {
            return Arc::clone(existing);
        }
        let created = Arc::new(EndpointPool::new(self.inner.config.max_active_per_endpoint));
        map.insert(endpoint.clone(), Arc::clone(&created));
        created
    }

    /// Acquires a connection from the first healthy endpoint in `endpoints` according to `policy`
    /// (`fastcgi_next_upstream` connect-phase failover).
    ///
    /// Returns the checked-out [`PooledConnection`] and its index inside `endpoints`.
    pub async fn acquire_next_upstream(
        &self,
        endpoints: &[FastCgiEndpoint],
        connect_timeout: Duration,
        allow_reuse: bool,
        policy: FastCgiNextUpstreamPolicy,
    ) -> Result<(PooledConnection, usize), FastCgiError> {
        let attempt_limit = policy.effective_attempts(endpoints.len())?;
        let started = Instant::now();
        let mut last_err: Option<FastCgiError> = None;

        for (idx, endpoint) in endpoints.iter().take(attempt_limit).enumerate() {
            if idx > 0 && policy.budget_exceeded(started) {
                break;
            }

            match self.acquire(endpoint, connect_timeout, allow_reuse).await {
                Ok(conn) => return Ok((conn, idx)),
                Err(err) => {
                    let has_more = idx + 1 < attempt_limit && !policy.budget_exceeded(started);
                    if has_more && policy.should_retry_error(&err) {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            FastCgiError::InvalidEndpoint("no FastCGI endpoints available".to_owned())
        }))
    }

    /// Executes an async FastCGI operation across multiple `endpoints` with `fastcgi_next_upstream`
    /// failover on connect, protocol, timeout, invalid-header, or 5xx status failures occurring
    /// before response body streaming begins.
    pub async fn execute_next_upstream<T, F, Fut>(
        &self,
        endpoints: &[FastCgiEndpoint],
        policy: FastCgiNextUpstreamPolicy,
        mut attempt_fn: F,
    ) -> Result<T, FastCgiError>
    where
        F: FnMut(FastCgiPool, FastCgiEndpoint, usize) -> Fut,
        Fut: Future<Output = Result<FailoverDecision<T>, FastCgiError>>,
    {
        let attempt_limit = policy.effective_attempts(endpoints.len())?;
        let started = Instant::now();
        let mut last_err: Option<FastCgiError> = None;

        for (idx, endpoint) in endpoints.iter().take(attempt_limit).enumerate() {
            if idx > 0 && policy.budget_exceeded(started) {
                break;
            }

            let has_more = idx + 1 < attempt_limit && !policy.budget_exceeded(started);
            match attempt_fn(self.clone(), endpoint.clone(), idx).await {
                Ok(FailoverDecision::Success(val)) => return Ok(val),
                Ok(FailoverDecision::RetryableStatus { status, value }) => {
                    if has_more && policy.should_retry_status(status) {
                        drop(value);
                        continue;
                    }
                    return Ok(value);
                }
                Err(err) => {
                    if has_more && policy.should_retry_error(&err) {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            FastCgiError::InvalidEndpoint("no FastCGI endpoints available".to_owned())
        }))
    }
}

/// Outcome of a single endpoint attempt inside [`FastCgiPool::execute_next_upstream`].
#[derive(Debug)]
pub enum FailoverDecision<T> {
    /// Endpoint produced a final non-retryable response before body streaming began.
    Success(T),
    /// Endpoint returned an HTTP status header before body streaming began that may trigger
    /// `fastcgi_next_upstream` failover (e.g., `500`, `502`, `503`, `504`).
    RetryableStatus {
        /// Upstream CGI `Status` code.
        status: u16,
        /// Partial response value (dropped if failover continues, returned if attempts exhaust).
        value: T,
    },
}

/// Retry policy matching Nginx `fastcgi_next_upstream`, `fastcgi_next_upstream_tries`, and
/// `fastcgi_next_upstream_timeout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastCgiNextUpstreamPolicy {
    /// Disable failover completely (`fastcgi_next_upstream off`).
    pub disabled: bool,
    /// Retry on connect, socket I/O, or FastCGI wire protocol errors (`error`).
    pub on_error: bool,
    /// Retry on connect, send, or read timeouts before headers arrive (`timeout`).
    pub on_timeout: bool,
    /// Retry on invalid or truncated CGI response headers (`invalid_header`).
    pub on_invalid_header: bool,
    /// Retry on CGI `Status: 500` (`http_500`).
    pub on_http_500: bool,
    /// Retry on CGI `Status: 502` (`http_502`).
    pub on_http_502: bool,
    /// Retry on CGI `Status: 503` or backend/pool overload (`http_503`).
    pub on_http_503: bool,
    /// Retry on CGI `Status: 504` (`http_504`).
    pub on_http_504: bool,
    /// Retry on CGI `Status: 429` (`http_429`).
    pub on_http_429: bool,
    /// Maximum total endpoints to attempt (`0` = try each endpoint in the list once).
    pub max_tries: usize,
    /// Optional cumulative failover time budget (`fastcgi_next_upstream_timeout`).
    pub timeout: Option<Duration>,
}

impl Default for FastCgiNextUpstreamPolicy {
    /// Matches Nginx default: `fastcgi_next_upstream error timeout;`.
    fn default() -> Self {
        Self {
            disabled: false,
            on_error: true,
            on_timeout: true,
            on_invalid_header: false,
            on_http_500: false,
            on_http_502: false,
            on_http_503: false,
            on_http_504: false,
            on_http_429: false,
            max_tries: 0,
            timeout: None,
        }
    }
}

impl FastCgiNextUpstreamPolicy {
    /// Disables failover (`fastcgi_next_upstream off`).
    #[must_use]
    pub const fn off() -> Self {
        Self {
            disabled: true,
            on_error: false,
            on_timeout: false,
            on_invalid_header: false,
            on_http_500: false,
            on_http_502: false,
            on_http_503: false,
            on_http_504: false,
            on_http_429: false,
            max_tries: 1,
            timeout: None,
        }
    }

    /// Enables failover on transport/protocol errors, timeouts, invalid headers, and all 5xx
    /// status codes (`error timeout invalid_header http_500 http_502 http_503 http_504`).
    #[must_use]
    pub const fn on_errors_and_5xx() -> Self {
        Self {
            disabled: false,
            on_error: true,
            on_timeout: true,
            on_invalid_header: true,
            on_http_500: true,
            on_http_502: true,
            on_http_503: true,
            on_http_504: true,
            on_http_429: false,
            max_tries: 0,
            timeout: None,
        }
    }

    /// Sets the maximum number of endpoint attempts (`0` = all provided endpoints).
    #[must_use]
    pub const fn with_max_tries(mut self, max_tries: usize) -> Self {
        self.max_tries = max_tries;
        self
    }

    /// Sets the cumulative failover time budget (`fastcgi_next_upstream_timeout`).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns `true` if `err` should fail over to the next FastCGI endpoint.
    #[must_use]
    pub const fn should_retry_error(&self, err: &FastCgiError) -> bool {
        if self.disabled {
            return false;
        }
        match err {
            FastCgiError::Io(_)
            | FastCgiError::Protocol(_)
            | FastCgiError::UnknownRole
            | FastCgiError::RequestAborted { .. } => self.on_error,
            FastCgiError::ConnectTimeout(_)
            | FastCgiError::SendTimeout(_)
            | FastCgiError::ReadTimeout(_) => self.on_timeout,
            FastCgiError::HeaderParse(_) => self.on_invalid_header,
            FastCgiError::BackendOverloaded | FastCgiError::PoolOverloaded { .. } => {
                self.on_http_503 || self.on_error
            }
            FastCgiError::InvalidEndpoint(_)
            | FastCgiError::InvalidSplitPathInfo { .. }
            | FastCgiError::ParamTooLarge(_)
            | FastCgiError::InvalidParam(_) => false,
        }
    }

    /// Returns `true` if an upstream CGI `Status` code should trigger failover before body
    /// streaming begins.
    #[must_use]
    pub const fn should_retry_status(&self, status: u16) -> bool {
        if self.disabled {
            return false;
        }
        match status {
            500 => self.on_http_500,
            502 => self.on_http_502,
            503 => self.on_http_503,
            504 => self.on_http_504,
            429 => self.on_http_429,
            _ => false,
        }
    }

    fn effective_attempts(&self, endpoint_count: usize) -> Result<usize, FastCgiError> {
        if endpoint_count == 0 {
            return Err(FastCgiError::InvalidEndpoint(
                "no FastCGI endpoints provided".to_owned(),
            ));
        }
        if self.disabled {
            return Ok(1);
        }
        if self.max_tries == 0 {
            Ok(endpoint_count)
        } else {
            Ok(self.max_tries.min(endpoint_count))
        }
    }

    fn budget_exceeded(&self, started: Instant) -> bool {
        self.timeout
            .is_some_and(|limit| !limit.is_zero() && started.elapsed() >= limit)
    }
}
