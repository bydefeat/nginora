//! Cooperative background ACME `RenewalScheduler` (`12h` poll + `0–30m` jitter + exponential
//! backoff `5m -> 15m -> 1h -> 6h`).
//!
//! Runs as an isolated async task without ever blocking Tokio worker threads.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::error::AcmeError;
use crate::manager::AcmeManager;
use crate::storage::current_unix_timestamp;

/// Exponential backoff ladder specified in `docs/WAF_ACME_AND_ADMIN_API.md` §2.3:
/// `5m -> 15m -> 1h -> 6h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalBackoff {
    steps: Vec<Duration>,
}

impl Default for RenewalBackoff {
    fn default() -> Self {
        Self {
            steps: vec![
                Duration::from_secs(5 * 60),
                Duration::from_secs(15 * 60),
                Duration::from_secs(60 * 60),
                Duration::from_secs(6 * 60 * 60),
            ],
        }
    }
}

impl RenewalBackoff {
    /// Creates a custom backoff schedule (non-empty; falls back to 5 minutes if empty).
    #[must_use]
    pub fn new(steps: Vec<Duration>) -> Self {
        if steps.is_empty() {
            Self {
                steps: vec![Duration::from_secs(300)],
            }
        } else {
            Self { steps }
        }
    }

    /// Computes the retry delay for `consecutive_failures` (`1`-indexed: `1 -> 5m`, `2 -> 15m`,
    /// `3 -> 1h`, `>=4 -> 6h`).
    #[must_use]
    pub fn delay_for_failure(&self, consecutive_failures: u32) -> Duration {
        if consecutive_failures == 0 {
            return Duration::ZERO;
        }
        let idx = usize::try_from(consecutive_failures.saturating_sub(1)).unwrap_or(usize::MAX);
        self.steps
            .get(idx)
            .copied()
            .or_else(|| self.steps.last().copied())
            .unwrap_or(Duration::from_secs(6 * 60 * 60))
    }
}

/// Timing policy for [`RenewalScheduler`].
#[derive(Debug, Clone)]
pub struct RenewalConfig {
    /// Base periodic sweep interval (default `12h` per `docs/WAF_ACME_AND_ADMIN_API.md` §2.3).
    pub poll_interval: Duration,
    /// Maximum random/deterministic fleet-desynchronization jitter added per sweep (default `30m`).
    pub max_jitter: Duration,
    /// Run an immediate check upon scheduler startup before sleeping (default `true`).
    pub check_on_startup: bool,
    /// Exponential retry backoff ladder for failed renewals.
    pub backoff: RenewalBackoff,
}

impl Default for RenewalConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(12 * 3600),
            max_jitter: Duration::from_secs(30 * 60),
            check_on_startup: true,
            backoff: RenewalBackoff::default(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FailureState {
    consecutive_failures: u32,
    next_retry_at: Instant,
}

/// Background ACME renewal loop driving [`AcmeManager`] with jittered polling and per-domain
/// exponential backoff.
pub struct RenewalScheduler {
    manager: Arc<AcmeManager>,
    config: RenewalConfig,
    failures: HashMap<String, FailureState>,
    jitter_seed: u64,
}

impl std::fmt::Debug for RenewalScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewalScheduler")
            .field("config", &self.config)
            .field("tracked_failures", &self.failures.len())
            .finish()
    }
}

impl RenewalScheduler {
    /// Creates a [`RenewalScheduler`] for `manager` using `config`.
    #[must_use]
    pub fn new(manager: Arc<AcmeManager>, config: RenewalConfig) -> Self {
        let seed = u64::from(std::process::id())
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u64::try_from(current_unix_timestamp()).unwrap_or(1));
        Self {
            manager,
            config,
            failures: HashMap::new(),
            jitter_seed: seed,
        }
    }

    /// Executes a single renewal sweep at `(now_instant, now_unix)`, respecting active backoff
    /// timers on previously failed domain groups unless `force_retry_failed` is `true`.
    pub async fn run_sweep_once(
        &mut self,
        now_instant: Instant,
        now_unix: i64,
        force_retry_failed: bool,
    ) -> usize {
        let groups = self.manager.managed_domain_groups();
        let mut renewed_count = 0usize;

        for group in groups.iter() {
            let Some(primary) = group.first() else {
                continue;
            };
            if !force_retry_failed
                && let Some(state) = self.failures.get(primary)
                && now_instant < state.next_retry_at
            {
                continue;
            }

            match self.manager.ensure_group_valid(group, now_unix).await {
                Ok(Some(_cert)) => {
                    self.failures.remove(primary);
                    renewed_count = renewed_count.saturating_add(1);
                }
                Ok(None) => {
                    self.failures.remove(primary);
                }
                Err(AcmeError::LeaseBusy { .. }) => {
                    // Another HA replica is renewing this domain; retry next regular sweep.
                }
                Err(_err) => {
                    let next_count = self
                        .failures
                        .get(primary)
                        .map_or(1, |s| s.consecutive_failures.saturating_add(1));
                    let delay = self.config.backoff.delay_for_failure(next_count);
                    self.failures.insert(
                        primary.clone(),
                        FailureState {
                            consecutive_failures: next_count,
                            next_retry_at: now_instant + delay,
                        },
                    );
                }
            }
        }

        renewed_count
    }

    /// Returns the number of consecutive failures recorded for `primary_domain`.
    #[must_use]
    pub fn failure_count(&self, primary_domain: &str) -> u32 {
        self.failures
            .get(primary_domain)
            .map_or(0, |s| s.consecutive_failures)
    }

    fn next_sleep_duration(&mut self, now: Instant) -> Duration {
        let jitter = self.next_jitter();
        let regular = self.config.poll_interval.saturating_add(jitter);

        // Wake earlier if a failed domain's exponential backoff timer matures before the 12h sweep.
        let earliest_retry = self
            .failures
            .values()
            .map(|state| state.next_retry_at.saturating_duration_since(now))
            .min();

        match earliest_retry {
            Some(retry_wait) if retry_wait < regular => retry_wait,
            _ => regular,
        }
    }

    fn next_jitter(&mut self) -> Duration {
        let max_ms = u64::try_from(self.config.max_jitter.as_millis()).unwrap_or(0);
        if max_ms == 0 {
            return Duration::ZERO;
        }
        // SplitMix64 PRNG step for zero-dependency fleet jitter desynchronization.
        self.jitter_seed = self.jitter_seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.jitter_seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        Duration::from_millis(z % max_ms)
    }

    /// Spawns the background renewal loop onto the current Tokio runtime and returns a
    /// [`RenewalHandle`] supporting immediate wakeups and clean shutdown.
    #[must_use]
    pub fn spawn(mut self) -> RenewalHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let wake_notify = Arc::new(Notify::new());
        let wake_rx = Arc::clone(&wake_notify);

        let join_handle = tokio::spawn(async move {
            if let Err(err) = self.manager.bootstrap_from_disk().await {
                tracing::warn!(error = %err, "ACME disk bootstrap reported an error");
            }

            if self.config.check_on_startup {
                let _ = self
                    .run_sweep_once(Instant::now(), current_unix_timestamp(), false)
                    .await;
            }

            loop {
                let sleep_dur = self.next_sleep_duration(Instant::now());
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = wake_rx.notified() => {
                        let _ = self
                            .run_sweep_once(Instant::now(), current_unix_timestamp(), true)
                            .await;
                    }
                    () = tokio::time::sleep(sleep_dur) => {
                        let _ = self
                            .run_sweep_once(Instant::now(), current_unix_timestamp(), false)
                            .await;
                    }
                }
            }
        });

        RenewalHandle {
            shutdown_tx,
            wake_notify,
            join_handle,
        }
    }
}

/// Control handle for a running background [`RenewalScheduler`] task.
#[derive(Debug)]
pub struct RenewalHandle {
    shutdown_tx: watch::Sender<bool>,
    wake_notify: Arc<Notify>,
    join_handle: JoinHandle<()>,
}

impl RenewalHandle {
    /// Wakes the background scheduler immediately (e.g., after a Tier-1 soft reload adds a new
    /// `acme on;` virtual host).
    pub fn trigger_check(&self) {
        self.wake_notify.notify_one();
    }

    /// Signals graceful shutdown and awaits task completion.
    pub async fn shutdown(self) -> Result<(), AcmeError> {
        let _ = self.shutdown_tx.send(true);
        self.join_handle
            .await
            .map_err(|err| AcmeError::BlockingTask(err.to_string()))
    }
}
