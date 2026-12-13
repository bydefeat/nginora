//! Stateless HMAC-SHA256 JavaScript / Proof-of-Work anti-DDoS challenge generator, constant-time
//! `__nginora_clearance` cookie verifier (`subtle::ConstantTimeEq`) bound to `(client_ip,
//! user_agent, canonical_host, difficulty)`, OS CSPRNG fallback secret generator (`NGN-SEC-027`),
//! open-redirect guard, and bounded lock-free OS-seeded sharded 120s nonce anti-replay cache
//! (`NGN-SEC-050`).

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ahash::RandomState;
use crossbeam_utils::CachePadded;
use hmac::{Hmac, Mac};
use nginora_config::{JsChallengeConfig, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::WafError;
use crate::crs::strip_host_port;
use crate::ip_acl::{canonical_ip, current_unix_secs};

type HmacSha256 = Hmac<Sha256>;

/// Clearance cookie name set after solving a Proof-of-Work challenge.
pub const CLEARANCE_COOKIE_NAME: &str = "__nginora_clearance";

/// Internal pre-routing callback path intercepted in `request_filter` Sub-phase 2a.
pub const CHALLENGE_VERIFY_PATH: &str = "/.nginora/challenge/verify";

/// Validity window (`120s`) for stateless HMAC challenge tokens and anti-replay nonces.
pub const CHALLENGE_TOKEN_TTL_SECS: u64 = 120;

const REPLAY_BUCKET_WAYS: usize = 4;
const REPLAY_SHARDS: usize = 64;
const REPLAY_BUCKETS_PER_SHARD: usize = 128;

/// Sentinel stored in `ReplaySlot::nonce_hash` while a thread holds exclusive ownership of a
/// reclaimed slot before writing `expires_unix` (`NGN-SEC-050`).
const LOCKED_SENTINEL: u64 = u64::MAX;

// ============================================================================
// Bounded Lock-Free Sharded Set-Associative Nonce Anti-Replay Cache
// ============================================================================

#[derive(Debug, Default)]
struct ReplaySlot {
    nonce_hash: AtomicU64,
    expires_unix: AtomicU64,
}

/// 64-byte cache-line aligned 4-way set-associative replay bucket (`4 * 16B = 64B`).
#[repr(align(64))]
#[derive(Debug, Default)]
struct ReplayBucket {
    slots: [ReplaySlot; REPLAY_BUCKET_WAYS],
}

#[derive(Debug)]
struct ReplayShard {
    buckets: Box<[ReplayBucket]>,
    bucket_mask: usize,
}

impl ReplayShard {
    fn new(bucket_count: usize) -> Self {
        let count = bucket_count.max(1).next_power_of_two();
        let mut vec = Vec::with_capacity(count);
        let mut i = 0;
        while i < count {
            vec.push(ReplayBucket::default());
            i = i.saturating_add(1);
        }
        Self {
            buckets: vec.into_boxed_slice(),
            bucket_mask: count.saturating_sub(1),
        }
    }
}

/// Lock-free fixed-capacity (`512 KiB`, `32,768` slots) OS-seeded 120-second anti-replay cache
/// (`NGN-SEC-050`).
///
/// Never evicts unexpired nonces (`expires_unix > now_unix`) and claims reclaimed slots via
/// `CAS(victim_key -> LOCKED_SENTINEL)` before writing `expires_unix`, eliminating concurrent
/// expired-slot redemption races.
#[derive(Debug)]
pub struct NonceReplayCache {
    hasher: RandomState,
    shards: Box<[CachePadded<ReplayShard>]>,
    shard_mask: usize,
}

impl Default for NonceReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceReplayCache {
    /// Allocates a new fixed-capacity OS-seeded lock-free [`NonceReplayCache`].
    #[must_use]
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(REPLAY_SHARDS);
        let mut s = 0;
        while s < REPLAY_SHARDS {
            shards.push(CachePadded::new(ReplayShard::new(REPLAY_BUCKETS_PER_SHARD)));
            s = s.saturating_add(1);
        }
        Self {
            // OS-seeded RandomState prevents targeted 5-way bucket collision floods (NGN-SEC-050).
            hasher: RandomState::new(),
            shards: shards.into_boxed_slice(),
            shard_mask: REPLAY_SHARDS.saturating_sub(1),
        }
    }

    /// Atomically marks `nonce` as redeemed until `now_unix + ttl_secs`.
    ///
    /// Returns `true` if this is the **first** redemption, or `false` if `nonce` was already
    /// redeemed within its active TTL window OR if all 4 slots in the target bucket hold active
    /// unexpired nonces (failing closed against replay under flood, `NGN-SEC-050`).
    #[must_use]
    pub fn try_redeem(&self, nonce: &str, now_unix: u64, ttl_secs: u64) -> bool {
        let key_hash = self.valid_nonce_hash(nonce);
        let shard_idx = (key_hash as usize) & self.shard_mask;
        let Some(shard) = self.shards.get(shard_idx) else {
            return false;
        };
        let bucket_idx = ((key_hash >> 16) as usize) & shard.bucket_mask;
        let Some(bucket) = shard.buckets.get(bucket_idx) else {
            return false;
        };

        let expires = now_unix.saturating_add(ttl_secs.max(1));

        let mut attempt: u8 = 0;
        while attempt < 8 {
            attempt = attempt.saturating_add(1);

            let mut reclaim_way: Option<usize> = None;
            let mut reclaim_key: u64 = 0;
            let mut reclaim_exp: u64 = u64::MAX;
            let mut saw_locked = false;

            let mut way: usize = 0;
            while way < REPLAY_BUCKET_WAYS {
                let Some(slot) = bucket.slots.get(way) else {
                    break;
                };
                let slot_key = slot.nonce_hash.load(Ordering::Acquire);
                if slot_key == LOCKED_SENTINEL {
                    saw_locked = true;
                    way = way.saturating_add(1);
                    continue;
                }

                let slot_exp = slot.expires_unix.load(Ordering::Acquire);
                if slot_key == key_hash && slot_exp > now_unix {
                    return false;
                }

                // ONLY reclaim empty (`slot_key == 0`) or expired (`slot_exp <= now_unix`) slots;
                // NEVER evict active unexpired nonces (`NGN-SEC-050`)!
                if slot_key == 0 {
                    reclaim_way = Some(way);
                    reclaim_key = 0;
                    reclaim_exp = 0;
                } else if slot_exp <= now_unix
                    && (reclaim_way.is_none() || (reclaim_key != 0 && slot_exp < reclaim_exp))
                {
                    reclaim_way = Some(way);
                    reclaim_key = slot_key;
                    reclaim_exp = slot_exp;
                }
                way = way.saturating_add(1);
            }

            let Some(way_idx) = reclaim_way else {
                if saw_locked {
                    std::hint::spin_loop();
                    continue;
                }
                // All 4 ways hold active unexpired nonces: fail closed (`false`)!
                return false;
            };

            let Some(victim_slot) = bucket.slots.get(way_idx) else {
                return false;
            };

            // Claim exclusive ownership via `CAS(reclaim_key -> LOCKED_SENTINEL)` BEFORE mutating
            // `expires_unix` so two racing threads on an expired `reclaim_key == key_hash` slot
            // can never both succeed!
            if victim_slot
                .nonce_hash
                .compare_exchange(
                    reclaim_key,
                    LOCKED_SENTINEL,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                // Double-check the slot was not refreshed between our initial read and CAS.
                let prev_exp = victim_slot.expires_unix.load(Ordering::Acquire);
                if reclaim_key != 0 && prev_exp > now_unix {
                    // Restore original key without evicting active nonce and retry/fail closed.
                    victim_slot.nonce_hash.store(reclaim_key, Ordering::Release);
                    continue;
                }
                victim_slot.expires_unix.store(expires, Ordering::Release);
                victim_slot.nonce_hash.store(key_hash, Ordering::Release);
                return true;
            }
        }

        false
    }

    #[inline]
    fn valid_nonce_hash(&self, nonce: &str) -> u64 {
        match self.hasher.hash_one(nonce) {
            0 => 1,
            LOCKED_SENTINEL => LOCKED_SENTINEL - 1,
            other => other,
        }
    }
}

// ============================================================================
// Challenge Payloads & Verification Outcomes
// ============================================================================

/// Self-contained `< 4 KB` HTML/JS challenge response generated by [`JsChallengeEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengePage {
    /// HTTP status code (`503` default).
    pub status: u16,
    /// Stateless HMAC-signed challenge token embedded in the form.
    pub challenge_token: String,
    /// Required SHA-256 leading zero bits.
    pub difficulty: u8,
    /// Self-contained zero-external-dependency HTML/JS body (`< 4096` bytes).
    pub html: String,
}

/// Parsed form parameters submitted to `POST /.nginora/challenge/verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedVerifyChallengeInput {
    /// Stateless HMAC-signed token issued by [`JsChallengeEngine::generate_challenge`].
    pub challenge_token: String,
    /// Browser-computed Proof-of-Work nonce string.
    pub solution_nonce: String,
    /// Relative destination URI to redirect back to after setting the clearance cookie.
    pub return_to: String,
}

/// Outcome of verifying a `POST /.nginora/challenge/verify` callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyChallengeOutcome {
    /// Proof-of-Work verified! Emit `303 See Other` with `Set-Cookie` and `Location`.
    Verified {
        /// Redirect HTTP status (`303 See Other`).
        status: u16,
        /// Safe relative redirect destination (`Location` header).
        redirect_location: String,
        /// Full `Set-Cookie` header value (`HttpOnly; [Secure;] SameSite=Lax`).
        set_cookie_header: String,
        /// Raw `__nginora_clearance` cookie value.
        cookie_value: String,
    },
    /// Rejected due to unsafe open-redirect `return_to` target (`400 Bad Request`).
    InvalidReturnTo,
    /// Rejected due to malformed, tampered, IP/Host/difficulty-mismatched, or expired token (`403`).
    InvalidOrExpiredToken,
    /// Rejected because `SHA256(token:solution)` did not satisfy `difficulty` (`403 Forbidden`).
    InsufficientWork,
    /// Rejected because `nonce` was already redeemed within the 120s window (`403 Forbidden`).
    ReplayDetected,
}

// ============================================================================
// Stateless HMAC-SHA256 JS / Proof-of-Work Challenge Engine
// ============================================================================

/// Generates a 256-bit cryptographically secure random HMAC secret from the OS CSPRNG
/// (`getrandom::fill`) wrapped in [`SecretString`] (`NGN-SEC-027`).
pub fn generate_csprng_secret() -> Result<SecretString, WafError> {
    let mut random_bytes = [0_u8; 32];
    getrandom::fill(&mut random_bytes)
        .map_err(|e| WafError::InvalidSecret(format!("OS CSPRNG entropy failure: {e}")))?;
    let encoded = hex::encode(random_bytes);
    random_bytes.fill(0);
    Ok(SecretString::new(encoded))
}

/// Canonicalizes a `Host` / `:authority` header value (stripping optional `:port` and trailing
/// FQDN dot, lowercasing ASCII) for cryptographic challenge & clearance binding (`NGN-SEC-027`).
#[must_use]
pub fn canonical_challenge_host(host: Option<&str>) -> String {
    let raw = host.unwrap_or("").trim();
    if raw.is_empty() {
        return String::new();
    }
    strip_host_port(raw)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Stateless HMAC-SHA256 JS / Proof-of-Work anti-bot challenge generator and cookie verifier.
pub struct JsChallengeEngine {
    difficulty: u8,
    cookie_ttl: Duration,
    secret: SecretString,
    nonce_counter: AtomicU64,
    replay_cache: Arc<NonceReplayCache>,
}

impl fmt::Debug for JsChallengeEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsChallengeEngine")
            .field("difficulty", &self.difficulty)
            .field("cookie_ttl", &self.cookie_ttl)
            .field("secret", &self.secret)
            .finish()
    }
}

impl JsChallengeEngine {
    /// Compiles a [`JsChallengeEngine`] on the Control Plane (generating an OS CSPRNG secret if
    /// neither `secret` nor `secret_file` is configured).
    pub fn compile(
        cfg: &JsChallengeConfig,
        replay_cache: Option<Arc<NonceReplayCache>>,
    ) -> Result<Self, WafError> {
        Self::compile_with_fallback(cfg, replay_cache, None)
    }

    /// Compiles a [`JsChallengeEngine`] sharing `fallback_secret` across scopes and Tier-1 reloads
    /// when `cfg.secret` and `cfg.secret_file` are omitted (`NGN-SEC-027`, `NGN-SEC-053`).
    pub fn compile_with_fallback(
        cfg: &JsChallengeConfig,
        replay_cache: Option<Arc<NonceReplayCache>>,
        fallback_secret: Option<&SecretString>,
    ) -> Result<Self, WafError> {
        let secret = if let Some(inline) = &cfg.secret {
            if inline.is_empty() {
                return Err(WafError::InvalidSecret(
                    "js_challenge inline secret must not be empty".to_owned(),
                ));
            }
            inline.clone()
        } else if let Some(secret_path) = cfg.secret_file.as_ref().map(SecretString::expose) {
            let meta = std::fs::symlink_metadata(secret_path).map_err(|e| {
                WafError::InvalidSecret(format!("failed stat on js_challenge secret_file: {e}"))
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WafError::InvalidSecret(
                    "js_challenge secret_file must be a regular non-symlink file".to_owned(),
                ));
            }
            let raw = std::fs::read_to_string(secret_path).map_err(|e| {
                WafError::InvalidSecret(format!("failed reading js_challenge secret_file: {e}"))
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(WafError::InvalidSecret(
                    "js_challenge secret_file is empty".to_owned(),
                ));
            }
            SecretString::new(trimmed.to_owned())
        } else if let Some(shared_fallback) = fallback_secret {
            shared_fallback.clone()
        } else {
            generate_csprng_secret()?
        };

        let difficulty = cfg.difficulty.min(28);
        let cookie_ttl = cfg.cookie_ttl.as_duration().max(Duration::from_secs(10));

        Ok(Self {
            difficulty,
            cookie_ttl,
            secret,
            nonce_counter: AtomicU64::new(1),
            replay_cache: replay_cache.unwrap_or_else(|| Arc::new(NonceReplayCache::new())),
        })
    }

    /// Returns the shared lock-free [`NonceReplayCache`] so Tier-1 reloads preserve replay state.
    #[must_use]
    pub fn replay_cache(&self) -> Arc<NonceReplayCache> {
        Arc::clone(&self.replay_cache)
    }

    /// Returns the configured Proof-of-Work leading-zero-bits difficulty.
    #[must_use]
    pub const fn difficulty(&self) -> u8 {
        self.difficulty
    }

    /// Verifies whether `cookie_header` contains an authentic, unexpired `__nginora_clearance`
    /// cookie bound to `client_ip` and `user_agent` (with empty host context).
    #[must_use]
    pub fn has_valid_clearance_cookie(
        &self,
        cookie_header: Option<&str>,
        client_ip: IpAddr,
        user_agent: Option<&str>,
    ) -> bool {
        self.has_valid_clearance_cookie_for_host(cookie_header, client_ip, None, user_agent)
    }

    /// Verifies whether `cookie_header` contains an authentic, unexpired `__nginora_clearance`
    /// cookie bound to `(client_ip, host, user_agent)` and `minted_difficulty >= self.difficulty`
    /// (`NGN-SEC-027`).
    #[must_use]
    pub fn has_valid_clearance_cookie_for_host(
        &self,
        cookie_header: Option<&str>,
        client_ip: IpAddr,
        host: Option<&str>,
        user_agent: Option<&str>,
    ) -> bool {
        self.has_valid_clearance_cookie_for_host_at(
            cookie_header,
            client_ip,
            host,
            user_agent,
            current_unix_secs(),
        )
    }

    /// Verifies `__nginora_clearance` at an explicit `now_unix` timestamp (empty host context).
    #[must_use]
    pub fn has_valid_clearance_cookie_at(
        &self,
        cookie_header: Option<&str>,
        client_ip: IpAddr,
        user_agent: Option<&str>,
        now_unix: u64,
    ) -> bool {
        self.has_valid_clearance_cookie_for_host_at(
            cookie_header,
            client_ip,
            None,
            user_agent,
            now_unix,
        )
    }

    /// Verifies `__nginora_clearance` bound to `(client_ip, host, user_agent, difficulty)` at an
    /// explicit `now_unix` timestamp (`NGN-SEC-027`).
    #[must_use]
    pub fn has_valid_clearance_cookie_for_host_at(
        &self,
        cookie_header: Option<&str>,
        client_ip: IpAddr,
        host: Option<&str>,
        user_agent: Option<&str>,
        now_unix: u64,
    ) -> bool {
        let Some(raw_cookies) = cookie_header else {
            return false;
        };
        let canon_host = canonical_challenge_host(host);
        let ua = user_agent.unwrap_or("");
        for part in raw_cookies.split(';') {
            let trimmed = part.trim();
            let Some((name, val)) = trimmed.split_once('=') else {
                continue;
            };
            if name.trim() == CLEARANCE_COOKIE_NAME {
                let clean = val.trim().trim_matches('"');
                if !clean.is_empty()
                    && self.verify_clearance_token(clean, client_ip, &canon_host, ua, now_unix)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Mints a raw `__nginora_clearance` cookie value bound to `(client_ip, user_agent)` (empty
    /// host context).
    #[must_use]
    pub fn mint_clearance_cookie_value(
        &self,
        client_ip: IpAddr,
        user_agent: &str,
        now_unix: u64,
    ) -> String {
        self.mint_clearance_cookie_value_for_host(client_ip, None, user_agent, now_unix)
    }

    /// Mints a raw `__nginora_clearance` cookie value bound to `(client_ip, host, user_agent,
    /// self.difficulty)` (`NGN-SEC-027`).
    #[must_use]
    pub fn mint_clearance_cookie_value_for_host(
        &self,
        client_ip: IpAddr,
        host: Option<&str>,
        user_agent: &str,
        now_unix: u64,
    ) -> String {
        let expiry = now_unix.saturating_add(self.cookie_ttl.as_secs().max(1));
        let ip_hash = self.compute_ip_hash(client_ip);
        let ua_hash = self.compute_ua_hash(user_agent);
        let canon_host = canonical_challenge_host(host);
        let diff = self.difficulty;
        let payload = format!("clearance:v1|{expiry}|{ip_hash}|{ua_hash}|{diff}|{canon_host}");
        let mac = self.hmac_bytes(payload.as_bytes());
        let mac_hex = hex::encode(mac);
        format!("v1.{expiry}.{ip_hash}.{ua_hash}.{diff}.{mac_hex}")
    }

    /// Generates a stateless HMAC-signed PoW [`ChallengePage`] (`< 4 KB`, empty host context).
    #[must_use]
    pub fn generate_challenge(&self, client_ip: IpAddr, return_to: &str) -> ChallengePage {
        self.generate_challenge_for_host_at(client_ip, None, return_to, 503, current_unix_secs())
    }

    /// Generates a stateless HMAC-signed PoW [`ChallengePage`] bound to `(client_ip, host,
    /// difficulty)` (`NGN-SEC-027`).
    #[must_use]
    pub fn generate_challenge_for_host(
        &self,
        client_ip: IpAddr,
        host: Option<&str>,
        return_to: &str,
    ) -> ChallengePage {
        self.generate_challenge_for_host_at(client_ip, host, return_to, 503, current_unix_secs())
    }

    /// Generates a stateless HMAC-signed PoW [`ChallengePage`] at an explicit `now_unix` timestamp.
    #[must_use]
    pub fn generate_challenge_at(
        &self,
        client_ip: IpAddr,
        return_to: &str,
        status: u16,
        now_unix: u64,
    ) -> ChallengePage {
        self.generate_challenge_for_host_at(client_ip, None, return_to, status, now_unix)
    }

    /// Generates a stateless HMAC-signed PoW [`ChallengePage`] bound to `(client_ip, host,
    /// difficulty)` at an explicit `now_unix` timestamp (`NGN-SEC-027`).
    #[must_use]
    pub fn generate_challenge_for_host_at(
        &self,
        client_ip: IpAddr,
        host: Option<&str>,
        return_to: &str,
        status: u16,
        now_unix: u64,
    ) -> ChallengePage {
        let safe_return = if is_safe_return_to(return_to) {
            return_to
        } else {
            "/"
        };
        let canon_host = canonical_challenge_host(host);
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let ip_canon = canonical_ip(client_ip);

        // Mix 64 bits of fresh OS CSPRNG entropy into every challenge nonce alongside the atomic
        // sequence counter so nonces are unpredictable even across restarts.
        let mut os_rand = [0_u8; 8];
        let _ = getrandom::fill(&mut os_rand);
        let rand_u64 = u64::from_le_bytes(os_rand);
        let nonce_seed = format!("nonce:v1|{seq}|{rand_u64}|{now_unix}|{ip_canon}|{canon_host}");
        let nonce_full = self.hmac_bytes(nonce_seed.as_bytes());
        let nonce_prefix = nonce_full.get(..16).unwrap_or(&nonce_full);
        let nonce_hex = hex::encode(nonce_prefix);

        let ip_hash = self.compute_ip_hash(ip_canon);
        let diff = self.difficulty;
        let sign_payload =
            format!("challenge:v1|{now_unix}|{nonce_hex}|{ip_hash}|{diff}|{canon_host}");
        let mac = self.hmac_bytes(sign_payload.as_bytes());
        let mac_hex = hex::encode(mac);

        let challenge_token = format!("{now_unix}.{nonce_hex}.{ip_hash}.{diff}.{mac_hex}");
        let escaped_return = html_escape_attr(safe_return);

        let html = format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Verifying Connection</title>\
<style>body{{font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#0f172a;color:#e2e8f0}}\
.box{{max-width:420px;padding:24px;border:1px solid #334155;border-radius:8px;background:#1e293b;text-align:center}}\
h1{{font-size:1.1rem;margin:0 0 8px}}p{{font-size:.9rem;color:#94a3b8;margin:0}}</style></head>\
<body><div class=\"box\"><h1>Checking your browser connection</h1>\
<p id=\"st\">Completing cryptographic proof-of-work...</p>\
<form id=\"f\" method=\"POST\" action=\"{CHALLENGE_VERIFY_PATH}\">\
<input type=\"hidden\" name=\"challenge_token\" value=\"{challenge_token}\">\
<input type=\"hidden\" name=\"solution_nonce\" id=\"sn\" value=\"\">\
<input type=\"hidden\" name=\"return_to\" value=\"{escaped_return}\">\
</form></div><script>\
(async()=>{{const t=\"{challenge_token}\",d={diff},e=new TextEncoder();\
function lz(b){{let n=0;for(let i=0;i<b.length;i++){{if(b[i]===0){{n+=8;continue}}n+=Math.clz32(b[i])-24;break}}return n}}\
let c=0;while(true){{const s=c.toString(16),h=new Uint8Array(await crypto.subtle.digest(\"SHA-256\",e.encode(t+\":\"+s)));\
if(lz(h)>=d){{document.getElementById(\"sn\").value=s;document.getElementById(\"f\").submit();return}}\
c++;if((c&1023)===0)await new Promise(r=>setTimeout(r,0))}}}})();\
</script></body></html>"
        );

        ChallengePage {
            status,
            challenge_token,
            difficulty: diff,
            html,
        }
    }

    /// Verifies a `POST /.nginora/challenge/verify` submission at the current Unix clock (empty
    /// host context).
    #[must_use]
    pub fn verify_submission(
        &self,
        input: &OwnedVerifyChallengeInput,
        client_ip: IpAddr,
        user_agent: Option<&str>,
        is_https: bool,
    ) -> VerifyChallengeOutcome {
        self.verify_submission_for_host_at(
            input,
            client_ip,
            None,
            user_agent.unwrap_or(""),
            is_https,
            current_unix_secs(),
        )
    }

    /// Verifies a `POST /.nginora/challenge/verify` submission bound to `(client_ip, host,
    /// difficulty)` at the current Unix clock (`NGN-SEC-027`).
    #[must_use]
    pub fn verify_submission_for_host(
        &self,
        input: &OwnedVerifyChallengeInput,
        client_ip: IpAddr,
        host: Option<&str>,
        user_agent: Option<&str>,
        is_https: bool,
    ) -> VerifyChallengeOutcome {
        self.verify_submission_for_host_at(
            input,
            client_ip,
            host,
            user_agent.unwrap_or(""),
            is_https,
            current_unix_secs(),
        )
    }

    /// Verifies a `POST /.nginora/challenge/verify` submission at an explicit `now_unix` (empty
    /// host context).
    #[must_use]
    pub fn verify_submission_at(
        &self,
        input: &OwnedVerifyChallengeInput,
        client_ip: IpAddr,
        user_agent: &str,
        is_https: bool,
        now_unix: u64,
    ) -> VerifyChallengeOutcome {
        self.verify_submission_for_host_at(input, client_ip, None, user_agent, is_https, now_unix)
    }

    /// Verifies a `POST /.nginora/challenge/verify` submission bound to `(client_ip, host,
    /// difficulty)` at an explicit `now_unix` (`NGN-SEC-027`, `NGN-SEC-050`).
    #[must_use]
    pub fn verify_submission_for_host_at(
        &self,
        input: &OwnedVerifyChallengeInput,
        client_ip: IpAddr,
        host: Option<&str>,
        user_agent: &str,
        is_https: bool,
        now_unix: u64,
    ) -> VerifyChallengeOutcome {
        // (d) Open-redirect guard on `return_to`
        if !is_safe_return_to(&input.return_to) {
            return VerifyChallengeOutcome::InvalidReturnTo;
        }

        // (a) Parse & verify HMAC-signed stateless `challenge_token` in constant time
        let mut parts = input.challenge_token.splitn(5, '.');
        let (Some(ts_str), Some(nonce_hex), Some(ip_hash_part), Some(diff_str), Some(mac_hex)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        };

        let Ok(ts_unix) = ts_str.parse::<u64>() else {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        };
        let Ok(tok_diff) = diff_str.parse::<u8>() else {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        };
        if tok_diff < self.difficulty {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        }

        if ts_unix > now_unix.saturating_add(2)
            || now_unix.saturating_sub(ts_unix) > CHALLENGE_TOKEN_TTL_SECS
        {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        }

        let mut provided_mac = [0_u8; 32];
        if hex::decode_to_slice(mac_hex, &mut provided_mac).is_err() {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        }

        let canon_host = canonical_challenge_host(host);
        let expected_ip_hash = self.compute_ip_hash(client_ip);
        let sign_payload =
            format!("challenge:v1|{ts_unix}|{nonce_hex}|{ip_hash_part}|{tok_diff}|{canon_host}");
        let expected_mac = self.hmac_bytes(sign_payload.as_bytes());

        let mac_ok = expected_mac.ct_eq(&provided_mac);
        let ip_ok = expected_ip_hash.as_bytes().ct_eq(ip_hash_part.as_bytes());
        if !bool::from(mac_ok & ip_ok) {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        }

        // (b) Verify SHA-256 Proof-of-Work meets `tok_diff` leading zero bits
        if tok_diff > 0 {
            let mut hasher = Sha256::new();
            hasher.update(input.challenge_token.as_bytes());
            hasher.update(b":");
            hasher.update(input.solution_nonce.as_bytes());
            let digest = hasher.finalize();
            if count_leading_zero_bits(&digest) < tok_diff {
                return VerifyChallengeOutcome::InsufficientWork;
            }
        }

        // (c) Bounded lock-free 120s anti-replay check on `nonce_hex` (fail-closed)
        if !self.replay_cache.try_redeem(
            nonce_hex,
            now_unix,
            CHALLENGE_TOKEN_TTL_SECS.saturating_add(5),
        ) {
            return VerifyChallengeOutcome::ReplayDetected;
        }

        // Mint host- and difficulty-bound clearance cookie and return 303 See Other redirect
        let cookie_value = self.mint_clearance_cookie_value_for_host(
            client_ip,
            Some(&canon_host),
            user_agent,
            now_unix,
        );
        let max_age = self.cookie_ttl.as_secs().max(1);
        let secure_attr = if is_https { " Secure;" } else { "" };
        let set_cookie_header = format!(
            "{CLEARANCE_COOKIE_NAME}={cookie_value}; Path=/; Max-Age={max_age}; HttpOnly;{secure_attr} SameSite=Lax"
        );

        VerifyChallengeOutcome::Verified {
            status: 303,
            redirect_location: input.return_to.clone(),
            set_cookie_header,
            cookie_value,
        }
    }

    fn verify_clearance_token(
        &self,
        token: &str,
        client_ip: IpAddr,
        canon_host: &str,
        user_agent: &str,
        now_unix: u64,
    ) -> bool {
        let mut parts = token.splitn(6, '.');
        let (Some(ver), Some(exp_str), Some(ip_part), Some(ua_part), Some(diff_str), Some(mac_hex)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        if ver != "v1" {
            return false;
        }
        let Ok(expiry) = exp_str.parse::<u64>() else {
            return false;
        };
        if now_unix >= expiry {
            return false;
        }
        let Ok(minted_diff) = diff_str.parse::<u8>() else {
            return false;
        };
        // Reject cookies minted on a lower-difficulty endpoint (`NGN-SEC-027`)!
        if minted_diff < self.difficulty {
            return false;
        }

        let mut provided_mac = [0_u8; 32];
        if hex::decode_to_slice(mac_hex, &mut provided_mac).is_err() {
            return false;
        }

        let expected_ip = self.compute_ip_hash(client_ip);
        let expected_ua = self.compute_ua_hash(user_agent);
        let payload =
            format!("clearance:v1|{expiry}|{ip_part}|{ua_part}|{minted_diff}|{canon_host}");
        let expected_mac = self.hmac_bytes(payload.as_bytes());

        let mac_ok = expected_mac.ct_eq(&provided_mac);
        let ip_ok = expected_ip.as_bytes().ct_eq(ip_part.as_bytes());
        let ua_ok = expected_ua.as_bytes().ct_eq(ua_part.as_bytes());
        bool::from(mac_ok & ip_ok & ua_ok)
    }

    fn compute_ip_hash(&self, client_ip: IpAddr) -> String {
        let ip = canonical_ip(client_ip);
        let mac = self.hmac_bytes(format!("ip:v1|{ip}").as_bytes());
        let short = mac.get(..8).unwrap_or(&mac);
        hex::encode(short)
    }

    fn compute_ua_hash(&self, user_agent: &str) -> String {
        let normalized_ua = user_agent.trim().to_ascii_lowercase();
        let mac = self.hmac_bytes(format!("ua:v1|{normalized_ua}").as_bytes());
        let short = mac.get(..8).unwrap_or(&mac);
        hex::encode(short)
    }

    fn hmac_bytes(&self, message: &[u8]) -> [u8; 32] {
        let Ok(mut mac) = HmacSha256::new_from_slice(self.secret.expose().as_bytes()) else {
            return [0_u8; 32];
        };
        mac.update(message);
        let result = mac.finalize().into_bytes();
        let mut out = [0_u8; 32];
        out.copy_from_slice(&result);
        out
    }
}

// ============================================================================
// Pure-Rust Helpers: Safe Return Path, Form Body Parser, Leading-Zero-Bit PoW
// ============================================================================

/// Validates that `return_to` is a safe relative path (`starts_with('/') && !starts_with("//")`
/// and no backslash or control characters), preventing open redirects (`https://evil.com`,
/// `//evil.com`, `/\evil.com`, header splitting).
#[must_use]
pub fn is_safe_return_to(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") || path.starts_with("/\\") {
        return false;
    }
    !path.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Counts leading zero bits in a SHA-256 digest slice.
#[must_use]
pub fn count_leading_zero_bits(digest: &[u8]) -> u8 {
    let mut zeros: u8 = 0;
    for &byte in digest {
        if byte == 0 {
            zeros = zeros.saturating_add(8);
        } else {
            let lead = u8::try_from(byte.leading_zeros()).unwrap_or(0);
            zeros = zeros.saturating_add(lead);
            break;
        }
    }
    zeros
}

/// Pure-Rust SHA-256 Proof-of-Work solver helper (used by conformance and integration tests).
#[must_use]
pub fn solve_pow(challenge_token: &str, difficulty: u8, max_iterations: u64) -> Option<String> {
    if difficulty == 0 {
        return Some("0".to_owned());
    }
    let mut counter: u64 = 0;
    while counter < max_iterations {
        let nonce = format!("{counter:x}");
        let mut hasher = Sha256::new();
        hasher.update(challenge_token.as_bytes());
        hasher.update(b":");
        hasher.update(nonce.as_bytes());
        let digest = hasher.finalize();
        if count_leading_zero_bits(&digest) >= difficulty {
            return Some(nonce);
        }
        counter = counter.saturating_add(1);
    }
    None
}

/// Parses an `application/x-www-form-urlencoded` submission body from
/// `POST /.nginora/challenge/verify` into [`OwnedVerifyChallengeInput`].
#[must_use]
pub fn parse_verify_form_body(body: &[u8]) -> Option<OwnedVerifyChallengeInput> {
    let text = std::str::from_utf8(body).ok()?.trim();
    let mut challenge_token: Option<String> = None;
    let mut solution_nonce: Option<String> = None;
    let mut return_to: Option<String> = None;

    for pair in text.split('&') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode_form(raw_k)?;
        let val = percent_decode_form(raw_v)?;
        match key.as_str() {
            "challenge_token" => challenge_token = Some(val),
            "solution_nonce" => solution_nonce = Some(val),
            "return_to" => return_to = Some(val),
            _ => {}
        }
    }

    Some(OwnedVerifyChallengeInput {
        challenge_token: challenge_token?,
        solution_nonce: solution_nonce.unwrap_or_default(),
        return_to: return_to.unwrap_or_else(|| "/".to_owned()),
    })
}

fn percent_decode_form(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let &b = bytes.get(i)?;
        if b == b'+' {
            out.push(b' ');
            i = i.saturating_add(1);
        } else if b == b'%' {
            let &h1 = bytes.get(i.saturating_add(1))?;
            let &h2 = bytes.get(i.saturating_add(2))?;
            let v1 = form_hex(h1)?;
            let v2 = form_hex(h2)?;
            out.push((v1 << 4) | v2);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8(out).ok()
}

const fn form_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn html_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
