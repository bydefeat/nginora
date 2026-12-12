//! Deterministic `RuntimeOverlay` merging, expiration pruning, atomic `0600` persistence,
//! and `ConfigDiff` helper methods.

use std::io::Write;
use std::path::Path;

use crate::{
    AccessRule, ConfigDiff, Diagnostic, DiagnosticCode, DynamicUpstreamServer, IpBanEntry,
    NginoraConfig, ReloadTier, RuntimeOverlay, ServerOverrideState, UpstreamServerConfig,
    UpstreamServerOverride, WafConfig, WafMode,
};

impl ConfigDiff {
    /// Returns `true` if this change qualifies for an in-process `ArcSwap` Tier-1 Soft Reload.
    #[must_use]
    pub const fn is_tier1(&self) -> bool {
        matches!(self.tier, ReloadTier::Tier1Soft)
    }

    /// Returns `true` if this change requires a Tier-2 Graceful Upgrade.
    #[must_use]
    pub const fn is_tier2(&self) -> bool {
        matches!(self.tier, ReloadTier::Tier2Upgrade)
    }
}

impl RuntimeOverlay {
    /// Removes all IP/CIDR bans whose `expires_at_unix` timestamp is `<= now_unix`, returning
    /// the number of pruned entries.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.ip_bans.len();
        self.ip_bans
            .retain(|_, entry| entry.expires_at_unix.is_none_or(|exp| exp > now_unix));
        before.saturating_sub(self.ip_bans.len())
    }

    /// Inserts or replaces a dynamic IP/CIDR ban keyed by canonical `IpNet` string.
    pub fn upsert_ip_ban(&mut self, entry: IpBanEntry) {
        self.ip_bans.insert(entry.cidr.to_string(), entry);
    }

    /// Removes a dynamic IP/CIDR ban by canonical CIDR string.
    pub fn remove_ip_ban(&mut self, cidr: &str) -> bool {
        let canonical = cidr
            .parse::<ipnet::IpNet>()
            .map_or_else(|_| cidr.to_owned(), |n| n.to_string());
        self.ip_bans.remove(&canonical).is_some()
    }

    /// Sets or updates an operational override (`weight` / `active` / `drain` / `down`) for an
    /// upstream server.
    pub fn set_server_override(
        &mut self,
        upstream: impl Into<String>,
        addr: impl Into<String>,
        override_cfg: UpstreamServerOverride,
    ) {
        self.server_overrides
            .entry(upstream.into())
            .or_default()
            .insert(addr.into(), override_cfg);
    }

    /// Removes a server override for `(upstream, addr)`.
    pub fn remove_server_override(&mut self, upstream: &str, addr: &str) -> bool {
        let mut removed = false;
        let mut empty_upstream = false;
        if let Some(map) = self.server_overrides.get_mut(upstream) {
            removed = map.remove(addr).is_some();
            empty_upstream = map.is_empty();
        }
        if empty_upstream {
            let _ = self.server_overrides.remove(upstream);
        }
        removed
    }

    /// Adds or replaces a dynamically registered upstream server.
    pub fn add_dynamic_server(
        &mut self,
        upstream: impl Into<String>,
        server: DynamicUpstreamServer,
    ) {
        let list = self.dynamic_servers.entry(upstream.into()).or_default();
        if let Some(existing) = list.iter_mut().find(|s| s.addr == server.addr) {
            *existing = server;
        } else {
            list.push(server);
        }
    }

    /// Removes a dynamically registered upstream server by address.
    pub fn remove_dynamic_server(&mut self, upstream: &str, addr: &str) -> bool {
        let mut removed = false;
        let mut empty_upstream = false;
        if let Some(list) = self.dynamic_servers.get_mut(upstream) {
            let before = list.len();
            list.retain(|s| s.addr != addr);
            removed = list.len() < before;
            empty_upstream = list.is_empty();
        }
        if empty_upstream {
            let _ = self.dynamic_servers.remove(upstream);
        }
        removed
    }

    /// Sets an emergency WAF mode override for `scope` (`"http"`, `"server:<name>"`, or
    /// `"location:<pattern>"`).
    pub fn set_waf_mode_override(&mut self, scope: impl Into<String>, mode: WafMode) {
        self.waf_mode_overrides.insert(scope.into(), mode);
    }

    /// Removes an emergency WAF mode override for `scope`.
    pub fn remove_waf_mode_override(&mut self, scope: &str) -> bool {
        self.waf_mode_overrides.remove(scope).is_some()
    }

    /// Deterministically merges this [`RuntimeOverlay`] onto `base` (`BaseConfig ⊕ RuntimeOverlay`),
    /// ignoring any IP bans expired at `now_unix`.
    #[must_use]
    pub fn apply(&self, base: &NginoraConfig, now_unix: u64) -> NginoraConfig {
        if self.is_empty() {
            return base.clone();
        }

        let mut merged = base.clone();

        // 1. Prepend unexpired dynamic IP/CIDR bans to global `http.access_rules`
        let mut ban_rules: Vec<AccessRule> = self
            .ip_bans
            .values()
            .filter(|entry| entry.expires_at_unix.is_none_or(|exp| exp > now_unix))
            .map(|entry| AccessRule::Deny(entry.cidr.to_string()))
            .collect();
        if !ban_rules.is_empty() {
            ban_rules.extend(merged.http.access_rules);
            merged.http.access_rules = ban_rules;
        }

        // 2. Apply dynamic upstream servers first so overrides can also target dynamic servers
        for (upstream_name, dyn_servers) in &self.dynamic_servers {
            if let Some(up) = merged.http.upstreams.get_mut(upstream_name) {
                for dyn_srv in dyn_servers {
                    if let Some(existing) = up.servers.iter_mut().find(|s| s.addr == dyn_srv.addr) {
                        existing.weight = dyn_srv.weight;
                        existing.backup = dyn_srv.backup;
                    } else {
                        up.servers.push(UpstreamServerConfig {
                            addr: dyn_srv.addr.clone(),
                            weight: dyn_srv.weight,
                            backup: dyn_srv.backup,
                            ..UpstreamServerConfig::default()
                        });
                    }
                }
            }
        }

        // 3. Apply upstream server weight & state overrides
        for (upstream_name, overrides) in &self.server_overrides {
            if let Some(up) = merged.http.upstreams.get_mut(upstream_name) {
                for srv in &mut up.servers {
                    if let Some(ov) = overrides.get(&srv.addr) {
                        if let Some(w) = ov.weight {
                            srv.weight = w;
                        }
                        match ov.state {
                            ServerOverrideState::Active => srv.down = false,
                            ServerOverrideState::Down | ServerOverrideState::Drain => {
                                // Note: `nginora-proxy` checks `RuntimeOverlay::server_overrides`
                                // directly to distinguish graceful `Drain` from immediate `Down`;
                                // in flattened IR `Down` marks `srv.down = true`.
                                if ov.state == ServerOverrideState::Down {
                                    srv.down = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Apply emergency WAF mode overrides (`"http"`, `"server:<name>"`, `"location:<pat>"`)
        if let Some(&http_mode) = self.waf_mode_overrides.get("http") {
            merged.http.waf.get_or_insert_with(WafConfig::default).mode = http_mode;
            for srv in &mut merged.http.servers {
                srv.waf.get_or_insert_with(WafConfig::default).mode = http_mode;
                apply_waf_mode_recursive(&mut srv.locations, http_mode);
            }
        }

        for (scope, &mode) in &self.waf_mode_overrides {
            if let Some(srv_name) = scope.strip_prefix("server:") {
                if let Some((sname, loc_pat)) = srv_name.split_once(":location:") {
                    for srv in &mut merged.http.servers {
                        if srv.server_names.iter().any(|n| n == sname) {
                            apply_waf_mode_matching_location(&mut srv.locations, loc_pat, mode);
                        }
                    }
                } else {
                    for srv in &mut merged.http.servers {
                        if srv.server_names.iter().any(|n| n == srv_name) {
                            srv.waf.get_or_insert_with(WafConfig::default).mode = mode;
                            apply_waf_mode_recursive(&mut srv.locations, mode);
                        }
                    }
                }
            } else if let Some(loc_pat) = scope.strip_prefix("location:") {
                for srv in &mut merged.http.servers {
                    apply_waf_mode_matching_location(&mut srv.locations, loc_pat, mode);
                }
            }
        }

        merged
    }

    /// Atomically persists this [`RuntimeOverlay`] to `path` with strict `0600` permissions
    /// (`tmp` write -> `fsync` -> `rename`).
    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let json = serde_json::to_vec_pretty(self)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

        let tmp_path = path.with_extension("json.tmp");
        {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp_path)?
            };
            #[cfg(not(unix))]
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }

            file.write_all(&json)?;
            file.sync_all()?;
        }

        std::fs::rename(&tmp_path, path)
    }

    /// Loads a persisted [`RuntimeOverlay`] JSON file from disk.
    pub fn load_from_file(path: &Path) -> Result<Self, Diagnostic> {
        let bytes = std::fs::read(path).map_err(|err| {
            Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "failed to read runtime overlay file '{}': {err}",
                    path.display()
                ),
                None,
                None,
            )
        })?;
        serde_json::from_slice(&bytes).map_err(|err| {
            Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "invalid runtime overlay JSON in '{}': {err}",
                    path.display()
                ),
                None,
                None,
            )
        })
    }
}

fn apply_waf_mode_recursive(locations: &mut [crate::LocationConfig], mode: WafMode) {
    for loc in locations {
        loc.waf.get_or_insert_with(WafConfig::default).mode = mode;
        apply_waf_mode_recursive(&mut loc.nested_locations, mode);
    }
}

fn apply_waf_mode_matching_location(
    locations: &mut [crate::LocationConfig],
    pattern: &str,
    mode: WafMode,
) {
    for loc in locations {
        if loc.pattern == pattern {
            loc.waf.get_or_insert_with(WafConfig::default).mode = mode;
        }
        apply_waf_mode_matching_location(&mut loc.nested_locations, pattern, mode);
    }
}
