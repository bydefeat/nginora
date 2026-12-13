//! Self-contained dark-mode SRE web dashboard (`GET /dashboard`, `GET /dashboard/app.js`)
//! served directly by `nginora-admin` with zero external CDN dependencies and strict
//! `script-src 'self'` CSP isolation.

/// Embedded HTML document served at `GET /dashboard`.
pub const DASHBOARD_HTML: &str = r####"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Nginora Control Plane — SRE Dashboard</title>
  <style>
    :root {
      --bg: #080c14;
      --bg-elevated: #0f1623;
      --bg-card: #131c2e;
      --bg-input: #0a101b;
      --border: #22304a;
      --border-strong: #314568;
      --text: #e6edf7;
      --text-muted: #8fa3bf;
      --accent: #38bdf8;
      --accent-dim: rgba(56, 189, 248, 0.14);
      --ok: #22c55e;
      --ok-dim: rgba(34, 197, 94, 0.14);
      --warn: #f59e0b;
      --warn-dim: rgba(245, 158, 11, 0.16);
      --err: #ef4444;
      --err-dim: rgba(239, 68, 68, 0.16);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: radial-gradient(circle at top right, #101b2f 0%, var(--bg) 55%);
      color: var(--text);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.45;
      min-height: 100vh;
    }
    .topbar {
      position: sticky;
      top: 0;
      z-index: 20;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 12px 24px;
      background: rgba(8, 12, 20, 0.92);
      backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--border);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 600;
      letter-spacing: 0.01em;
      font-size: 16px;
    }
    .brand svg { width: 26px; height: 26px; flex-shrink: 0; }
    .meta-bar, .controls-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 12px;
      background: var(--bg-card);
      border: 1px solid var(--border);
      color: var(--text-muted);
    }
    .pill strong { color: var(--text); font-weight: 600; }
    .pill.ok { border-color: rgba(34, 197, 94, 0.35); color: #86efac; background: var(--ok-dim); }
    .pill.warn { border-color: rgba(245, 158, 11, 0.4); color: #fcd34d; background: var(--warn-dim); }
    .pill.err { border-color: rgba(239, 68, 68, 0.45); color: #fca5a5; background: var(--err-dim); }
    .container {
      max-width: 1440px;
      margin: 0 auto;
      padding: 20px 24px 48px;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 16px;
    }
    .card {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
    }
    .card-title {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      margin: 0 0 8px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .kpi-value {
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
      font-size: 28px;
      font-weight: 700;
      margin: 2px 0 6px;
      color: var(--text);
    }
    .kpi-sub {
      font-size: 12px;
      color: var(--text-muted);
      font-family: var(--mono);
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
    }
    .sparkline {
      width: 100%;
      height: 36px;
      margin-top: 8px;
      display: block;
    }
    .status-bar {
      display: flex;
      height: 6px;
      border-radius: 4px;
      overflow: hidden;
      background: var(--bg-input);
      margin-top: 10px;
    }
    .seg-2xx { background: var(--ok); }
    .seg-3xx { background: var(--accent); }
    .seg-4xx { background: var(--warn); }
    .seg-5xx { background: var(--err); }
    .section-grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 20px;
    }
    @media (min-width: 1080px) {
      .section-grid.two-col {
        grid-template-columns: 1.25fr 1fr;
      }
    }
    h2 {
      margin: 0;
      font-size: 15px;
      font-weight: 600;
      color: var(--text);
    }
    .section-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 14px;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--border);
    }
    .table-wrap {
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    th {
      text-align: left;
      padding: 8px 10px;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    td {
      padding: 9px 10px;
      border-bottom: 1px solid rgba(34, 48, 74, 0.55);
      vertical-align: middle;
    }
    tr:last-child td { border-bottom: none; }
    .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    button, select, input {
      font-family: inherit;
      font-size: 12px;
      border-radius: 6px;
      border: 1px solid var(--border-strong);
      background: var(--bg-input);
      color: var(--text);
      padding: 6px 10px;
      outline: none;
    }
    input:focus, select:focus { border-color: var(--accent); }
    button {
      cursor: pointer;
      font-weight: 500;
      background: #172338;
      transition: background 0.15s ease, border-color 0.15s ease;
    }
    button:hover { background: #1f2f4b; border-color: var(--accent); }
    button.primary {
      background: #0284c7;
      border-color: #38bdf8;
      color: #ffffff;
    }
    button.primary:hover { background: #0369a1; }
    button.danger {
      background: rgba(239, 68, 68, 0.15);
      border-color: rgba(239, 68, 68, 0.45);
      color: #fca5a5;
    }
    button.danger:hover { background: rgba(239, 68, 68, 0.28); }
    button.warn-btn {
      background: rgba(245, 158, 11, 0.14);
      border-color: rgba(245, 158, 11, 0.45);
      color: #fcd34d;
    }
    button.sm { padding: 4px 8px; font-size: 11px; }
    .btn-group { display: inline-flex; gap: 4px; align-items: center; flex-wrap: wrap; }
    .inline-form {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      margin-bottom: 12px;
    }
    .weight-input { width: 64px; text-align: right; padding: 4px 6px; font-family: var(--mono); }
    .empty-state {
      color: var(--text-muted);
      padding: 16px 8px;
      text-align: center;
      font-size: 13px;
    }
    .cluster-box {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--bg-elevated);
      margin-bottom: 12px;
      overflow: hidden;
    }
    .cluster-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 9px 12px;
      background: rgba(255, 255, 255, 0.02);
      border-bottom: 1px solid var(--border);
    }
    .toast {
      position: fixed;
      right: 20px;
      bottom: 20px;
      z-index: 40;
      max-width: 420px;
      padding: 10px 14px;
      border-radius: 8px;
      background: var(--bg-card);
      border: 1px solid var(--border-strong);
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
      font-size: 13px;
      display: none;
    }
    .toast.show { display: block; }
    .toast.ok { border-color: var(--ok); color: #bbf7d0; }
    .toast.err { border-color: var(--err); color: #fecaca; }
    .modal-backdrop {
      position: fixed;
      inset: 0;
      z-index: 50;
      background: rgba(4, 7, 13, 0.82);
      backdrop-filter: blur(4px);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .modal-backdrop.open { display: flex; }
    .modal {
      width: 100%;
      max-width: 420px;
      background: var(--bg-card);
      border: 1px solid var(--border-strong);
      border-radius: 12px;
      padding: 22px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.6);
    }
    .modal h3 { margin: 0 0 8px; font-size: 17px; }
    .modal p { margin: 0 0 14px; color: var(--text-muted); font-size: 13px; }
    .modal input { width: 100%; padding: 9px 11px; margin-bottom: 10px; font-family: var(--mono); }
    .modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px; }
    .auth-error { color: #fca5a5; font-size: 12px; min-height: 16px; margin-bottom: 6px; }
  </style>
  <script src="/dashboard/app.js" defer></script>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <rect x="2" y="2" width="28" height="28" rx="7" stroke="#38bdf8" stroke-width="2.2" fill="#0f172a"/>
        <path d="M9 22V10L23 22V10" stroke="#38bdf8" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <span>Nginora Control Plane</span>
    </div>
    <div class="meta-bar">
      <span class="pill">Epoch <strong id="hdr-epoch">-</strong></span>
      <span class="pill">Uptime <strong id="hdr-uptime">-</strong></span>
      <span class="pill">TLS <strong id="hdr-tls">-</strong></span>
      <span class="pill" id="hdr-cluster">Cluster <strong>standalone</strong></span>
    </div>
    <div class="controls-bar">
      <label class="pill" for="refresh-interval">
        Poll
        <select id="refresh-interval" aria-label="Refresh interval">
          <option value="2000" selected>2s</option>
          <option value="5000">5s</option>
          <option value="10000">10s</option>
          <option value="0">Off</option>
        </select>
      </label>
      <button id="btn-refresh" type="button">Refresh</button>
      <button id="btn-auth" type="button">Auth Token</button>
      <button id="btn-signout" type="button" style="display:none">Sign Out</button>
    </div>
  </header>

  <main class="container">
    <section class="kpi-grid" aria-label="Realtime telemetry overview">
      <article class="card">
        <div class="card-title"><span>Connections</span><span class="pill mono" id="kpi-conn-badge">live</span></div>
        <div class="kpi-value" id="kpi-conn-active">0</div>
        <div class="kpi-sub">
          <span>Active</span>
          <span>Accepted: <strong id="kpi-conn-accepted">0</strong></span>
        </div>
      </article>
      <article class="card">
        <div class="card-title"><span>Throughput &amp; Requests</span><span class="pill mono" id="kpi-rps-badge">0.0 rps</span></div>
        <div class="kpi-value" id="kpi-req-total">0</div>
        <div class="kpi-sub" id="kpi-status-buckets">
          <span>2xx: 0</span><span>3xx: 0</span><span>4xx: 0</span><span>5xx: 0</span>
        </div>
        <div class="status-bar" id="status-bar" aria-hidden="true"></div>
        <svg class="sparkline" id="rps-sparkline" viewBox="0 0 240 36" preserveAspectRatio="none" aria-label="RPS sparkline"></svg>
      </article>
      <article class="card">
        <div class="card-title"><span>WAF &amp; Rate Limits</span><span class="pill mono" id="kpi-waf-mode">-</span></div>
        <div class="kpi-value" id="kpi-waf-blocked">0</div>
        <div class="kpi-sub">
          <span>Blocked</span>
          <span>Challenged: <strong id="kpi-waf-challenged">0</strong></span>
          <span>Rate-Lim: <strong id="kpi-waf-rl">0</strong></span>
          <span>Bans: <strong id="kpi-waf-bans">0</strong></span>
        </div>
      </article>
      <article class="card">
        <div class="card-title"><span>TLS / ACME Certificates</span><span class="pill mono" id="kpi-cert-badge">0 certs</span></div>
        <div class="kpi-value" id="kpi-cert-min">-</div>
        <div class="kpi-sub">
          <span>Nearest expiry countdown</span>
          <span>Zones: <strong id="kpi-cache-zones">0</strong></span>
        </div>
      </article>
    </section>

    <section class="card" aria-label="Upstream clusters and peer controls">
      <div class="section-header">
        <h2>Upstreams &amp; Peer Health Controls</h2>
        <span class="pill mono" id="upstreams-count">0 clusters</span>
      </div>
      <div id="upstreams-container">
        <div class="empty-state">Waiting for telemetry snapshot...</div>
      </div>
    </section>

    <div class="section-grid two-col">
      <section class="card" aria-label="WAF dynamic IP bans">
        <div class="section-header">
          <h2>Dynamic WAF IP / CIDR Bans</h2>
          <span class="pill mono" id="bans-count">0 active</span>
        </div>
        <form id="ban-form" class="inline-form">
          <input id="ban-cidr" type="text" placeholder="IP or CIDR (e.g. 203.0.113.10/32)" required>
          <input id="ban-ttl" type="number" min="1" placeholder="TTL sec (blank=perm)" style="width:155px">
          <input id="ban-reason" type="text" placeholder="Reason" value="manual-sre-ban" style="width:160px">
          <button type="submit" class="primary">Ban IP</button>
        </form>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>CIDR</th><th>Reason</th><th>TTL</th><th>Created</th><th>Action</th></tr>
            </thead>
            <tbody id="bans-tbody">
              <tr><td colspan="5" class="empty-state">No active dynamic bans</td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="card" aria-label="HTTP Cache zones and purge">
        <div class="section-header">
          <h2>Cache Zones &amp; Invalidation</h2>
          <span class="pill mono" id="cache-count">0 zones</span>
        </div>
        <form id="purge-form" class="inline-form">
          <select id="purge-zone" aria-label="Cache zone"></select>
          <input id="purge-key" type="text" placeholder="Exact key (optional)">
          <input id="purge-prefix" type="text" placeholder="Key prefix (optional)">
          <button type="submit" class="warn-btn">Purge Cache</button>
        </form>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Zone</th><th>Hit Rate</th><th>Hits</th><th>Misses</th><th>Bypasses</th><th>Memory</th></tr>
            </thead>
            <tbody id="cache-tbody">
              <tr><td colspan="6" class="empty-state">No cache zones configured</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <section class="card" aria-label="TLS certificate expiry countdowns">
      <div class="section-header">
        <h2>TLS &amp; ACME Certificate Expiry Countdowns</h2>
        <span class="pill mono" id="certs-count">0 loaded</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Domains</th><th>Source</th><th>Issuer</th><th>Not After (UTC)</th><th>Countdown</th></tr>
          </thead>
          <tbody id="certs-tbody">
            <tr><td colspan="5" class="empty-state">No certificates loaded</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <div id="auth-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="auth-title">
    <div class="modal">
      <h3 id="auth-title">Admin API Authentication</h3>
      <p>Enter a Bearer token (Viewer, Operator, or Admin) to unlock Control Plane telemetry and actions. Stored in browser <code>sessionStorage</code> only.</p>
      <form id="auth-form">
        <input id="auth-token-input" type="password" autocomplete="off" placeholder="Bearer token secret" required>
        <div id="auth-error" class="auth-error"></div>
        <div class="modal-actions">
          <button id="auth-cancel" type="button">Cancel</button>
          <button type="submit" class="primary">Authenticate</button>
        </div>
      </form>
    </div>
  </div>
</body>
</html>
"####;

/// Embedded vanilla JavaScript application served at `GET /dashboard/app.js`.
pub const DASHBOARD_APP_JS: &str = r####"(() => {
  "use strict";

  const TOKEN_KEY = "nginora_admin_bearer_token";
  const rpsHistory = [];
  let currentEpoch = 0;
  let pollTimer = null;

  const $ = (id) => document.getElementById(id);

  function getToken() {
    try {
      return window.sessionStorage.getItem(TOKEN_KEY) || "";
    } catch (_) {
      return "";
    }
  }

  function setToken(tok) {
    try {
      if (tok) {
        window.sessionStorage.setItem(TOKEN_KEY, tok);
      } else {
        window.sessionStorage.removeItem(TOKEN_KEY);
      }
    } catch (_) {}
    updateAuthButtons();
  }

  function updateAuthButtons() {
    const hasTok = Boolean(getToken());
    const signout = $("btn-signout");
    if (signout) {
      signout.style.display = hasTok ? "inline-flex" : "none";
    }
  }

  function showToast(msg, isError) {
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.className = "toast show " + (isError ? "err" : "ok");
    window.clearTimeout(el._hideTimer);
    el._hideTimer = window.setTimeout(() => {
      el.className = "toast";
    }, 4000);
  }

  function openAuthModal(errMsg) {
    const modal = $("auth-modal");
    const errEl = $("auth-error");
    if (errEl) errEl.textContent = errMsg || "";
    if (modal) modal.classList.add("open");
    const inp = $("auth-token-input");
    if (inp) inp.focus();
  }

  function closeAuthModal() {
    const modal = $("auth-modal");
    const errEl = $("auth-error");
    if (errEl) errEl.textContent = "";
    if (modal) modal.classList.remove("open");
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const token = getToken();
    if (token) {
      headers["Authorization"] = "Bearer " + token;
    }
    if (options.method && options.method !== "GET") {
      headers["X-Nginora-Admin"] = "1";
      if (options.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
    }
    const resp = await window.fetch(path, Object.assign({}, options, {
      headers,
      credentials: "same-origin",
      cache: "no-store"
    }));
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = null;
    }
    if (!resp.ok) {
      const msg = (data && data.error && data.error.message) ? data.error.message : ("HTTP " + resp.status);
      const err = new Error(msg);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function formatDuration(secs) {
    const s = Math.max(0, Math.floor(Number(secs) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    if (d > 0) return d + "d " + h + "h " + m + "m";
    if (h > 0) return h + "h " + m + "m " + rem + "s";
    if (m > 0) return m + "m " + rem + "s";
    return rem + "s";
  }

  function formatBytes(bytes) {
    const b = Number(bytes) || 0;
    if (b >= 1073741824) return (b / 1073741824).toFixed(1) + " GiB";
    if (b >= 1048576) return (b / 1048576).toFixed(1) + " MiB";
    if (b >= 1024) return (b / 1024).toFixed(1) + " KiB";
    return b + " B";
  }

  function makePill(text, tone) {
    const span = document.createElement("span");
    span.className = "pill" + (tone ? " " + tone : "");
    span.textContent = text;
    return span;
  }

  function renderSparkline(rpsVal) {
    const svg = $("rps-sparkline");
    if (!svg) return;
    rpsHistory.push(Number(rpsVal) || 0);
    if (rpsHistory.length > 30) rpsHistory.shift();
    while (svg.firstChild) svg.removeChild(svg.firstChild);

    const w = 240;
    const h = 36;
    const maxVal = Math.max(1, ...rpsHistory);
    const pts = rpsHistory.map((v, idx) => {
      const x = rpsHistory.length === 1 ? w : (idx / (rpsHistory.length - 1)) * w;
      const y = h - 3 - ((v / maxVal) * (h - 8));
      return x.toFixed(1) + "," + y.toFixed(1);
    }).join(" ");

    const ns = "http://www.w3.org/2000/svg";
    const poly = document.createElementNS(ns, "polyline");
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", "#38bdf8");
    poly.setAttribute("stroke-width", "2");
    poly.setAttribute("points", pts);
    svg.appendChild(poly);
  }

  function renderStatusBar(buckets) {
    const bar = $("status-bar");
    if (!bar) return;
    while (bar.firstChild) bar.removeChild(bar.firstChild);
    const total = (buckets.status_2xx || 0) + (buckets.status_3xx || 0) + (buckets.status_4xx || 0) + (buckets.status_5xx || 0);
    if (total <= 0) return;
    const segs = [
      ["seg-2xx", buckets.status_2xx || 0],
      ["seg-3xx", buckets.status_3xx || 0],
      ["seg-4xx", buckets.status_4xx || 0],
      ["seg-5xx", buckets.status_5xx || 0]
    ];
    for (const [cls, val] of segs) {
      if (val <= 0) continue;
      const div = document.createElement("div");
      div.className = cls;
      div.style.width = ((val / total) * 100).toFixed(2) + "%";
      bar.appendChild(div);
    }
  }

  function renderUpstreams(upstreams) {
    const root = $("upstreams-container");
    const badge = $("upstreams-count");
    if (!root) return;
    if (badge) badge.textContent = upstreams.length + " cluster" + (upstreams.length === 1 ? "" : "s");
    while (root.firstChild) root.removeChild(root.firstChild);

    if (!upstreams.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No upstream clusters configured";
      root.appendChild(empty);
      return;
    }

    for (const up of upstreams) {
      const box = document.createElement("div");
      box.className = "cluster-box";

      const head = document.createElement("div");
      head.className = "cluster-head";
      const title = document.createElement("strong");
      title.className = "mono";
      title.textContent = up.name;
      head.appendChild(title);
      head.appendChild(makePill(up.algorithm, ""));
      box.appendChild(head);

      const wrap = document.createElement("div");
      wrap.className = "table-wrap";
      const tbl = document.createElement("table");
      const thead = document.createElement("thead");
      const htr = document.createElement("tr");
      for (const label of ["Peer", "Health", "State", "Active Conns", "Latency", "Weight", "Controls"]) {
        const th = document.createElement("th");
        th.textContent = label;
        htr.appendChild(th);
      }
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const srv of up.servers || []) {
        const tr = document.createElement("tr");

        const tdAddr = document.createElement("td");
        tdAddr.className = "mono";
        tdAddr.textContent = srv.addr + (srv.backup ? " (backup)" : "");
        tr.appendChild(tdAddr);

        const tdHealth = document.createElement("td");
        const hTone = srv.health === "healthy" ? "ok" : (srv.health === "unhealthy" ? "err" : "warn");
        tdHealth.appendChild(makePill(srv.health, hTone));
        if (srv.last_error) {
          const errNote = document.createElement("div");
          errNote.style.fontSize = "11px";
          errNote.style.color = "#fca5a5";
          errNote.textContent = srv.last_error;
          tdHealth.appendChild(errNote);
        }
        tr.appendChild(tdHealth);

        const tdState = document.createElement("td");
        const stTone = srv.state === "active" ? "ok" : (srv.state === "drain" ? "warn" : "err");
        tdState.appendChild(makePill(srv.state, stTone));
        tr.appendChild(tdState);

        const tdConns = document.createElement("td");
        tdConns.className = "mono";
        tdConns.textContent = String(srv.active_connections || 0);
        tr.appendChild(tdConns);

        const tdLat = document.createElement("td");
        tdLat.className = "mono";
        tdLat.textContent = (typeof srv.last_check_latency_ms === "number")
          ? srv.last_check_latency_ms.toFixed(2) + " ms"
          : "-";
        tr.appendChild(tdLat);

        const tdWeight = document.createElement("td");
        const wGroup = document.createElement("div");
        wGroup.className = "btn-group";
        const wInput = document.createElement("input");
        wInput.type = "number";
        wInput.min = "1";
        wInput.value = String(srv.weight || 1);
        wInput.className = "weight-input";
        wInput.setAttribute("aria-label", "Weight for " + srv.addr);
        const wBtn = document.createElement("button");
        wBtn.type = "button";
        wBtn.className = "sm";
        wBtn.textContent = "Set";
        wBtn.addEventListener("click", () => {
          const weightVal = parseInt(wInput.value, 10);
          if (!weightVal || weightVal < 1) {
            showToast("Weight must be >= 1", true);
            return;
          }
          patchUpstreamServer(up.name, srv.addr, { weight: weightVal });
        });
        wGroup.appendChild(wInput);
        wGroup.appendChild(wBtn);
        tdWeight.appendChild(wGroup);
        tr.appendChild(tdWeight);

        const tdCtrl = document.createElement("td");
        const ctrlGroup = document.createElement("div");
        ctrlGroup.className = "btn-group";
        for (const [targetState, label, cls] of [
          ["active", "Active", "sm"],
          ["drain", "Drain", "sm warn-btn"],
          ["down", "Down", "sm danger"]
        ]) {
          const b = document.createElement("button");
          b.type = "button";
          b.className = cls;
          b.textContent = label;
          b.disabled = srv.state === targetState;
          b.addEventListener("click", () => {
            patchUpstreamServer(up.name, srv.addr, { state: targetState });
          });
          ctrlGroup.appendChild(b);
        }
        tdCtrl.appendChild(ctrlGroup);
        tr.appendChild(tdCtrl);

        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      box.appendChild(wrap);
      root.appendChild(box);
    }
  }

  function renderBans(bans) {
    const tbody = $("bans-tbody");
    const badge = $("bans-count");
    if (!tbody) return;
    if (badge) badge.textContent = bans.length + " active";
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

    if (!bans.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-state";
      td.textContent = "No active dynamic bans";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const ban of bans) {
      const tr = document.createElement("tr");
      const tdCidr = document.createElement("td");
      tdCidr.className = "mono";
      tdCidr.textContent = ban.cidr;
      tr.appendChild(tdCidr);

      const tdReason = document.createElement("td");
      tdReason.textContent = ban.reason;
      tr.appendChild(tdReason);

      const tdTtl = document.createElement("td");
      tdTtl.className = "mono";
      tdTtl.textContent = (typeof ban.ttl_remaining_secs === "number")
        ? formatDuration(ban.ttl_remaining_secs)
        : "permanent";
      tr.appendChild(tdTtl);

      const tdCreated = document.createElement("td");
      tdCreated.className = "mono";
      tdCreated.textContent = ban.created_at;
      tr.appendChild(tdCreated);

      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sm danger";
      btn.textContent = "Unban";
      btn.addEventListener("click", () => deleteWafBan(ban.cidr));
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }
  }

  function renderCacheZones(zones) {
    const tbody = $("cache-tbody");
    const sel = $("purge-zone");
    const badge = $("cache-count");
    if (badge) badge.textContent = zones.length + " zone" + (zones.length === 1 ? "" : "s");
    if (sel) {
      const prev = sel.value;
      while (sel.firstChild) sel.removeChild(sel.firstChild);
      for (const z of zones) {
        const opt = document.createElement("option");
        opt.value = z.name;
        opt.textContent = z.name;
        sel.appendChild(opt);
      }
      if (prev && zones.some((z) => z.name === prev)) {
        sel.value = prev;
      }
    }
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!zones.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "empty-state";
      td.textContent = "No cache zones configured";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const z of zones) {
      const tr = document.createElement("tr");
      for (const [val, mono] of [
        [z.name, true],
        [((Number(z.hit_rate) || 0) * 100).toFixed(1) + "%", true],
        [String(z.hits || 0), true],
        [String(z.misses || 0), true],
        [String(z.bypasses || 0), true],
        [formatBytes(z.memory_bytes), true]
      ]) {
        const td = document.createElement("td");
        if (mono) td.className = "mono";
        td.textContent = val;
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  function renderCerts(certs) {
    const tbody = $("certs-tbody");
    const badge = $("certs-count");
    const kpiBadge = $("kpi-cert-badge");
    const kpiMin = $("kpi-cert-min");
    if (badge) badge.textContent = certs.length + " loaded";
    if (kpiBadge) kpiBadge.textContent = certs.length + " cert" + (certs.length === 1 ? "" : "s");

    if (kpiMin) {
      if (!certs.length) {
        kpiMin.textContent = "-";
      } else {
        const minSec = Math.min(...certs.map((c) => Number(c.seconds_remaining) || 0));
        kpiMin.textContent = minSec <= 0 ? "EXPIRED" : formatDuration(minSec);
      }
    }

    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!certs.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-state";
      td.textContent = "No TLS certificates loaded";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const c of certs) {
      const tr = document.createElement("tr");
      const tdDom = document.createElement("td");
      tdDom.className = "mono";
      tdDom.textContent = (c.domains || []).join(", ") || "-";
      tr.appendChild(tdDom);

      const tdSrc = document.createElement("td");
      tdSrc.appendChild(makePill(c.source || "file", ""));
      tr.appendChild(tdSrc);

      const tdIss = document.createElement("td");
      tdIss.textContent = c.issuer || "-";
      tr.appendChild(tdIss);

      const tdAfter = document.createElement("td");
      tdAfter.className = "mono";
      tdAfter.textContent = c.not_after || "-";
      tr.appendChild(tdAfter);

      const tdCountdown = document.createElement("td");
      const sec = Number(c.seconds_remaining) || 0;
      const tone = (c.expired || sec <= 3 * 86400) ? "err" : (sec <= 14 * 86400 ? "warn" : "ok");
      const label = c.expired || sec <= 0 ? "Expired" : (formatDuration(sec) + " (" + c.days_remaining + "d)");
      tdCountdown.appendChild(makePill(label, tone));
      tr.appendChild(tdCountdown);

      tbody.appendChild(tr);
    }
  }

  function renderStats(stats) {
    currentEpoch = Number(stats.epoch) || 0;
    $("hdr-epoch").textContent = String(currentEpoch);
    $("hdr-uptime").textContent = formatDuration(stats.uptime_secs);
    $("hdr-tls").textContent = stats.tls_backend || "-";

    const clusterPill = $("hdr-cluster");
    if (clusterPill && stats.cluster) {
      while (clusterPill.firstChild) clusterPill.removeChild(clusterPill.firstChild);
      clusterPill.append("Cluster ");
      const strong = document.createElement("strong");
      strong.textContent = stats.cluster.configured
        ? (stats.cluster.healthy_peers + "/" + stats.cluster.peer_count + " peers")
        : "standalone";
      clusterPill.appendChild(strong);
      clusterPill.className = "pill" + (stats.cluster.configured ? (stats.cluster.healthy_peers === stats.cluster.peer_count ? " ok" : " warn") : "");
    }

    $("kpi-conn-active").textContent = String((stats.connections && stats.connections.active) || 0);
    $("kpi-conn-accepted").textContent = String((stats.connections && stats.connections.accepted) || 0);

    const req = stats.requests || {};
    const buckets = req.status_buckets || {};
    $("kpi-req-total").textContent = String(req.total || 0);
    $("kpi-rps-badge").textContent = (Number(req.rps) || 0).toFixed(1) + " rps";

    const bucketsEl = $("kpi-status-buckets");
    if (bucketsEl) {
      while (bucketsEl.firstChild) bucketsEl.removeChild(bucketsEl.firstChild);
      for (const [lbl, val] of [
        ["2xx", buckets.status_2xx || 0],
        ["3xx", buckets.status_3xx || 0],
        ["4xx", buckets.status_4xx || 0],
        ["5xx", buckets.status_5xx || 0]
      ]) {
        const s = document.createElement("span");
        s.textContent = lbl + ": " + val;
        bucketsEl.appendChild(s);
      }
    }
    renderStatusBar(buckets);
    renderSparkline(req.rps || 0);

    const waf = stats.waf || {};
    $("kpi-waf-mode").textContent = String(waf.mode || "off");
    $("kpi-waf-blocked").textContent = String(waf.blocked_total || 0);
    $("kpi-waf-challenged").textContent = String(waf.challenged_total || 0);
    $("kpi-waf-rl").textContent = String(waf.rate_limited_total || 0);
    $("kpi-waf-bans").textContent = String(waf.active_bans || 0);

    const zones = stats.cache_zones || [];
    $("kpi-cache-zones").textContent = String(zones.length);
    renderUpstreams(stats.upstreams || []);
    renderCacheZones(zones);
    renderCerts(stats.certs || []);
  }

  async function refreshAll() {
    try {
      const [stats, bansResp] = await Promise.all([
        apiFetch("/v1/stats"),
        apiFetch("/v1/waf/bans")
      ]);
      renderStats(stats);
      renderBans((bansResp && bansResp.bans) || []);
      return true;
    } catch (err) {
      if (err && err.status === 401) {
        openAuthModal("Bearer token required to query /v1/stats");
      } else {
        showToast("Refresh failed: " + (err.message || err), true);
      }
      return false;
    }
  }

  async function patchUpstreamServer(upstreamName, addr, patch) {
    try {
      const url = "/v1/upstreams/" + encodeURIComponent(upstreamName) + "/servers?addr=" + encodeURIComponent(addr);
      const ack = await apiFetch(url, {
        method: "PATCH",
        headers: { "If-Match": "\"" + currentEpoch + "\"" },
        body: JSON.stringify(patch)
      });
      showToast(ack.message || "Upstream server updated", false);
      await refreshAll();
    } catch (err) {
      showToast("Upstream update failed: " + (err.message || err), true);
    }
  }

  async function deleteWafBan(cidr) {
    try {
      const url = "/v1/waf/bans?cidr=" + encodeURIComponent(cidr);
      const ack = await apiFetch(url, {
        method: "DELETE",
        headers: { "If-Match": "\"" + currentEpoch + "\"" }
      });
      showToast(ack.message || "Unbanned " + cidr, false);
      await refreshAll();
    } catch (err) {
      showToast("Unban failed: " + (err.message || err), true);
    }
  }

  function resetPollTimer() {
    if (pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
    const sel = $("refresh-interval");
    const ms = sel ? parseInt(sel.value, 10) : 2000;
    if (ms > 0) {
      pollTimer = window.setInterval(refreshAll, ms);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    updateAuthButtons();

    $("btn-refresh").addEventListener("click", refreshAll);
    $("btn-auth").addEventListener("click", () => openAuthModal(""));
    $("btn-signout").addEventListener("click", () => {
      setToken("");
      openAuthModal("Signed out. Enter Bearer token to reconnect.");
    });
    $("refresh-interval").addEventListener("change", resetPollTimer);
    $("auth-cancel").addEventListener("click", closeAuthModal);

    $("auth-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const candidate = ($("auth-token-input").value || "").trim();
      if (!candidate) return;
      setToken(candidate);
      const ok = await refreshAll();
      if (ok) {
        $("auth-token-input").value = "";
        closeAuthModal();
        showToast("Authenticated with Admin API", false);
      } else {
        setToken("");
        $("auth-error").textContent = "Invalid or unauthorized Bearer token";
      }
    });

    $("ban-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const cidr = ($("ban-cidr").value || "").trim();
      const ttlRaw = ($("ban-ttl").value || "").trim();
      const reason = ($("ban-reason").value || "").trim() || "manual-sre-ban";
      const body = { cidr, reason };
      if (ttlRaw) {
        const ttl = parseInt(ttlRaw, 10);
        if (!ttl || ttl < 1) {
          showToast("TTL must be >= 1 second", true);
          return;
        }
        body.ttl_seconds = ttl;
      }
      try {
        const ack = await apiFetch("/v1/waf/bans", {
          method: "POST",
          headers: { "If-Match": "\"" + currentEpoch + "\"" },
          body: JSON.stringify(body)
        });
        $("ban-cidr").value = "";
        $("ban-ttl").value = "";
        showToast(ack.message || "Ban added", false);
        await refreshAll();
      } catch (err) {
        showToast("Ban failed: " + (err.message || err), true);
      }
    });

    $("purge-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const zone = $("purge-zone").value;
      const key = ($("purge-key").value || "").trim();
      const prefix = ($("purge-prefix").value || "").trim();
      if (!zone) {
        showToast("No cache zone selected", true);
        return;
      }
      if (!key && !prefix) {
        showToast("Provide either an exact cache key or prefix", true);
        return;
      }
      const payload = { zone };
      if (key) payload.key = key;
      if (prefix) payload.prefix = prefix;
      try {
        const resp = await apiFetch("/v1/cache/purge", {
          method: "POST",
          body: JSON.stringify(payload)
        });
        $("purge-key").value = "";
        $("purge-prefix").value = "";
        showToast("Purged " + (resp.purged_entries || 0) + " entries from " + resp.zone, false);
        await refreshAll();
      } catch (err) {
        showToast("Cache purge failed: " + (err.message || err), true);
      }
    });

    refreshAll();
    resetPollTimer();
  });
})();
"####;
