-- =============================================================================
-- wrk2 / wrk Lua workload script — Scenario 3 (B4): Mixed Clean + Attack Traffic
-- 90% clean API requests + 10% OWASP CRS attack payloads (SQLi, XSS, LFI, RCE)
-- =============================================================================

local counter = 0

local attacks = {
    -- SQLi (942xxx)
    { path = "/api/items?id=1%27%20OR%201=1--", headers = {} },
    { path = "/api/search?q=UNION%20SELECT%20username,password%20FROM%20users", headers = {} },
    -- XSS (941xxx)
    { path = "/api/comment?body=%3Cscript%3Ealert(1)%3C/script%3E", headers = {} },
    { path = "/api/profile?bio=%3Cimg%20src=x%20onerror=alert(1)%3E", headers = {} },
    -- LFI / Path Traversal (930xxx)
    { path = "/api/files?path=../../../../etc/passwd", headers = {} },
    -- RCE / Command Injection (932xxx)
    { path = "/api/ping?host=127.0.0.1;cat%20/etc/passwd", headers = {} },
    -- Scanner User-Agent (913xxx)
    { path = "/api/items?id=42", headers = { ["User-Agent"] = "sqlmap/1.7.2#stable" } },
}

request = function()
    counter = counter + 1
    if (counter % 10) == 0 then
        local idx = ((counter / 10) % #attacks) + 1
        local atk = attacks[idx]
        return wrk.format("GET", atk.path, atk.headers)
    end
    local clean_path = "/api/items?id=" .. tostring(counter)
    return wrk.format("GET", clean_path)
end
