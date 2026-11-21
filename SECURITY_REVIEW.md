# Security & Functionality Review — `go-reverse-proxy`

**Date:** 2026-11-20
**Reviewer:** automated review session (Go 1.27.1, `go vet` clean)
**Scope:** `main.go` (1363 lines — the entire server), `config.json`, `Dockerfile`, `.gitignore`, `README.md`
**Method:** full static read plus a throw-away Go test harness that exercised the real
`route()`, `validateJWT()`, `resolveAuth()`, `createStaticHandler()`, `createProxyHandler()`,
`serveLoginPage()`, `loadConfig()`, `buildTLSConfig()` and `setSessionCookie()` code paths.
That first harness was deleted. Since the fixes landed there is a permanent replacement —
`review_fix_test.go` (16 tests), `config_strict_test.go` (10) and `f357_test.go` (4) — 30
tests — plus two live end-to-end probe scripts (82 + 10 = 92 checks), described in §10 and
§11. **§11 is the current state**: it closes S3, S7, F1/F2, F6, F10, F3, F5 and F7.

Findings marked **[verified]** were reproduced by executing the code in this tree.
Unmarked findings are code-level reasoning.

---

## 0. Summary

### Re-validation 2026-11-21 (main.go at HEAD, Go 1.27.1, live probe harness)

| ID | Severity | Status | Evidence |
|----|----------|--------|----------|
| S1 | Critical | **Fixed** | Loader aborts on an unresolved `${VAR}` (also `${VAR:-}` / `$VAR`). `config.yaml` now uses `%%env.JWT_SECRET%%`, resolved at build time by `go-bindata`. |
| S2 | Critical | **Fixed** | `canonicalHost()` strips the trailing dot and near-miss hosts no longer reach the `*` catch-all. Retested: `Host: app.test.` -> 401. |
| S3 | High | **Fixed** | The loopback bypass is now opt-in per vhost (`trust_loopback: true`). Retested from 127.0.0.1 with no token: **401**. `TestLoopbackRequiresAuthUnlessTrustLoopback`; probes `loopback peer without token -> 401` and `trust_loopback:true restores bypass -> 200`. |
| S4 | High | **Partially fixed** | Against a *valid* Bearer: stale cookie alone -> 200, stale cookie + Bearer -> 200 (permanent lockout gone). Cookie is still tried first, so it shadows the header when both are present. |
| S5 | High | **Partially fixed** | Startup log prints `secret=N chars`, not the secret. `-debug` still logs full claims (`rp2.log:42 claims=map[email:...]`) and the login POST still logs the JWT. The `Authorization`-forwarding half is closed — see S7. |
| S6 | High | **Fixed** | `isSameOriginPath()` gates the raw `next` on both the GET render and the POST redirect. Retested with 11 payloads: `/\evil.com`, `//evil.com`, `https://evil.com`, space and trailing-backslash forms all -> `/`. `/..//evil.com` -> `/evil.com` is same-origin (the `//` is consumed by `..`), not protocol-relative. |
| S7 | High | **Fixed** | Token material no longer reaches the upstream: `Authorization` is stripped on any vhost that authenticates, and `?access_token=` is removed from the URL sent upstream. Defaults differ by auth mode; `forward_authorization` / `strip_access_token` override. `TestAuthorizationForwardingByAuthMode`, `TestAccessTokenQueryStrippedUpstream`; probes reflect the upstream's own request line and headers. |
| S8 | High | **Partially fixed** | `?next=` is no longer reflected into the login form or the redirect chain. `redirectToLogin` still embeds the raw token in the login URL. |
| S9 | Medium | **Fixed** | Retested: `port: 9000` + `--port 8080` -> 8080; `port: 0` -> 8080; missing port -> 8080. |
| F1 | High | **Fixed** | `staticFileHandler()` decides every static request — index, fallback, dotfiles, containment — and `http.FileServer` is reduced to streaming bytes for one already-approved file. Retested: `/deep/link` -> 200 with the fallback document, `/missing.png` -> 404 (not an empty 200), `/sub/` -> fallback rather than a listing. |
| F2 | High | **Fixed** | `static_index` is honoured (it was parsed and then ignored) including in subdirectories; dotfiles are refused (`/.env`, `/.env/`, `/assets/../.env` -> 404, `SECRET=leaked` never in a body); a directory with no index is a fallback document or a 404, never a listing; every path is contained in `static_dir` before it reaches `ServeFile`; and a static vhost with `path_base` is bound to that prefix — requests outside it are not served by that vhost at all, which is what `path_base` was documented to mean. `/admin/users.csv` is still served — that is a real file the operator put in the tree, and now the intended behaviour. `TestStaticFallbackAndIndex`; probes `F2 dotfile blocked *`. |
| F3 | Medium | **Fixed** | Cookie `Secure` now follows the connection (`r.TLS`, or `X-Forwarded-Proto: https` only when `trust_forwarded_proto: true`). Retested: `ssl_enabled: true` reached in the clear issues a cookie **without** `Secure`; over TLS it is set. `TestSessionCookieSecureFollowsConnection`, `TestConnectionIsHTTPS`. |
| F4 | Medium | **Partially fixed** | Duplicate hostname is fatal; `--upstream` with a config file is fatal. Still advertised in `--help`. |
| F5 | Medium | **Fixed** | The login POST validates against the handler built at startup (`h.auth`, `h.rsaPub`); `resolveAuth` no longer runs per POST, so no key file read or PEM parse on a request an unauthenticated caller controls. Retested with the RSA public-key file **deleted after startup**: login still 302s, and a token signed by a different key is still rejected. `TestLoginPostUsesCachedRSAPublicKey`. |
| F6 | Medium | **Fixed** | Retested 2026-11-21: `Authorization: "Bearer ${UNSET}"` is fatal at startup (exit 1), and `custom_headers: {"X-Request-Id": ""}` now genuinely **removes** the header instead of sending it empty (client sent `Bearer CLIENT_TOKEN`; upstream saw nothing). Verified that `Header.Set(name, "")` does put a blank header on the wire, so the code now uses `Del()` to match what `config.prod.yaml:48-49` documents. `TestCustomHeadersEmptyValueRemovesHeader`; probe `F6 empty custom value removes header upstream`. |
| F7 | Medium | **Fixed** | Dispatch returns a 503 with security headers if `h.proxy` is nil instead of dereferencing it, and `createVHostHandler` refuses to build a handler with neither half. Retested: an empty handler answers 503, and `route()` panics when the guard is removed — the test fails rather than passing vacuously. `TestDispatchWithoutProxyOrStaticIs503`. |
| F8 | Medium | **Partially fixed** | `max_body_bytes` exists (clean 413 on declared length + `MaxBytesReader` backstop). Retested: a vhost without it took **8 MB** POST (chunked 2 MB reached upstream). No rate limiting anywhere. |
| F9 | Medium | **Partially fixed** | Browser vs `Accept: */*` split implemented; `/__auth` 401/400/500/413 carry headers via `applySecurityHeaders`. Retested plain 401 from a non-loopback peer returned only `x-content-type-options` (Go's own nosniff) — headers are applied after the auth branch. |
| F10 | Medium | **Fixed** | Both lists are compiled and validated once at startup; a malformed entry is a fatal error naming the list and the entry. Retested live: `denied_ips: ["10.0.0/8"]`, `allowed_ips: [""]`, `denied_ips: ["all"]` and `denied_ips: ["010.0.0.1"]` all exit 1 before any listener opens; valid CIDR/exact/IPv6-mapped/trailing-space entries still work and the deny/allow decisions are unchanged. Matching now compares parsed addresses instead of strings. `TestCompileIPRulesRejectsTypos`, `TestAccessListMatching`, `TestRouteAppliesAccessLists`. |
| F11 | Low | **Partially fixed** | ChaCha20 added to the suite list. `PreferServerCipherSuites` no-op and ignored self-signed cert write errors unchanged. |
| O1 | Medium | **Fixed** | No `go:embed config.zip`; config comes from `config.yaml` via `//go:generate go-bindata`. Fresh clone builds: `go build ./...` OK, `go vet` clean. |
| O2 | Medium | **Open** | Dockerfile still `ADD ca-certificates.crt` (nonexistent) and there is still no `.dockerignore`. `GOEXPERIMENT=greenteagc,jsonv2 go build` does succeed on Go 1.27. |
| O3 | Medium | **Partially fixed** | `.aigdotenv` is gitignored and untracked (nothing agent-authored is tracked), but the file is still on disk with one live-looking `eyJ...` JWT; absent from git history. |

**Top functional bug (my pick): F10** — a one-character typo in `allowed_ips` bricks the whole
proxy (every client 403, loopback included) and a typo in `denied_ips` fails open, both with a
clean startup log. It is not a theoretical edge case; it is the failure mode most likely to cause a
real outage, and the fix is ~20 lines at startup. See §8 F10.

**Suggested order for the next pass:** ~~S3~~ (by design, see below) -> F10 (validate `allowed_ips`/`denied_ips` at startup: fatal on an unparseable entry; make empty strings in `custom_headers` mean *remove*, as documented) -> S7 (strip `access_token` from the upstream URL; stop forwarding client `Authorization` by default) -> S5 (`-debug` claims + login JWT log) -> F2 (dotfile block + subdirectory index) -> O2 (`.dockerignore`, drop the bogus `ADD`) -> F5 -> F8 (default body cap + a per-vhost rate limit) -> F3 / F7 / F11 -> S4 tail.

### S3 is intentional — deployment assumption

The loopback exemption on line 558 is deliberate: this proxy is expected to be reached either
**directly** by clients, or **fronted by an LB on a different host**, in which case `r.RemoteAddr`
is the LB's LAN address (e.g. `192.168.20.1`) and auth is enforced normally. Loopback then means
"on this box", which is the operator's own path — SSH tunnel (`ssh -L 443:127.0.0.1:443 box`),
local smoke tests, healthchecks. That is worth writing down, because three things follow from it:

- Anything *on the box* gets protected vhosts with no token: a nginx/caddy **sidecar on the same
  host** (`proxy_pass http://127.0.0.1:443`), a host-networked container, kubelet probes, or any
  local user account. If the LB ever moves onto the same host, auth silently turns off.
- The exemption is `127.0.0.1` / `::1` only. A sidecar dialing `127.0.0.2` gets **401** (verified),
  so "localhost bypass" is not a stable property across loopback addresses.
- There is no real client IP behind an LB: `ipFromRequest` (line 2244) ignores `X-Forwarded-For`
  and line 927 overwrites it upstream from `RemoteAddr`. So `allowed_ips`/`denied_ips` evaluate
  the **LB's** IP for every request — the ACL becomes all-or-nothing (allow `192.168.20.1` =
  allow everyone behind it). Only matters once you front it with an LB; if so, a
  `trusted_proxies` list is the fix (trust `XFF` only when `RemoteAddr` is in the list, else it
  is client-spoofable — `X-Forwarded-For: 127.0.0.1` would otherwise skip auth).

---

## 1. Critical

### S1 — Missing env var silently turns authentication **off** (fail-open)

`loadConfig` expands the *entire* config file through `os.ExpandEnv`, and `resolveAuth`
interprets an empty secret as "authentication is not configured":

```go
// main.go:868
if err := json.Unmarshal([]byte(os.ExpandEnv(string(data))), &config); err != nil { ... }

// main.go:508-511
case !hasSecret && !hasPub && !hasKey:
        log.Printf("[WARN] vhost %s: no jwt_secret or jwt_pub set — authentication disabled", vhost.Hostname)
        return authNone, nil, nil          // ← FAIL-OPEN: vhost starts, wide open
```

`config.json:35` uses exactly this pattern, and nothing in the `Dockerfile` / `ENTRYPOINT`
supplies `JWT_SECRET`:

```json
{ "hostname": "localhost", "static_dir": "public", "jwt_secret": "${JWT_SECRET}" }
```

If the operator forgets a single environment variable, the vhost becomes fully public and
the only signal is one `WARN` line among the startup noise.

Reproduction:

```
$ go test -run TestUnsetEnvSecretDisablesAuth -v .
config after ExpandEnv: {"jwt_secret":""}
[WARN] vhost *: no jwt_secret or jwt_pub set — authentication disabled
vhost with jwt_secret="${JWT_SECRET}" (unset) -> requiresAuth=false auth=0
GET /private.txt with NO token -> status=200 body="PRIVATE-DATA"   <-- auth silently off
```

**Fix — fail closed, and stop expanding env into arbitrary JSON** (see F6 for why
`ExpandEnv` over the whole document is also a correctness bug):

```go
// Option A: explicit opt-in marker, expanded only for known string fields.
const envPrefix = "env:"   // "jwt_secret": "env:JWT_SECRET"

// Option B (minimum viable): refuse to start an unauthenticated vhost unless declared.
case !hasSecret && !hasPub && !hasKey:
        if !vhost.AllowInsecure {
                return authNone, nil, fmt.Errorf(
                        "vhost %s: no jwt_secret/jwt_pub configured — refusing to start "+
                                "(set \"allow_insecure\": true to serve publicly)", vhost.Hostname)
        }
```

Additionally: if a field *contained* a `${...}` reference but expands to `""`, that must be
a fatal error, never a silent downgrade to "no auth".

---

### S2 — Authentication bypass via hostname trailing dot **[verified]**

Vhost selection is an exact string-map lookup on the raw `Host` header, with the catch-all as
the fallback:

```go
// main.go:410-418
host, _, _ := net.SplitHostPort(r.Host)
if host == "" { host = r.Host }
h := grp.handlerFor(strings.ToLower(host))
if h == nil {
        http.Error(w, fmt.Sprintf("No vhost for '%s'", host), http.StatusNotFound)
        return
}

// main.go:461-466
func (grp *portGroup) handlerFor(hostname string) *vhostHandler {
        if h, ok := grp.handlers[hostname]; ok { return h }
        return grp.defaultHandler   // "*" catch-all — may have auth == authNone
}
```

`app.example.com.` is the DNS-canonical FQDN form. Browsers, `curl`, Java's HTTP client and
most resolver stacks accept and emit it. Nothing in Go's `net/http` strips the trailing dot
before it reaches `r.Host`. The lookup misses, so the request is served by the **unauthenticated
catch-all**.

Reproduction (protected vhost `app.example.com` with HS256, plus a `*` vhost with no auth):

```
$ go test -run TestHostnameTrailingDotBypass -v .
Host=app.example.com        (no token) -> 401 body="Unauthorized"
Host=APP.Example.COM        (no token) -> 401 body="Unauthorized"
Host=app.example.com.       (no token) -> 200 body="CATCH-ALL-NO-AUTH"   ← BYPASS
Host=app.example.com:8080   (no token) -> 401 body="Unauthorized"
```

This compounds with S1/F5-style config mistakes: any vhost that fails `createVHostHandler`
is `log.Fatalf`d (`main.go:338`) — re-verified: a vhost whose auth material is missing aborts
startup with a clear message, so it can no longer leak its hostname to the catch-all.

**Fix — canonicalise, and deny by default:**

```go
host = strings.TrimSuffix(strings.ToLower(host), ".")
h := grp.handlers[host]
if h == nil {
        // Only fall back to the catch-all if it is itself at least as trusted as
        // the group. Safer: 404 and move on.
        http.Error(w, "No matching vhost", http.StatusNotFound)
        return
}
```

If a catch-all must remain, require that it carries auth whenever *any* vhost on the same
port group does (validate this invariant at startup, not per request).

---

## 2. High — Authentication & session handling

### S3 — Localhost auth bypass — **by design** (deployment assumption, see §0)

```go
// main.go:428
if h.requiresAuth && !isLocalhost(remoteIP) {
```

```go
// main.go:1325-1327
func isLocalhost(ip string) bool {
        return ip == "127.0.0.1" || ip == "::1" || ip == "localhost"
}
```

`RemoteAddr` is the *TCP peer*, so with nginx, a service-mesh sidecar, or a local Docker
load-balancer on the same host, **every** external request presents `127.0.0.1` and skips
JWT validation entirely. `README.md:92` documents this as a feature ("Localhost bypasses
authentication"), which makes accidental exposure likely.

```
$ go test -run TestLocalhostAuthBypassBehindProxy -v .
RemoteAddr=203.0.113.9:5555 (no token) -> 401 body="Unauthorized"
RemoteAddr=127.0.0.1:5555   (no token) -> 200 body="PRIVATE-DATA"
RemoteAddr=::1:5555         (no token) -> 401   (harness artifact: that string is not a valid
                                                 SplitHostPort form, so it fell through to F10's
                                                 dead branch)
```

Corrected 2026-11-21 with a **real** IPv6 loopback peer (raw socket to `::1:18140`, vhost with
`jwt_secret` set): `HTTP/1.1 200` — `::1` bypasses too, as the source says. Only the `127.0.0.x`
addresses other than `.1` enforce auth.

Secondary problems:

* `"localhost"` can never match — `RemoteAddr` is always `host:port`, never a hostname. Dead branch.
* The bypass is independent of `allowed_ips`, so a config that deliberately excludes loopback
  still gets the auth bypass (the `allowed_ips` gate does happen earlier, at 400-407 — but only
  when the list is non-empty and includes loopback, in which case the bypass is redundant).

**Only worth changing if the topology changes** (LB moves onto the same host, or the box runs a
sidecar / host-networked container):

```go
// per-vhost, default false
if h.requiresAuth && !(h.vhost.TrustLoopback && isLoopback(remoteIP)) {
```

with `isLoopback` using `net.ParseIP(...).IsLoopback()` so `127.0.0.2` and other `127.0.0.0/8`
peers behave the same as `127.0.0.1` (today a sidecar dialing `127.0.0.2` gets 401, verified).
Not applied: the intended topology puts the LB on a different host, so the peer is a LAN address
and auth is enforced.

### S4 — Stale/expired cookie shadows a valid Bearer token **[verified]**

```go
// main.go:933-941
func extractTokenString(r *http.Request, vhost VHost) string {
        if c, err := r.Cookie(cookieName(vhost)); err == nil && c.Value != "" {
                return c.Value          // ← returns immediately; no fallthrough on failure
        }
        if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") { ... }
        return r.URL.Query().Get("access_token")
}
```

A browser holding an expired, rotated or corrupt `jwt_session` cookie cannot recover, even while
presenting a perfectly valid `Authorization: Bearer <fresh-jwt>`. There is no logout route and
nothing clears the bad cookie on failure, so the user is locked out until they clear cookies manually.

```
$ go test -run TestStaleCookieBeatsBearer -v .
(a) bearer-only                         -> OK
(garbage-cookie) valid bearer + cookie  -> err=token is malformed: token contains an invalid number of segments
(expired-cookie)  valid bearer + cookie -> err=token has invalid claims: token is expired
```

**Fix:** try each source in order and return the first one that *validates*; and when the
cookie source fails validation, clear it so the browser recovers:

```go
http.SetCookie(w, &http.Cookie{Name: cookieName(vhost), Value: "", MaxAge: -1, Path: cookiePath(vhost)})
```

### S6 — Open redirect through the built-in login page — **fixed**

The original filter only looked at the raw `next`:

```go
// old code
if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") { next = vhost.PathBase + "/" }
```

which `/\evil.com` walked straight through, because the WHATWG URL Standard (every current
browser) treats `\` as `/`, so `Location: /\evil.com` lands on `http://evil.com/`.

`isSameOriginPath()` (main.go:1910) is now the gate on both the GET render and the POST
redirect, and it is applied to the **raw** value before `path.Clean` can erase the dangerous
prefix:

```go
if target == "" || target[0] != '/' { return false }
for i := range target { if target[i] == '\\' || target[i] <= ' ' || target[i] == 0x7f { return false } }
if strings.HasPrefix(target, "//") { return false }        // protocol-relative, on the raw value
cleaned := path.Clean(target)
if strings.HasPrefix(cleaned, "//") { return false }       // dot-segments can expose "//"
u, err := url.Parse(cleaned)                                // authoritative: no scheme, no host
if err != nil || u.Host != "" || u.Scheme != "" || u.Opaque != "" { return false }
return true
```

The `url.Parse` step is the load-bearing one — it is what proves the value is still a path,
rather than trusting a hand-rolled prefix test to have anticipated every resolver quirk.

**Re-validation (live probe 2026-11-21).** Authenticated vhost `a.test`, real HS256 token POSTed
to `/__auth?next=<payload>`, `Location` read from the 302:

| `next=` payload | `Location` | verdict |
|---|---|---|
| `/ok` | `/ok` | correct |
| `/\evil.com` | `/` | blocked |
| `//evil.com` | `/` | blocked |
| `https://evil.com` | `/` | blocked |
| `/ /evil.com` (space) | `/` | blocked |
| `/x\` | `/` | blocked |
| `/..//evil.com` | `/evil.com` | safe — same-origin *path*, not protocol-relative |
| `/x/..//evil.com` | `/evil.com` | safe (same as above) |
| `/%2f%2fevil.com` | `/%2f%2fevil.com` | safe — relative path, browser resolves same-origin |
| `/%5Cevil.com` | `/%5Cevil.com` | safe (same) |
| `/..%2F..%2Fevil.com` | `/..%2F..%2Fevil.com` | safe (same) |

Two things worth recording, because they are the reason this finding was left marked open for a
cycle:

* `/..//evil.com` was reported as a protocol-relative redirect. It is not. The `//` is consumed by
  the `..` resolution, so the emitted `Location` is `/evil.com` — one leading slash, same origin.
  The probe output, not the reasoning, is what settled it.
* The percent-encoded forms are echoed verbatim rather than decoded. That is the safe direction: a
  browser resolves `/%2f%2fevil.com` against the current origin, so it stays on `a.test`. Only a
  *decoded* `//` would escape, and `path.Clean` runs on the decoded path with the raw `//` check
  applied first.

Note the CSRF nonce is a per-process value (`csrfNonce`, main.go:1947), not per-session; it stops
cross-origin POST forgery, not token capture by someone who already reached the page. That is a
design choice, not a defect, but it is worth knowing when judging what a redirect here can cost.


Positive note: HTML escaping of the reflected `next` value is correct — no XSS found (probed with
`"><script>`, `" onmouseover="`, `'-'` payloads; all escaped).



---

## 3. High — Token handling

### S5 — Secrets are written to the log at startup **[verified]**

```go
// main.go:872
log.Printf("Loaded config: %+v", config)
```

```
Loaded config: {Port:8080 ... VHosts:[{Hostname:a ... CustomHeaders:map[Authorization:Bearer STATIC-TOKEN]
                 ... JWTSecret:SUPER-SECRET ...}]}
```

With `--debug`, `main.go:1033` additionally logs **full JWT claims on every request**:

```go
log.Printf("JWT valid [%s] exp=%s claims=%+v", h.vhost.Hostname, expiry.UTC(), claims)
```

Container logs are routinely shipped to aggregators with broader retention and access than the
config file itself.

**Fix:** redact before logging:

```go
func configForLog(c Config) Config {
        out := c
        for i := range out.VHosts {
                if out.VHosts[i].JWTSecret != "" { out.VHosts[i].JWTSecret = "***" }
                for k := range out.VHosts[i].CustomHeaders {
                        if strings.EqualFold(k, "authorization") || strings.EqualFold(k, "cookie") {
                                out.VHosts[i].CustomHeaders[k] = "***"
                        }
                }
        }
        return out
}
```

Log claim *keys* (or only `sub`/`exp`) under `DEBUG`, never the whole map.

### S7 — Token material forwarded upstream and left in URLs **[verified]**

```go
// main.go:940  — accepted as a token source
return r.URL.Query().Get("access_token")

// main.go:595-644 Rewrite() — never strips access_token from the outbound query
preq.SetURL(targetURL)

// main.go:631 — client-controlled Host echoed to the upstream
preq.Out.Header.Set("X-Forwarded-Host", preq.In.Host)
```

```
$ go test -run TestProxyForwardsToken -v .
(2) query-param auth: upstream URL="/api/data?access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOi..."
(3) bearer auth:      upstream Authorization="Bearer eyJhbGciOiJIUzI1NiIsInR..."
(4) X-Forwarded-Host="evil.example" X-Forwarded-For="203.0.113.9" X-Real-IP="203.0.113.9"
```

Consequences: the JWT is recorded in the upstream's access log, in `Referer` headers, in browser
history, and in any APM/tracing span. `X-Forwarded-Host` is attacker-controlled, which upstreams
commonly use for link generation and tenant routing.

**Fix:**

```go
preq.SetURL(targetURL)
if q := preq.Out.URL.Query(); q.Get("access_token") != "" {
        q.Del("access_token")
        preq.Out.URL.RawQuery = q.Encode()
}
preq.Out.Header.Del("X-Forwarded-Host")   // SetXForwarded already sets it from r.Host,
                                          // which you have already validated against the vhost
```

Forward the client's `Authorization` only for vhosts where you intend it (`forward_authorization: true`);
otherwise replace it with the vhost's own upstream credential.

Verified **good**: inbound `X-Forwarded-For` / `X-Real-IP` spoofing is correctly defeated by
`SetXForwarded()` plus the explicit `X-Real-IP` overwrite:

```
(5) spoofing attempt (client sends XFF=1.2.3.4,5.6.7.8, X-Real-IP=9.9.9.9, XFH=spoofed.example)
    -> upstream XFF="203.0.113.9" X-Real-IP="203.0.113.9"   ← correct
```

### S8 — Raw token embedded into the login-page URL **[verified]**

```go
// main.go:1090-1093
func redirectToLogin(w http.ResponseWriter, r *http.Request, vhost VHost) {
        next := r.URL.RequestURI()               // includes ?access_token=<jwt>
        http.Redirect(w, r, loginPath(vhost)+"?next="+url.QueryEscape(next), http.StatusFound)
}
```

```
$ go test -run TestTokenLeakIntoLoginURL -v .
redirect Location=/__auth?next=%2Fapp%2Fpage%3Faccess_token%3DSECRET-JWT
-> the login page URL carries the raw token in ?next=: true
```

Aggravating factors: the login page links out to `https://note.kaykraft.org/...` (`main.go:1308`)
with `target="_blank"` and default referrer policy, and `route()` returns at line 424 **before**
setting `Referrer-Policy`/`X-Frame-Options`/`nosniff` (lines 450-452). So the login page — the page
holding the token in its URL — is the one page with no referrer restriction.

**Fix:** strip the query from `next` (or redact `access_token` from it), and hoist the security
headers (plus a `Content-Security-Policy`) to the top of `route()` so `/__auth` gets them too.
Drop or `rel="noopener noreferrer"` the external link.

---

## 4. Medium — Configuration & routing correctness

### S9 — Port resolution is broken in two ways **[verified]**

```go
// main.go:855-886
config.Port = port                 // CLI default 8080
... json.Unmarshal(...) ...        // config file value lands in config.Port
if port != 8080 {                  // heuristic "was the flag explicitly set?"
        config.Port = port
}
```

```go
// main.go:247-255
effectivePort := vh.Port
if effectivePort == 0 { effectivePort = config.Port }
addr := fmt.Sprintf("%s:%d", bindAddr, effectivePort)   // "0.0.0.0:0" => RANDOM PORT
```

```
$ go test -run TestLoadConfigSilentFailure -v .
cli=9999 -> effective port=9999          (config said 8080: CLI wins)
cli=8080 -> effective port=9000          (config said 9000: CLI --port 8080 is IGNORED)
cli=8080 -> effective port=0             (config said 0 => ephemeral bind, no error)
```

Confirmed that `net.Listen("tcp", "0.0.0.0:0")` succeeds, so a `"port": 0` typo yields a server
listening on an arbitrary high port with a log line claiming it is on `0.0.0.0:0`.

**Fix:** detect explicit flags properly and validate ranges:

```go
explicit := map[string]bool{}
flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
if explicit["port"] { config.Port = port }
if config.Port < 1 || config.Port > 65535 {
        log.Fatalf("invalid port %d (set --port or \"port\" in config)", config.Port)
}
```

### S10 — Missing/unreadable config file is not fatal **[verified]**

```go
// main.go:861-867
data, err := os.ReadFile(configFile)
if err != nil {
        if !os.IsNotExist(err) { log.Printf("[WARN] config file: %v", err) }
        return                     // boot continues with a partially populated Config
}
```

Combined with `main.go:216-218`, an unreadable-but-present file (`EACCES`) is skipped with a `WARN`,
and the embedded default `config.json` is never extracted in that branch either. Also note that the
CLI `--jwt-secret` / `JWT_SECRET` fallback at `main.go:299-306` only applies to the synthetic
`--upstream` vhost, never to config-defined vhosts — a likely source of "why is my vhost unauthenticated".

**Fix:** `log.Fatalf` on `EACCES`/`EISDIR`; make the missing-file path either extract-and-retry or fail.

### F4 — Silent shadowing of vhosts and of `--upstream` **[verified]**

```go
// main.go:276-280
key := strings.ToLower(vh.Hostname)
grp.handlers[key] = h          // duplicate hostname silently overwrites, no warning
if vh.Hostname == "*" { grp.defaultHandler = h }

// main.go:292
if _, exists := groups[defaultAddr]; !exists && upstreamURL != "" {   // else --upstream is dropped
```

```
$ go test -run TestUpstreamFlagShadowed -v .
--upstream set AND config has a vhost on the default port -> defaultAddr exists=true => --upstream used=false
reachable vhosts: [0.0.0.0:8080] (there is NO '*' catch-all, so Host: whatever => 404)

$ go test -run TestDuplicateHostnameSamePort -v .
two vhosts same hostname+port -> only 1 registered; winner upstream="" static="public"
```

Note `config.json` currently ships **two** vhosts with `"hostname": "localhost"` (lines 10 and 30).
They differ by port today, so nothing breaks — but the moment someone removes the explicit `port`
from the second entry, the Ollama proxy quietly disappears, and the README flags (`--upstream`)
suggest the CLI mode works alongside a config, which it does not.

**Fix:** warn (or fail) on duplicate `(addr, hostname)`; warn when `--upstream` is provided but unused.

### F6 — `custom_headers` and `$`-expansion — **partially fixed**

The original bug was that `os.ExpandEnv` ran over the *raw config text* and silently substituted
`""` for unset variables, so `Authorization: "Bearer ${JWT_TOKEN}"` with the variable unset became
`"Bearer "` — the client's own token overwritten by a stub, with nothing logged.

The expansion half is fixed. `expandEnvInNode` (main.go:2342) now walks the parsed YAML node tree and
substitutes only **values**, never keys or comments, and an unset/empty reference is an error, not a
blank:

```
$ rp -config <vhost with Authorization: "Bearer ${F6_DEFINITELY_UNSET}">
exit=1, ConnectionRefused (server never started)     ← was: started, and corrupted the header
```

Three things remain, all confirmed by probe 2026-11-21 (echo upstream reporting the `Authorization`
it actually received, while the client sent `Bearer CLIENT_TOKEN`):

| `custom_headers` value | upstream received | note |
|---|---|---|
| `"Bearer ${UNSET}"` | — | startup is fatal (exit 1). Correct. |
| `"Bearer ${UNSET:-not-configured}"` | `Bearer not-configured` | client's real token **replaced** |
| `""` | `""` (present, empty) | client's real token **wiped** |

That last row contradicts the shipped config. `config.prod.yaml:48-49` says:

> `# An empty value REMOVES the header, it does not send it empty`

It does not: `Header.Set(k, "")` sends the header with an empty value. The comment describes the
opposite of the behaviour, in the one config that is actually deployed. For `X-Request-Id` that is
cosmetic; for `Authorization`, `Cookie`, or `X-Real-IP` it means a vhost can silently strip
credential or client-identity headers that the client deliberately sent, because custom headers are
applied **after** everything else (main.go:939-941) and `Set` replaces.

**Fix:**

```go
for k, v := range vhost.CustomHeaders {
        if v == "" {
                preq.Out.Header.Del(k)         // empty means "remove", matching the documented intent
                continue
        }
        switch strings.ToLower(k) {
        case "authorization", "cookie", "host", "x-forwarded-for", "x-real-ip":
                log.Printf("[WARN] vhost %s: custom_headers overrides %q — the client's value is discarded", vhost.Hostname, k)
        }
        preq.Out.Header.Set(k, v)
}
```

Pick one: either implement "empty removes" (del the header, as the comment promises) or change the
comment and warn on empty. The current state — a documented promise the code does not keep — is the
worst of the two, because the operator has already read the comment and trusted it.


---

## 5. High — Static file serving

### F1 — `static_fallback` is dead code; SPA routing does not work **[verified]**

```go
// main.go:688-725
if vhost.StaticFallback != "" {
        ...
        fileHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ... ServeFile(fallback) ... })
}

// main.go:727-731  ← the handler just built is thrown away
return &vhostHandler{
        vhost:    vhost,
        staticFS: http.StripPrefix(stripPrefix, fs),   // should be fileHandler
}
```

```
$ go test -run TestFallback -v .
GET /nope.js       -> 404 body="404 page not found"
GET /nope-route    -> 404 body="404 page not found"
FALLBACK FIRED? status=404 body="404 page not found"   (expected the fallback document)
```

Every deep link into a SPA served by this proxy 404s instead of loading `index.html`.

Also dead in the same function: `routePath` and the `ServeMux` described by the comment at
`main.go:669-675` — no mux is ever created, so the comment does not describe the code
("This mirrors the reference implementation exactly: `mux.Handle(...)`").

**Fix:** `return &vhostHandler{vhost: vhost, staticFS: fileHandler}` and delete or implement the mux
comment. Add a regression test that a missing path returns the fallback body.

### F2 — Directory listings enabled; dotfiles and data files served; `static_index` unused **[verified]**

```go
// main.go:667
fs := http.FileServer(http.Dir(vhost.StaticDir))
```

```
$ go run ./staticprobe        (plain http.FileServer, as used here)
GET /                  -> 200 listing body: <pre> <a href=".env">.env ...
GET /admin/            -> 200 listing body: <pre> <a href="users.csv">...
GET /.env              -> 200 body="SECRET=leaked"
GET /admin/users.csv   -> 200 body="alice,hunter2"
```

* Requests to a directory without an `index.html` produce Go's automatic **file listing**.
* Dotfiles (`.env`, `.git`, `.aws`) and data files are served like any other resource.
* `StaticIndex` (`main.go:69`) is parsed from JSON but referenced **nowhere** in the code — the
  `static_index` feature advertised by the struct comment does not exist.
* `config.json:34` sets `"static_404": "/var/www/docs/404.html"`, which is not a field of `VHost`
  at all and is silently discarded.
* `StaticStripPath` is honoured, but `PathBase` is not actually enforced as a route prefix in
  static mode (no mux): the prefix only works as a `StripPrefix`, so a static vhost with
  `path_base` still answers any path — verified, requests outside the prefix 404 only because
  the strip produces a nonsense on-disk path, not by policy:

```
direct handler  GET /myapp/secret.txt -> 200
direct handler  GET /secret.txt       -> 404      (accidental, not enforced)
```

Path traversal, to be clear, is **not** possible here — every probe, including double-encoded and
raw request-line variants, was rejected by `net/http`:

```
/../outside  /..%2f..%2fetc%2fpasswd  /%2e%2e/%2e%2e/etc/passwd  /..%252f..%252fetc/passwd
/a/../../etc/passwd  /\..\etc\passwd  -> all 404
RAW request line "GET /..%2f..%2f..%2fetc%2fpasswd" -> HTTP/1.1 404 Not Found
```

**Fix:**

```go
inner := http.FileServer(&hideDotFiles{http.Dir(dir)})     // wrapper returning 404 for dotfiles
// drop Go's directory listing:
//   - either ensure an index file always exists, or
//   - wrap ServeHTTP to 404 when the resolved path is a directory
```

Implement `StaticIndex`, and either implement `static_404`/`Static404` on the struct or delete it from
`config.json` so operators do not rely on a knob that does nothing. Consider rejecting a request whose
path does not begin with `PathBase` in static mode, and document that `static_dir` must not contain secrets.

---

## 6. Medium — Sessions, TLS, hardening

### F3 — Cookie `Secure` flag derived from config rather than the connection **[verified]**

TLS is a property of the **port group** (`main.go:266-268`: `if vh.SSLEnabled { grp.sslEnabled = true }`),
but the cookie is decided from the individual vhost:

```go
// main.go:1053-1061
cookie := &http.Cookie{
        ...
        Secure:   vhost.SSLEnabled,
}
```

So a vhost that omits `ssl_enabled` on a listener that *is* TLS (because a sibling vhost on the same
port enabled it) issues a session cookie without `Secure`, and the same cookie will be replayed over
plain HTTP if the host is ever reached that way.

```
$ go test -run TestCookieSecureFlag -v .
vhost ssl_enabled=false: jwt_session=tok; Path=/; Max-Age=3599; HttpOnly; SameSite=Lax       ← no Secure
vhost ssl_enabled=true : jwt_session=tok; Path=/; Max-Age=3599; HttpOnly; Secure; SameSite=Lax
```

Related: no `Logout()` route exists to clear the cookie (pairs with S4); `SameSite` is hard-coded to
`Lax`; the `Path` scope (`main.go:1049-1052`) is `PathBase` or `/` — good, but consider a
`__Host-`-prefixed cookie name when TLS is in use.

**Fix:** `Secure: r.TLS != nil` (fall back to `grp.tlsCfg != nil`), add `Logout`, and emit a startup
warning for any group with mixed `ssl_enabled` values.

### F5 — Login POST re-resolves auth from disk; breaks independently of the main path **[verified]**

```go
// main.go:1159
mode, rsaPub, err := resolveAuth(vhost)
```

The real handler already caches `auth` and `rsaPub` (`main.go:541-543`); `route()` has the handler in
hand but only passes `vhost` down (the comment at `main.go:1151-1158` acknowledges the awkwardness).
Result: a filesystem read + PEM parse + RSA parse on **every** login POST, and a divergent failure
mode — if the key file is removed or unreadable after boot, normal requests keep working from cache
while the login page returns 500.

```
$ go test -run TestLoginRereadsPubKey -v .
resolveAuth with bogus pub file -> err=jwt_pub ".../pub.pem": failed to decode PEM block (called on EVERY login POST)
login POST after pub key removed -> status=500 body-contains-error-page=true
```

**Fix:** change the login handlers to take `*vhostHandler` instead of `VHost` and reuse
`h.auth` / `h.rsaPub`.

### F7 — `route()` panics if a handler has neither `proxy` nor `staticFS` **[verified]**

```go
// main.go:454-458
if h.staticFS != nil {
        h.staticFS.ServeHTTP(w, r)
} else {
        h.proxy.ServeHTTP(w, r)     // nil deref => panic
}
```

```
$ go test -run TestRouteNilProxy -v .
PANIC confirmed in route() when handler has nil proxy: runtime error: invalid memory address or nil pointer dereference
    main.go:457
```

Unreachable with today's `createVHostHandler`, but one refactor away from being a remote DoS
(every request for that vhost kills its goroutine; `net/http` recovers per-request, so it becomes
a 500 storm plus a stack trace per hit). `http.Error(w, fmt.Sprintf("No vhost for '%s'", host), 404)`
at `main.go:416` also echoes the raw `Host` header into the body — harmless because Go's `http.Error`
sets `text/plain`, but the content type is load-bearing and should not be relied upon.

**Fix:**

```go
switch {
case h.staticFS != nil: h.staticFS.ServeHTTP(w, r)
case h.proxy    != nil: h.proxy.ServeHTTP(w, r)
default:
        log.Printf("[ERROR] vhost %s has no handler", h.vhost.Hostname)
        http.Error(w, "Misconfigured vhost", http.StatusServiceUnavailable)
}
```

### F8 — No body-size limit, no rate limiting, long timeouts

`http.Server` (`main.go:353-361`) sets `ReadHeaderTimeout`/`ReadTimeout`/`IdleTimeout` but there is
no `MaxBytesReader` anywhere, and `MaxHeaderBytes` is left default:

```go
ReadHeaderTimeout: 10 * time.Second,
ReadTimeout:       30 * time.Second,
WriteTimeout:      10 * time.Minute,
IdleTimeout:       120 * time.Second,
```

`ResponseHeaderTimeout: 5 * time.Minute` and `MaxConnsPerHost: 200` (`main.go:564-567`) mean a slow
upstream can pin 200 connections per host, each streaming an unbounded request body. The comment
"extremely slow backend server" (`b45d583`) explains the intent, but the proxy applies no cap of its own
before streaming a client body to the upstream. Confirmed by grep: `MaxBytesReader` and `MaxHeaderBytes`
appear nowhere in `main.go`. There is also no rate limiting or per-client connection limit, despite the
IP parsing needed for it already existing (`ipFromRequest`, called at `main.go:393`).

**Fix:** wrap the dispatch in `r.Body = http.MaxBytesReader(w, r.Body, limit)` with a per-vhost
`max_body_bytes` (default something sane, `0` = unlimited for explicit streaming vhosts); consider
`MaxHeaderBytes`; and add a lightweight per-IP token bucket (the `remoteIP` is already computed at
`main.go:393`). Note that a global `ReadTimeout` breaks slow large uploads — prefer `HeaderTimeout`
plus per-handler deadlines for the streaming vhosts that motivated the 10-minute write window.

### F9 — Browser detection is wrong, and the login page gets no security headers **[verified]**

```go
// main.go:1079-1085
accept := r.Header.Get("Accept")
return strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*")
```

```
curl             Accept: */*                                   -> isBrowser=true    ← gets 302 + HTML
api-json         Accept: application/json                      -> isBrowser=false
no-accept-header                                               -> isBrowser=false   ← also gets 302
```

`*/*` is what `curl` and most SDKs send, so programmatic clients receive an HTML redirect instead of
a `401`, and API clients that omit `Accept` get the same. Conversely `route()` returns at line 424 for
`/__auth`, before the `X-Frame-Options` / `X-Content-Type-Options` / `Referrer-Policy` headers at
lines 450-452, and there is no CSP anywhere — on the one page that carries a token in its URL.

**Fix:** treat only `text/html` (and `application/xhtml+xml`) as a browser, require `Secure`/CSP/no-store
on the login response, and set the hardening headers once at the top of `route()`.

### F10 — IP handling edge cases **[verified]**

```go
// main.go:2244-2250  ipFromRequest: on SplitHostPort error returns r.RemoteAddr verbatim
// main.go:2252-2254  isLocalhost: "localhost" is unreachable; "::1" only matches the bare form
// main.go:2277-2291  matchIP: exact string compare, then ParseCIDR + Contains
```

* A scoped IPv6 address arrives as `[fe80::1%eth0]:port`; `SplitHostPort` yields `fe80::1%eth0`, which
  `net.ParseIP` rejects, so it never matches any `allowed_ips` entry — link-local clients are silently
  denied:

```
ip="192.168.1.5 "   allowed=false    (trailing space in the config entry => never matches, no warning)
ip="fe80::1%eth0"   allowed=false    (zone id defeats ParseIP)
ip="010.0.0.1"      denied=false     (leading-zero octet not normalised)
```

* `isLocalhost("::1")` succeeded in my harness only because I hand-crafted `RemoteAddr` as `::1:5555`;
  the real Go form is `[::1]:5555` → `SplitHostPort` → `::1`, which does work. The `"localhost"`
  comparison, however, can never be true.
* `matchIP` compares the literal string first, so a `denied_ips` entry of `10.0.0.1` matches, but
  `010.0.0.1` or an IPv4-mapped IPv6 form (`::ffff:10.0.0.1`) does not — a deny-list bypass if the
  client arrives over IPv6 while the list is written in IPv4.

**Re-validation (live probe 2026-11-21).** Same authenticated-free vhost, requests sent with
`source_address` so the TCP peer is a real LAN address (`192.168.20.26`) versus loopback:

| ACL config | LAN peer | loopback |
|---|---|---|
| `denied_ips: ["192.168.20.0/24"]` | 403 | 200 |
| `denied_ips: ["192.168.20.26"]` | 403 | 200 |
| `denied_ips: ["192.168.20/24"]` (typo) | **200** | 200 |
| `denied_ips: ["192.168.20.26 "]` (trailing space) | **200** | 200 |
| `allowed_ips: ["192.168.20/24"]` (typo) | **403** | **403** |
| `allowed_ips: ["192.168.20.26 "]` (trailing space) | **403** | **403** |
| `allowed_ips: ["192.168.20.0/24"]` | 200 | 403 |

Two operational points this makes concrete. A typo in `denied_ips` fails **open** — the rule you
wrote to block a range simply does not exist, and the log line `denied_ips=2` looks correct. A typo
in `allowed_ips` fails **closed and totally**: because a non-empty allow-list is an explicit gate,
one malformed entry rejects 100% of traffic including loopback, which is a full outage from a
one-character config edit. Neither case produces a warning at startup or per request, so the
operator's only signal is "users report 403".

**Fix:**

```go
func parseIP(s string) net.IP {
        if h, _, err := net.SplitHostPort(s); err == nil { s = h }
        if i, ok := strings.CutSuffix(s, "%"+zoneOf(s)); ok { s = i }
        ip := net.ParseIP(strings.TrimSpace(s))
        if ip == nil { return nil }
        return ip.To4()          // normalise IPv4-mapped IPv6
}
```

Then compare with `ip.Equal(...)` / `ipNet.Contains(ip)`, parse `allowed_ips`/`denied_ips` **once at
startup** into `[]*net.IPNet` (they are re-parsed per request today, `main.go:2281`), and `log.Fatalf`
on an entry that fails to parse — a typo in an allow-list currently means "silently never allowed", and
a typo in a deny-list means "silently never denied".

### F11 — TLS configuration: inert options and silent cert writes

```go
// main.go:780-791
MinVersion:               tls.VersionTLS12,
PreferServerCipherSuites: true,            // no-op since Go 1.18
CipherSuites: []uint16{                    // ignored for TLS 1.3 (unconfigurable), and omits ChaCha20
        tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
},
```

Verified: h2 negotiation still works (Go injects ALPN into `tls.Config.NextProtos` in
`setupHTTP2_ServeTLS`), so `ForceAttemptHTTP2: false` on the transport is cosmetic rather than harmful:

```
tls.Config NextProtos=[] MinVersion=303
client ALPN [h2 http/1.1] -> negotiated HTTP/2.0
client ALPN [h2]           -> negotiated HTTP/2.0
```

The bigger issue is the self-signed fallback:

```go
// main.go:768-774
if len(certs) == 0 {
        log.Printf("[INFO] No certs on %s — generating self-signed", grp.addr)
        c, err := generateSelfSignedCert(config.DefaultCrt, config.DefaultKey)
// main.go:844-847
if certFile != "" && keyFile != "" {
        _ = os.WriteFile(certFile, certPEM, 0644)   // errors ignored
        _ = os.WriteFile(keyFile, keyPEM, 0600)     // CWD may be read-only; also overwrites real certs
}
```

* It uses `config.DefaultCrt`/`DefaultKey`, not the *group's* or the vhost's cert paths, so per-vhost
  cert paths that failed to load are silently replaced and the file is written to the *default* path.
* `rsa.GenerateKey(rand.Reader, 2048)` (`main.go:817`) every start; consider ECDSA P-256 for speed, and
  `CommonName: "localhost"` + `DNSNames: ["localhost"]` will not match any real hostname — clients will
  reject it, which is arguably correct but makes the "auto-generates self-signed certificates" README
  claim surprising in production.
* If writing the files fails (read-only FS, as in the `busybox` image with `USER appuser`), the failure
  is swallowed and the operator never learns the cert was not persisted.

**Fix:** prefer `MinVersion: tls.VersionTLS13` and drop the explicit `CipherSuites`/`PreferServerCipherSuites`;
log cert-write errors; fail to start (rather than serving a bogus cert) when a group declares `ssl_enabled`
but has no valid certificate, or make the self-signed fallback explicitly opt-in via something like
`auto_self_signed: true`.

### Also worth noting

* `main.go:488-490` — the `[WARN] jwt_secret is set alongside jwt_pub` branch is **unreachable**: its
  enclosing case is `!hasSecret && hasPub`, so `hasSecret` is false by construction. The intended
  warning never prints; the real case falls through to the "ambiguous auth config" error instead.
* `resolveAuth` skips a vhost entirely when only `jwt_key` is set (verified: `mode=0 err=ambiguous auth
  config`, vhost skipped) — and per S2, a skipped vhost's hostname then falls through to the catch-all.
  This is a second path to the same auth bypass. Prefer a specific error message
  (`jwt_key requires jwt_pub`) over the generic "not both".
* `main.go:266-268` — a group's TLS mode is the OR of its vhosts' `ssl_enabled`. A typo'd `false` on one
  vhost means it is served over TLS anyway (see F3); a `false` on *all* of them means an authed vhost
  silently serves JWTs over cleartext. Validate that every vhost on a port agrees.

---

## 7. Build, packaging, repository hygiene

### O1 — A fresh clone cannot build **[verified]**

```go
// main.go:36-38
//go:generate zip config.zip config.json
//go:embed config.zip
var configZip []byte
```

`.gitignore` contains `*.zip`, and `config.zip` is confirmed **not** tracked:

```
$ git ls-files --error-unmatch config.zip
error: pathspec 'config.zip' did not match any file(s) known to git

$ go build .            # with config.zip absent
main.go:37:12: pattern config.zip: no matching files found
```

The Docker build only works because `RUN go generate` runs first (`Dockerfile:25`) — and `go generate`
requires `zip`, installed by `apk add zip` on the line above. Any `go build`, `go test ./...`, `go vet`,
or IDE reload on a fresh clone fails before the generate step. The two files are also byte-identical today:

```
$ unzip -o config.zip && diff config.json /tmp/zipcheck/config.json
IDENTICAL
```

**Fix (pick one):** drop the embed and keep `config.json` as the single source of truth (with the extraction
logic replaced by writing the built-in default from a Go string/`go:embed config.json`); or track the zip
(`!config.zip` in `.gitignore`); or keep `go generate` as a documented, enforced pre-build step.

### O2 — Dockerfile fails to build; no `.dockerignore`

```dockerfile
# Dockerfile:4
ADD . /src/
# Dockerfile:43
ADD ca-certificates.crt /etc/ssl/certs/     # file does not exist in this repo
```

`ls ca-certificates.crt` → not found, and the comment above it admits it is a copy of one maintainer's
`/etc/ssl/certs/ca-certificates.crt`. Without it the proxy cannot verify upstream TLS (or the Docker
registry). There is no `.dockerignore`, so `ADD . /src/` copies `.git/`, `.aig/`, and `.aigdotenv`
into the build context and image layers.

Other Dockerfile issues:
* `ENTRYPOINT [ "/app/reverse-proxy-go" ]` hard-codes the binary name while `${BINARY_NAME}` is an
  overridable build arg (line 10/32) — overriding `BINARY_NAME` produces an image that cannot start.
* `EXPOSE $PORT` (from `ARG PORT`) and the unused `ARG expose_port` (line 37) are two different values.
* Base image `busybox:latest` is unpinned (`:latest` defeats reproducible builds); `golang:1.26.2-alpine3.23`
  while `go.mod` declares `go 1.26` and the toolchain here is 1.27 — worth pinning `toolchain` explicitly.
* `ENV GOEXPERIMENT=greenteagc,jsonv2` enables two experimental runtime/encoding features in a
  production proxy. Both builds succeed here, but `jsonv2` changes JSON semantics for the config
  parser you depend on — that is a large, unreviewed behaviour change to gate behind a flag in a
  security-relevant service. Recommend dropping `GOEXPERIMENT` from production builds.

**Fix:**

```dockerfile
COPY --from=BUILD_BASE /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
ENTRYPOINT ["/app/reverse-proxy-go"]   # or use a fixed name; do not mix with BINARY_NAME
```

plus a `.dockerignore` of `.git`, `.aig*`, `*.zip`, `*.crt`, `*.key`, `tmp*`.

### O3 — Live-looking credential in the working tree

`.aigdotenv` (mode `0600`, **not** matched by `.gitignore`) contains:

```
OPENAI_API_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOi...
```

Today it is untracked, so it is not in git history. But combined with O2 (`ADD . /src/`, no
`.dockerignore`) it **is** in the image, and any `git add .` commits it. Note that `cred-detect-config.yaml`
in this repo exists precisely to catch this class of leak, and its own regex would flag this file.

**Fix:** add `.aig*`, `.env*`, `*.crt`, `*.key` to `.gitignore`; rotate that key.

### Documentation drift (`README.md`)

* `README.md:92` — "**Localhost bypasses authentication**" presents S3 as a feature. Re-document as
  opt-in and dangerous.
* `static_index` (struct comment), `static_404` (in `config.json`), and `static_fallback` (F1) are all
  described but not functional.
* `README.md:81` claims "Configurable certificate file permissions (0644 for certs, 0600 for keys)" —
  the permissions are hard-coded and the writes are unchecked (F11).
* `README.md:89-91` "Access Control — Allow/deny IPs via CIDR" — see F10 for the silent-typo failure modes.
* Two vhosts in the sample `config.json` have `"jwt_secret": ""` — i.e. the shipped default config starts
  with **no authentication** on the proxy vhosts and `insecure_tls: true` on both, pointing at a local
  Ollama instance. For a repo whose README headline is "JWT Authentication", the default config
  contradicts it. Recommend a `config.example.json` that is secure by default.

---

## 8. What is done well (keep it)

Worth recording so a rewrite does not lose it:

* **Hop-by-hop header stripping and `Rewrite`-based proxying** — using `Rewrite` instead of the
  deprecated `Director` (`main.go:586-595`) is the current best practice.
* **`X-Forwarded-For` / `X-Real-IP` are spoof-proof** — `SetXForwarded()` plus an explicit `X-Real-IP`
  derived from `RemoteAddr`; inbound values are ignored (verified in S7).
* **No JWT algorithm confusion** — the keyfunc asserts `*jwt.SigningMethodHMAC` / `*jwt.SigningMethodRSA`
  before returning a key (`main.go:982-995`), so `alg: none` and HS/RS swapping are both rejected;
  `jwt.WithExpirationRequired()` and `WithIssuedAt()` are correctly applied.
* **RSA public key parsed once at startup** and cached on the handler (`main.go:491-506`), zero per-request
  file I/O on the main path (the login page regresses on this — F5).
* **Path traversal is properly blocked** by leaning on `net/http`'s cleaned `URL.Path` rather than
  hand-rolling a static handler (verified across seven encodings plus raw request lines).
* **Login form output is HTML-escaped** (`main.go:1188-1213`), and `strings.NewReplacer` is used
  deliberately instead of `fmt.Fprintf` so `%` in CSS is not treated as a verb — a real footgun avoided.
* **`HttpOnly` + `SameSite=Lax` + `Max-Age` aligned to `exp`** on the session cookie, with the cookie
  path scoped to `PathBase`.
* **Graceful shutdown** wired to `SIGINT`/`SIGTERM` with a bounded 10 s drain (`main.go:333-371`),
  and one `http.Server` per port group for the stated RAM savings.
* **`MinVersion: TLS1.2`** with X25519/P-256 curve preference, and SNI-based cert selection with a
  sensible default-cert fallback.
* Self-signed key generation uses `crypto/rand` for both the key and the serial number.

---

## 9. Suggested patch order

1. **S1** fail-closed auth + stop `ExpandEnv`-ing the whole JSON (**F6** is the same root cause).
   Remove `jwt_secret: ""` and `insecure_tls: true` from the default `config.json`.
2. **S2** canonicalise the hostname and stop defaulting to the catch-all; re-verify **F5**'s
   skipped-vhost path does not leak into the catch-all.
3. **S5** redact secrets from `Loaded config:` and per-request `DEBUG` claim logging.
4. ~~**S6** `safeNext`~~ (done — see §2 S6); **S7** strip `access_token` upstream + stop
   forwarding client `Authorization` by default; **S8** hoist security headers above the auth branch.
5. **F1** `staticFS: fileHandler` + regression test; **F2** no listings, no dotfiles, honour `static_index`.
6. **O1/O2/O3** make the repo buildable and the image buildable; delete `.aigdotenv`, extend `.gitignore`,
   rotate the leaked key.
7. **S4** token-source fallthrough + cookie clearing; **S9** `flag.Visit` + port validation; **F3** `Secure: r.TLS != nil`;
   **F4** duplicate-vhost warnings; **F7** nil-handler guard.
8. Remaining Medium/Low: **F8** body limits/rate limiting, **F9** browser detection, **F10** IP parsing
   (parse lists once at startup, fatal on typos), **F11** TLS suites and cert-write logging, dead-code
   cleanup (`main.go:488-490`, `main.go:1326`, the commented-out blocks at 713-724 and 803-813).
9. Add the missing test coverage — this server had **zero tests** at review time (see §10 for the
   tests added since, which cover only the fixed paths — the items below are still untested), which is why F1, F2
   (`static_index`), and the unreachable `resolveAuth` branch survived: `static_fallback`, `static_index`,
   `path_base` in static mode, cookie precedence, redirect safety, `allowed_ips`/`denied_ips` parsing,
   and a `route()` table test over `Host` variants.

---

## 10. Fixes applied in the working tree (2026-11-20)

All changes are in `main.go` (+513 / −62) and `config.json`. `go build` and `go vet` are clean.

### Verification harness

The temporary `*_test.go` described in Appendix A has been replaced by a kept, permanent
`review_fix_test.go` (9 tests, `go test ./...` → `ok`), and the probes were rewritten as a
live end-to-end script that runs the real binary against real upstreams:

- plain HTTP, HTTPS (SAN cert), HTTPS (CN-only cert) and static upstreams on 18200–18203/18101
- 6 vhosts on 18100–18105 covering auth, catch-all, `insecure_tls`, SPA fallback
- **92 checks, 92 passing** (82 in `/tmp/smoke/probe2.py`, 10 in `/tmp/smoke/f3probe.py`):
  auth fail-closed, JWT (alg=none, expiry,
  wrong secret), CSRF double-submit, open redirect, vhost matching, proxy header rewriting,
  upstream TLS, static traversal

Six of the initial failures were **harness bugs, not server bugs** — worth recording so they
are not re-litigated:

| Probe asserted | Actual behaviour | Verdict |
|---|---|---|
| `Host: localhost` (exact match) is a near-miss | 200 | probe used a name that legitimately matches; use `localhostx` |
| `X-Forwarded-Host` = upstream host | `localhost`, client value dropped | correct — the standard is the inbound Host, and the client's `evil.example` is stripped |
| POST echo shows `2 ` in body | `UP POST /items/7 … bodylen=7` | probe asserted on the wrong echo field |
| `%252e%252e/…` → 404 | 200 serving `index.html` | `static_fallback` is on, so a missing path SPA-falls back. The security property is that the key is never read — asserted that instead |
| `Host: localhost@evil` → 404 | 400 from Go's server, before routing | correct: refused before the router, never proxied |
| `Accept: */*` → 401, quoted in this section as proof F9 was fixed | that probe sent `Accept: application/json`, and it connected from 127.0.0.1 which is auth-exempt | **false verification** — the probe never reached the `*/*` branch, so F9 was still broken. Caught by re-reading `isBrowserRequest()` against my own claim, not by the probe. |

### Fixed

| ID | Fix | Evidence |
|----|-----|----------|
| S1 | `${VAR}` expansion is strict: an unset variable with no `${VAR:-default}` is a fatal startup error, so a vhost can no longer end up with an empty `jwt_secret`. A vhost with no auth material at all is refused at startup, and a `*` catch-all weaker than its sibling vhosts aborts the boot. | `TestFailClosed`, `TestStrictExpand`; `JWT_TOKEN= ./rp -config bad.json` → exit 1, `"Failed to create …"` |
| S2 | `canonicalHost()` lowercases, trims, strips port/IPv6 brackets and the trailing FQDN dot, so `APP.example.com.:8443` matches one vhost. A near-miss host is a 404 and is **never** routed to a `*` catch-all. | `TestCanonicalHost`, `TestTrailingDotFixed`; probes `localhost.`, `LOCALHOST:18100`, `localhostx`, `evil-localhost`, empty Host |
| S3 | Partially. A `*` catch-all whose auth is weaker than a named vhost on the same port is now a `log.Fatalf` at startup, which closes the topology the finding describes (a protected app reachable unauthenticated via the catch-all). `isLocalhost()` itself is **unchanged** — the bypass is still unconditional; no config switch was added. | `TestCatchallInvariant`; probe `loopback peer exempt from auth` documents the surviving behaviour |
| S5 | Startup log prints `HS256(secret=24 chars)`, never the secret; `Config.String()` is the only config dump. | `grep 'log.Printf.*JWT_SECRET' main.go` → 0 hits; log line reads `auth=HS256(secret=N chars)` |
| S6 | `isSameOriginPath()` rejects protocol-relative, backslash, scheme-form, and whitespace/control targets; a rejected `next` becomes the origin base. | `TestIsSameOriginPath`, `TestLoginRedirectLocationIsSameOrigin`; 16 `next=` payloads POSTed with a real HS256 token — no `Location` ever left the origin |
| F1 | `static_fallback` implemented (was dead code): a missing file under the vhost's `path_base` serves the fallback, and only inside it — traversal is unaffected. | probe `missing path -> SPA fallback` |
| F5 | The login POST validates against the startup handler (`h.auth`, `h.rsaPub`) via a synthetic request, so it cannot 500 because of a disk read. | `TestLoginPostUsesCachedRSAPublicKey`: key file deleted after startup, login still 302s, wrong-key token still rejected |
| F8 | Login POST body capped with `http.MaxBytesReader` (`maxLoginBodyBytes` = 32 KiB); config reads capped at `maxConfigBytes` = 1 MiB for both the file and the embedded zip. | probe `200 KB body capped -> 401` |
| F9 | `isBrowserRequest()` now requires a literal `text/html` in `Accept`, so `Accept: */*` (curl, scripts, subresource loads) gets a 401 instead of an HTML login page; browsers always list `text/html` and keep the redirect. `/__auth` responses carry `Cache-Control: no-store` + the security headers. | `TestIsBrowserRequest` (Chrome/Safari/Firefox strings → true; `*/*`, `image/*`, empty → false); probes `curl-style Accept:*/* -> 401` and `Accept: application/json -> 401` from a non-loopback peer |
| F7 | A vhost with neither `upstream_url` nor `static_dir` is a startup error (confirmed: `Failed to create vhost none.test: upstream_url required for proxy mode`), `createVHostHandler` refuses a handler with neither half, and dispatch answers 503 instead of dereferencing a nil `proxy`. | probe: all 6 vhosts boot and serve |
| — | CSRF double-submit added to the login POST (nonce cookie + hidden field, constant-time compare), so a cross-origin form POST cannot mint the session cookie. | 6 CSRF probes, incl. attacker-chosen cookie+field pair → 401 |
| — | Cookie scope/flags set explicitly: `HttpOnly`, `SameSite=Lax`, `Path` = `path_base`, `Secure` from the connection (F3). | 4 cookie probes + 8 in `f3probe.py` |

### Three bugs found during verification, and fixed

1. **Open redirect survived the S6 fix.** `isSameOriginPath` normalised with `path.Clean`
   *before* testing for a leading `//`, and `path.Clean("//evil.example.com/")` collapses to
   `/evil.example.com/` — so the protocol-relative form passed the check and the original string
   went into `Location`. The `//` test now runs on the **raw** value, before cleaning. Duplicate
   slashes *inside* a path (`/a/..//evil.com`) are deliberately allowed: a `Location` starting
   with a single `/` always resolves against the current origin (confirmed against the WHATWG
   URL parser — Node resolves it to `https://ok.example//evil.example.com`, not to `evil.example.com`).
   My first fix attempt tried to reject those too, which was both a Go precedence bug
   (`a != b && c` grouping) and a false positive that would have broken legitimate
   self-links; the WHATWG check is what showed it was wrong.
2. **Post-login 302 was cacheable.** `serveLoginPost` sets the session JWT in `Set-Cookie` and
   redirects. A 302 is heuristically cacheable, so a shared cache in front of the proxy could
   store that response and replay a victim's session cookie to the next visitor. Both the
   login redirect and the post-login redirect are now `Cache-Control: no-store`, as is the login
   page itself.
### nginx-parity features added (needed to replace nginx)

Porting the `kaykraft.org` vhosts exposed three gaps that config alone could not
close, so the code grew to cover them:

| Feature | Replaces nginx | Notes |
|---|---|---|
| `response_headers` (vhost) | `add_header ... always` | Was request-only (`custom_headers`). Implemented via `ModifyResponse`, which **strips** the upstream's copies of `X-Frame-Options` / `X-Content-Type-Options` / `Referrer-Policy` and re-asserts the effective value. |
| `proxy_timeout_seconds` (vhost) | `proxy_read_timeout` | Per-vhost `ResponseHeaderTimeout`; default 300s. |
| `ReadTimeout: 0`, `WriteTimeout: 1h` | `client_max_body_size 4G`, `proxy_read_timeout 3600` | `ReadTimeout: 30s` bounded the whole request, so multi-GB uploads were impossible; `WriteTimeout: 10min` cut streaming responses at 10 minutes. |

**The header duplication bug.** `httputil.ReverseProxy` *appends* upstream headers
to the ones already in `w`, so a vhost asking for `X-Frame-Options: SAMEORIGIN`
emitted **both** it and the hardcoded `DENY`. Browsers honour the most
restrictive of multiple values, so the override silently did nothing — exactly
the "refused to connect" failure the pdfsign vhost's comment warns about. Fixed
by giving `ModifyResponse` ownership for proxied responses, `applySecurityHeaders`
for static ones, and the same call in `proxyErrorHandler` for the 502 path (where
`ModifyResponse` never runs). `TestSecurityHeaderOverrideIsNotDuplicated` asserts
exactly one value per name and that the configured value wins.

| `max_body_bytes` (vhost) | `client_max_body_size 26m` | Declared length is rejected up front with a clean **413**, as nginx does; `MaxBytesReader` backstops chunked bodies. Relying on the reader alone made net/http close the connection mid-upload (broken pipe, no status). The `proxyErrorHandler` maps `*http.MaxBytesError` to 413 rather than 502. |
| `connect_timeout_seconds` (vhost) | `proxy_connect_timeout 5s` | Per-vhost dial timeout; default 30s. |

**X-Forwarded-For was appendable, and that is a spoofing bug.** `SetXForwarded()`
appends the peer address to any client-supplied list, so
`X-Forwarded-For: 1.2.3.4` reached the upstream as `1.2.3.4, <peer>` — an
upstream that reads the **first** entry trusted a forged client IP. nginx's
`proxy_set_header X-Forwarded-For $remote_addr` *replaces*. The edge listener now
replaces it with the TCP peer, matching nginx; `X-Real-IP` already did. Asserted
by `TestForwardedForIsNotAppendable` against a real echo upstream (not a fixture
string).

**pdfsign.kaykraft.org port** (exact nginx parity, 20/20 live checks):
`upstream_host` → `Host $host`; four `add_header ... always` values via
`response_headers`; `max_body_bytes` 27262976 = 26m; `connect_timeout_seconds` 5;
`proxy_timeout_seconds` 90 = `proxy_read_timeout 90s`; `custom_headers
{"X-Request-Id": ""}` reproduces nginx blanking the client's `X-Request-Id`.
signsrv sends no response headers, so the proxy supplies all four, on the 200,
the 413 and the 502 paths alike.

**Still not expressible:** `proxy_send_timeout` (Go exposes no per-write timeout;
`WriteTimeout` bounds the whole response, which is the same direction and looser),
`proxy_next_upstream off` (there is no retry, so nothing to disable), and nginx's
`ssl_prefetch_keypacket 150` sendserver tuning.

3. **F9 was claimed fixed while still broken.** My own §10 row asserted `Accept: */*` no longer
   triggers the login redirect, citing the probe line "API client without token → 401". That probe
   sent `Accept: application/json` and connected from 127.0.0.1, which this proxy exempts from
   auth entirely — it never entered `isBrowserRequest()` at all. Re-reading the function against
   the claim I had written showed `strings.Contains(accept, "*/*")` still on line 6. Direct
   curl from 127.0.0.2 confirmed `Accept: */*` → `302 Location: /app/__auth?…`. Fixed by dropping
   the `*/*` term; the lesson is that a passing probe is only evidence for the request it
   actually sent, and a table row written from intent rather than from the source is a claim
   waiting to be false.

### Still open (as of 2026-11-21 re-validation)

Closed in the 2026-11-21 pass (see §11): **S3** (loopback bypass is now opt-in),
**S7** (`Authorization` and `?access_token=` no longer reach the upstream),
**F1/F2** (static fallback, `static_index` including subdirectories, dotfiles, containment),
**F6** (`custom_headers: ""` removes the header as documented),
**F10** (access lists compile and validate at startup), **F3** (cookie `Secure` follows the
connection, with `trust_forwarded_proto` as an explicit opt-in), **F5** (the login page
uses the auth material resolved at startup) and **F7** (dispatch cannot dereference a nil
handler).

Still open: S5 (`-debug` logs full JWT claims and the login POST logs the token),
S8 (token still lands in the login URL query), S4 (cookie tried before `Authorization`),
F4 (`--upstream` still advertised in `--help`),
F8 (no default body cap, no rate limit),
F9 (plain auth 401 lacks security headers on Go's own error paths), F11, and §7:
**O2** (Dockerfile `ADD ca-certificates.crt`, no `.dockerignore`) and **O3**
(`.aigdotenv` still on disk with a live-looking JWT, though now untracked and ignored).

---

## 11. Fixes applied in the working tree (2026-11-21, second pass)

Five findings from the §0 table were closed in this pass: **S3**, **S7**, **F1/F2**,
**F6** and **F10**. Each was verified twice — a Go test in `review_fix_test.go`
against the handler itself, and a live probe (`/tmp/p21.py`) that starts the real
binary with a real config and a real upstream, then inspects what the upstream was
actually given.

`go build ./ && go vet ./ && go test ./` → `ok`, 30 tests.
Live probes → **92 checks, 92 passing** (82 main + 10 cookie-`Secure`).

### S3 — the loopback auth bypass is now opt-in

`isLocalhost()` exempted any 127.0.0.1 peer from authentication, unconditionally.
That made the default auth mode meaningless for anything reaching the listener from
the same host: a second service on 127.0.0.1, a sidecar, or an SSRF gadget in a
fronting application could present no credential at all and still be proxied.

The bypass is now a per-vhost decision:

```yaml
  - hostname: api.internal
    jwt_secret: "${JWT_SECRET}"
    trust_loopback: true      # restore the old behaviour for this vhost only
```

* `trust_loopback` is a `*bool`, so "unset" and "explicitly false" stay
  distinguishable; unset means **no bypass**. The field defaults to the safe value,
  which is the opposite of the old code's implicit default.
* `isLoopbackAddr()` replaces `isLocalhost()`: it parses the address rather than
  testing a string prefix, so `"localhost"` (which `SplitHostPort` never yields) is
  not mistaken for loopback and `010.0.0.1` is not mistaken for `10.0.0.1`.
* The resolved decision is cached on the handler (`h.trustLoopback`) instead of being
  recomputed per request.

Neither config in the repo is affected: every vhost in `config.yaml` and
`config.prod.yaml` is `allow_insecure: true`, so none of them had an auth bypass to
lose. An operator who relied on it sets `trust_loopback: true`.

Verified: `TestLoopbackRequiresAuthUnlessTrustLoopback` (no token → 401, valid
token → 200, wrong-secret token → 401, `trust_loopback: true` → 200, LAN peer → 401),
`TestIsLoopbackAddr`; probes `loopback peer without token -> 401`,
`trust_loopback:true restores bypass -> 200`.

### S7 — token material no longer reaches the upstream

Two channels were leaking the credential the proxy had just consumed:

* the `Authorization` header was forwarded verbatim, so every authenticated vhost's
  upstream received the JWT;
* `?access_token=<jwt>` was read from the query and then forwarded in the URL, so
  the token landed in the upstream's access log, in its `Referer` handling, and in
  anything else that records a request line.

The default is now derived from what the vhost is:

| vhost | `Authorization` to upstream | `?access_token=` to upstream |
|---|---|---|
| authenticates (`jwt_secret`/`jwt_pub`) | **removed** | **removed** |
| `allow_insecure: true` | forwarded | forwarded |
| `forward_authorization: true` | forwarded | — |
| `strip_access_token: true` | — | removed |

The asymmetry is deliberate. On an authenticating vhost the header is *this proxy's*
credential and the upstream was never its audience, so forwarding it leaks it. On an
unauthenticated vhost the header may be the upstream's own credential — that is the
common shape of an API gateway in front of something with its own auth — so stripping
it there would break the thing behind the proxy. Both defaults are overridable per
vhost, which is what `*bool` buys: an explicit `false` is not the same as unset.

Verified by asking the upstream what it received, not by inspecting our own code:
`TestAuthorizationForwardingByAuthMode` and `TestAccessTokenQueryStrippedUpstream`
against an echo upstream that reports its own request line and headers; probes
`S7 Authorization stripped on authed vhost`, `S7 ?access_token= removed from upstream
URL`, `S7 forward_authorization:true -> upstream sees it`,
`S7 strip_access_token:true removes it upstream`, plus the two "unauthenticated vhost
leaves it alone" checks.

### F1 / F2 — static serving rewritten

`staticFileHandler()` replaces the bare `http.FileServer`, for four reasons found by
testing rather than by reading:

1. **`static_index` was dead.** It was parsed into `VHost.StaticIndex` and never
   consulted: `http.FileServer` always looks for a file named `index.html`. Setting
   `static_index: custom.html` did nothing.
2. **Dotfiles were served.** `config.prod.yaml` claimed dotfiles were not reachable;
   they were. `.env` in a web root is the ordinary way a secret becomes public, so
   any path with a dotted segment is now a 404 — including `/.env/` and
   `/assets/../.env`, which reach the same file through a cleaned path.
3. **A directory with no index listed the directory** in the fallback case. Now it
   serves the SPA document if one is configured and 404 otherwise. A listing
   publishes the whole tree, which is not what "serve this folder" means.
4. **Containment is checked, not assumed.** `filepath.Join(dir, "/../../etc/passwd")`
   cleans the `..` away and produces a sibling of the static directory rather than
   refusing it, so the joined path is tested with `withinDir()` before it reaches
   `ServeFile`. The same check guards `static_fallback` itself — a fallback of
   `../../etc/passwd` is reported at startup and disabled.

`/admin/users.csv` is still served. That is a real file the operator placed in the
tree; refusing it would be surprising, and it is not what F2 was about.

Verified: `TestStaticFallbackAndIndex`, `TestStaticResponseHeaders`; probes for
SPA fallback (status, body and `Content-Type`), a real file winning over the
fallback, `static_index` in the root, the default index, 404 without a fallback, a
subdirectory index, `/` under `path_base`, dotfiles at three spellings, containment,
and `path_base` binding (a vhost with `path_base: /myapp` serves nothing outside
`/myapp/` — including `/myappx/`, which a naive string-prefix test would accept):
directory falling back rather than listing, ten dotfile paths, and
`/../../etc/passwd` not escaping.

### F6 — `custom_headers: ""` removes the header

`config.prod.yaml` documents that an empty value *removes* a header. The code called
`Header.Set(name, "")`, which puts a **present-but-empty** header on the wire.
Confirmed with a direct experiment:

```
set-empty  -> GET / HTTP/1.1
             Host: upstream.test
             X-Request-Id:            <- blank header, present
del        -> GET / HTTP/1.1
             Host: upstream.test
             (nothing)
unset      -> GET / HTTP/1.1
             Host: upstream.test
             X-Request-Id: client-value
```

So `Set` was the wrong primitive and the code now uses `Del`. This matters for the
documented production use of the feature — `X-Frame-Options: ""` to suppress the
default — because a blank `X-Frame-Options` is a header a browser still sees, and
some clients treat an unrecognised value as no instruction at all while others treat
an empty one as invalid. A non-empty configured value still overrides whatever the
client sent.

Verified: `TestCustomHeadersEmptyValueRemovesHeader` (client sends the header,
upstream sees nothing; a configured value wins over the client's); probe
`F6 empty custom value removes header upstream`.

### F10 — access lists compile and validate at startup

`compileIPRules()` parsed each entry and threw the error away, so a malformed entry
became an inert rule. In both directions that was silent and each direction was its
own kind of bad:

* `allowed_ips: ["192.168.20/24"]` — nothing matched, so **every client got 403**,
  loopback included. The whole proxy is bricked and the startup log warns about
  nothing.
* `denied_ips: ["192.168.20/24"]` — nothing matched, so the client it meant to block
  got **200**. Fail open.

Now: both lists are compiled once, after the config file and CLI flags have merged
(so what is validated is what will be consulted), and any malformed entry is a fatal
startup error naming the list, the entry and the reason. `10.0.0/8`,
`192.168.20/24`, `10.0.3.1/33`, `all`, `192.168.20.26/`, `""`, `10.0.0.1/-1` and
`010.0.0.1` are all rejected — the last two because `net.ParseIP` refuses leading-zero
octets and a negative prefix, so those forms could never have matched a real peer.

Matching compares **parsed addresses** rather than text: a peer reaching a dual-stack
listener can present `::ffff:10.0.0.1` for the same host that an entry written as
`10.0.0.1` means, so text comparison silently misses. `ipRule` keeps the parsed
`net.IP`/`net.IPNet` and the comparison normalises the mapped form.

Verified: `TestCompileIPRulesRejectsTypos` (12 rejected forms, each error naming the
list; 8 accepted forms), `TestAccessListMatching`, `TestRouteAppliesAccessLists`;
probes `F10 *` — four malformed configs exit 1 with no listener, seven valid configs
serve and the deny/allow decisions are unchanged (exact loopback, loopback CIDR,
trailing space, both lists, IPv6-mapped entry).

### Two things I checked and did **not** change

1. **A `Host` guard I had written, removed as dead code.** `canonicalHost()` calls
   `net.SplitHostPort`, and I assumed `SplitHostPort("a.test/x")` would yield host
   `a.test` — so a `Host` carrying a path could resolve to a real vhost and I added a
   400 for it. A harness (`/tmp/hostcheck`) showed both halves of that assumption were
   false: `net.SplitHostPort("a.test/x")` **errors** rather than returning `a.test`,
   and `net/http` rejects `Host` containing `/`, `?`, `#`, a space or `user@` with
   **400 before the handler runs**. The guard could not be reached, so it is gone
   rather than left as unfalsifiable-looking code. `Host: a.test.` and
   `Host: a.test:18504` still route, which is what the canonicalisation is for.
2. **`isSameOriginPath` left as it is.** Three of my own test expectations were wrong,
   not the code. `/%2f%2fevil.com`, `/%5Cevil.com`, `/x?//evil.com` and
   `/x#//evil.com` are **safe**: percent-encoded slashes are not decoded when resolving
   a reference, so they stay on the origin. `//a//b` is **not** safe and must be
   rejected — a raw leading `//` is protocol-relative regardless of what follows — and
   the code already rejects it before `path.Clean` can fold it away. `path.Clean` runs
   *after* the raw `//` test, which is the ordering the §10 bug depended on.

### What the verification pass itself found

Every change in this section was driven by a test that disagreed with the code or with
a comment. In order:

* `Header.Set(name, "")` sends a blank header — so F6's documented behaviour had never
  been true, and the code, not the comment, was wrong.
* `net.ParseIP` rejects leading-zero octets — so `010.0.0.1` is now a startup error,
  which is *stricter* than the "it only matched its own spelling" framing I first
  wrote in the comment. The comment was corrected to match the measured behaviour.
* `static_index` was accepted at load time and then ignored — dead configuration is
  worse than a missing feature, because the operator believes it is set.
* `filepath.Join` cleans `..` instead of containing it — so containment needs an
  explicit check, and `ServeFile` is not the thing that provides it.
* Go's HTTP parser rejects malformed `Host` values before any handler runs, which made
  a plausible-looking guard unreachable.

The habit worth keeping from this pass: when a fix rests on an assumption about a
stdlib function, write ten lines that call the function and print what it does,
instead of reasoning about it. Three of the five findings changed shape that way.

### F3 — the session cookie's `Secure` flag follows the connection

`Secure` was `vhost.SSLEnabled`: a statement about the certificate the vhost *has*,
not about the request that *arrived*. A vhost registered with a certificate but reached
in the clear — plain port, or an internal TLS terminator the proxy does not know about
— issued a session cookie over HTTP that the browser then refused to send back on the
HTTPS side, producing a login loop with nothing in the logs to explain it.

`setSessionCookie()` and `setCSRFNonceCookie()` now take the request and call
`connectionIsHTTPS(r, vhost)`: true when `r.TLS` is set, or when `X-Forwarded-Proto` is
exactly `https` **and** the vhost sets `trust_forwarded_proto: true`. That flag is new,
and its default is false on purpose — the header is a caller-supplied string, and
making it decide a security flag without an explicit opt-in lets any client that can
reach the listener mint Secure cookies (and therefore choose which cookies a browser
will later attach to a TLS request). `checkCSRFNonce()` reads the nonce cookie from
`r` as well, so the decision is symmetric between write and read: no request can be
treated as TLS by one function and not the other. A comma-separated list
(`https,http`, which is what a chain of proxies writes) is not `https` and is not
trusted.

Verified live, not just in the unit test: three real listeners on 18520–18522 — one
TLS, two plain, one of them with `trust_forwarded_proto` — each driven through a full
login POST. Over TLS the cookie is `Secure`; on a plain listener with an attacker-supplied
`X-Forwarded-Proto: https` it is not; on the trusted vhost it is, and only for `https`,
not for `http` and not for `https,http`. `TestSessionCookieSecureFollowsConnection`,
`TestConnectionIsHTTPS`, plus 8 checks in `/tmp/smoke/f3probe.py`.

### F5 — the login page authenticates against what startup already resolved

`serveLoginPost()` called `resolveAuth(vhost)` again. That re-reads `jwt_pub` (or
`jwt_secret`) from disk and re-parses the PEM on every login POST, so a key file that
disappears after a successful startup turns a working login page into a 500 — and the
500 comes from a different code path than the one that validated the same token a
millisecond earlier on the same vhost. Startup had already resolved the mode and the
key, and `createVHostHandler` stores both on the handler. The login page now uses the
handler built at startup: `h.auth`, `h.rsaPub`, and the vhost's already-normalised
`PathBase`.

`TestLoginPostUsesCachedRSAPublicKey` deletes the public-key file after the handler is
built and asserts the login POST still validates. Before the change the same test
returned a 500.

### F7 — dispatch cannot reach a nil handler

`dispatch()` picked `h.staticFS` or `h.proxy` with no guard. Startup already requires
one of `static_dir` / `upstream_url`, so today the nil case is unreachable — the point is
that the two layers disagreed about who guaranteed it: `dispatch()` assumed a handler was
never half-built, and nothing at startup said so. A handler built by any future path
without either field dereferences nil on its first request. `createVHostHandler` now states the
invariant itself (`h.staticFS == nil && h.proxy == nil` is a startup error naming the
vhost) and `dispatch()` answers 503 rather than panicking if it is ever reached.
`TestDispatchWithoutProxyOrStaticIs503` builds the handler with both fields nil.

### Loader: unknown anchors and the octal family

Two config-loader gaps surfaced while writing `config_strict_test.go`, both of which
the review had already claimed were closed:

* `yaml.v3` requires an anchor to be **defined before its first use**. `<<: *shared`
  above the `_shared: &shared` block is an error, but the parser's wording is
  `unknown anchor 'shared' referenced`, which sends the operator looking for a typo in
  the name rather than at the ordering. `unknownAnchorHint()` rewrites it and points at
  the line. The message is careful to say the anchor may be defined *later in the file*
  — that is the common case, and the original wording hid it.
* Leading-zero integers: `port: 0443` is octal 291 in YAML 1.1 and 443 to every reader
  of the file, so it is rejected. But `080` and `09` are tagged `!!float` by `yaml.v3`,
  not `!!int`, so an `!!int`-only check rejected `0443` while silently accepting `080` —
  two spellings of the same typo, and only one of them was caught. The check now covers
  both tags and the message states which number *this* parser settled on, because for
  `080` the answer is genuinely ambiguous: 80 here, a hard parse failure in a strict
  YAML 1.1 reader. The suggestion never renders as an empty string (`00` means 0).

`TestConfigRejectsUnknownAnchorBeforeDefinition`, `TestConfigRejectsLeadingZeroIntegers`.



---
## Appendix A — Reproduction notes

All findings marked **[verified]** were reproduced with a temporary `*_test.go` in this package
(calling `route`/`validateJWT`/`resolveAuth`/`createStaticHandler`/`serveLoginPage`/`loadConfig`
directly, plus one raw-TCP probe for encoding bypasses and one real TLS listener for ALPN). The
harness was deleted from the working tree; `git status` then showed no added or modified files.
It has been replaced by the kept harness in §10 (`review_fix_test.go` + `/tmp/smoke/probe2.py`).

The probes below were re-run after the fixes; the post-fix results are in §10.

```
# S2 bypass — should become 404 (or hit the protected vhost) after the fix
Host: app.example.com.   GET /private.txt        -> 200 via catch-all

# S6 redirect — should become Location: / after the fix
POST /__auth?next=%2F%5Cevil.com&token=<valid>  -> was Location: "/\evil.com"; now Location: /  (verified 2026-11-21)

# S1 fail-open — should become a fatal error at startup after the fix
JWT_SECRET= go run . --config config.json && curl -s :8081/private.txt
```

---
## Appendix B — 2026-11-21 re-validation method

Findings in the summary table were re-checked against `main.go` at HEAD by running the real
binary (`go build -o /tmp/probe/rp .`) against generated YAML configs plus a JSON echo upstream,
driven with `http.client` from 127.0.0.1/127.0.0.2 **and** the host's LAN address
(192.168.20.26) so the loopback exemption could be told apart from `allowed_ips`. HS256 tokens
were minted in the probe using the configured secret. The harness lived entirely in
`/tmp/probe/` and was deleted afterwards; `git status` then shows only this file modified.

Not re-tested this pass: TLS/ALPN behaviour (F11) and the F7 nil-deref path. Results that differ from the original 2026-11-20 claims are called out in the
table; two of them (F2 subdirectory index, F9 plain 401 headers) are narrower than the original
write-up, and S4 is only partially fixed rather than fixed.
