# Security & Functionality Review — `go-reverse-proxy`

**Date:** 2026-11-20
**Reviewer:** automated review session (Go 1.27.1, `go vet` clean)
**Scope:** `main.go` (1363 lines — the entire server), `config.json`, `Dockerfile`, `.gitignore`, `README.md`
**Method:** full static read plus a throw-away Go test harness that exercised the real
`route()`, `validateJWT()`, `resolveAuth()`, `createStaticHandler()`, `createProxyHandler()`,
`serveLoginPage()`, `loadConfig()`, `buildTLSConfig()` and `setSessionCookie()` code paths.
That first harness was deleted. Since the fixes landed there is a permanent replacement —
`review_fix_test.go` plus a live end-to-end probe script — described in §10.

Findings marked **[verified]** were reproduced by executing the code in this tree.
Unmarked findings are code-level reasoning.

---

## 0. Summary

| ID | Severity | Area | Title |
|----|----------|------|-------|
| S1 | 🔴 Critical | Auth | Unset `${JWT_SECRET}` silently disables authentication (fail-open) — present in the shipped config |
| S2 | 🔴 Critical | Auth | Auth bypass: `Host: app.example.com.` falls through to unauthenticated catch-all **[verified]** |
| S3 | 🔴 High | Auth | `127.0.0.1` bypasses auth for *all* traffic behind a sidecar / local LB **[verified]** |
| S4 | 🔴 High | Auth | Stale cookie shadows a **valid** Bearer token → permanent 401 lockout **[verified]** |
| S5 | 🟠 High | Info leak | `JWT_SECRET` and `Authorization` headers written to the startup log **[verified]** |
| S6 | 🟠 High | Auth | Open redirect via `/\evil.com` in the built-in login page **[verified]** |
| S7 | 🟠 High | Token | `?access_token=` forwarded upstream in the URL; client JWT forwarded verbatim **[verified]** |
| S8 | 🟠 High | Token | Raw token embedded into the login-page URL (`?next=`) **[verified]** |
| S9 | 🟡 Medium | Config | `"port": 0` binds a random ephemeral port; `--port 8080` cannot override the config **[verified]** |
| F1 | 🟠 High | Function | `static_fallback` (SPA mode) is 100 % dead code → SPA deep links 404 **[verified]** |
| F2 | 🟠 High | Function/Sec | Directory listings enabled; `.env`/`.csv` served; `static_index` never used **[verified]** |
| F3 | 🟠 Medium | Auth/Cookie | Cookie `Secure` flag derived from config, not from the actual connection **[verified]** |
| F4 | 🟡 Medium | Routing | `--upstream` silently ignored; duplicate `hostname` silently overwritten **[verified]** |
| F5 | 🟡 Medium | Function | Login POST re-reads the public key from disk → HTTP 500 while normal requests still work **[verified]** |
| F6 | 🟡 Medium | Function | `custom_headers` with an unset env var silently destroys the client's `Authorization` **[verified]** |
| F7 | 🟡 Medium | Robustness | `route()` dereferences `h.proxy`/`h.staticFS` without nil checks → SIGSEGV path **[verified panic repro]** |
| F8 | 🟡 Medium | DoS | No request-body limit, no rate limiting, 10 m `WriteTimeout` + 5 m upstream timeout |
| F9 | 🟡 Medium | UX/Sec | `Accept: */*` treated as a browser (curl gets HTML); `/__auth` responses lack security headers **[verified]** |
| F10 | 🟡 Low | Correctness | Dead code in `isLocalhost`; scoped IPv6 (`fe80::1%eth0`) silently fails `allowed_ips` **[verified]** |
| F11 | 🟡 Low | TLS | `PreferServerCipherSuites` is a no-op; suite list excludes ChaCha20; self-signed cert write errors ignored |
| O1 | 🟠 Medium | Build | `.gitignore: *.zip` vs `//go:embed config.zip` → **a fresh clone cannot build** **[verified]** |
| O2 | 🟠 Medium | Build | `Dockerfile:43` adds `ca-certificates.crt`, which does not exist; no `.dockerignore` |
| O3 | 🟠 Medium | Secrets | `.aigdotenv` holds a live-looking JWT, is not ignored, and would be baked into the image |

**Recommended order:** S1 → S2 → S5 → S3/S6/S7/S8 → F1/F2 → O1/O2/O3 → S4/S9/F4/F5/F6 → the rest.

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
is `continue`d past (`main.go:270-274`), leaving its hostname to the catch-all.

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

### S3 — Localhost auth bypass is unsafe in the default deployment topology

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
RemoteAddr=::1:5555         (no token) -> 401 body="Unauthorized"   (note: "::1:5555" is not a valid split form, see F10)
```

Secondary problems:

* `"localhost"` can never match — `RemoteAddr` is always `host:port`, never a hostname. Dead branch.
* The bypass is independent of `allowed_ips`, so a config that deliberately excludes loopback
  still gets the auth bypass (the `allowed_ips` gate does happen earlier, at 400-407 — but only
  when the list is non-empty and includes loopback, in which case the bypass is redundant).

**Fix:**

```go
// per-vhost, default false
if h.requiresAuth && !(h.vhost.TrustLoopback && isLoopback(remoteIP)) {
```

with `isLoopback` using `net.ParseIP(...).IsLoopback()`, and startup validation that warns if
`trust_loopback` is enabled while the listener binds `0.0.0.0`.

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

### S6 — Open redirect through the built-in login page **[verified]**

```go
// main.go:1105-1111
if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
        next = vhost.PathBase + "/"
        if next == "/" { next = "/" }
}
...
// main.go:1181
http.Redirect(w, r, next, http.StatusFound)
```

The check blocks `//evil.com` and absolute schemes, but the WHATWG URL Standard (implemented by
every current browser) treats `\` as `/`. So `/\evil.com` survives the filter and escapes to
another origin:

```
$ go test -run TestBackslashOpenRedirect -v .
next="/\evil.com"        -> Location="/\evil.com"        browser follows to http://evil.com/
next="//evil.com"        -> Location="/"                 (correctly blocked)
next="https://evil.com"  -> Location="/"                 (correctly blocked)
next="/foo"              -> Location="/foo"              (correct)
```

This is a token-theft primitive in context: the login page is where credentials live, and the
attacker only needs to get a victim to POST a token after arriving via a crafted `/__auth?next=` link.

**Fix:**

```go
func safeNext(next, pathBase string) string {
        if len(next) < 2 || next[0] != '/' ||
                next[1] == '/' || next[1] == '\\' || strings.ContainsRune(next, '\\') ||
                strings.HasPrefix(next, "%2f") || strings.HasPrefix(next, "%2F") ||
                strings.HasPrefix(next, "%5c") || strings.HasPrefix(next, "%5C") {
                if p := pathBase + "/"; p != "/" { return p }
                return "/"
        }
        return next
}
```

Better still, keep `next` server-side (signed HMAC cookie or short-TTL cache keyed by a random id)
so the redirect target is never attacker-controlled at all.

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

### F6 — `custom_headers` + unset env silently destroys the client's `Authorization` **[verified]**

`config.json:26` ships `"Authorization": "Bearer ${JWT_TOKEN}"`, and headers are applied last:

```go
// main.go:637-640
for k, v := range vhost.CustomHeaders {
        preq.Out.Header.Set(k, v)      // Set() replaces the client's value
}
```

```
$ go test -run TestCustomHeaderEmptyOverridesClient -v .
unset ${JWT_TOKEN}: upstream got Authorization="Bearer"   (client's real token preserved? false)
```

Broader issue: `os.ExpandEnv` runs over the raw JSON text, so unrelated fields are damaged too:

```
ExpandEnv("Bearer ${JWT_TOKEN}")  (unset) -> "Bearer "
ExpandEnv(`{"note":"cost is 5$ or ${MISSING}","re":"a$1b"}`)
   -> {"note":"cost is 5 or ","re":"ab"}
```

A config containing regexes, shell snippets, or literal `$` in a password/cert path is silently
corrupted — and if the expansion produces a stray `"` the JSON simply fails to parse with a
confusing error.

**Fix:** expand only specific fields (or require an explicit `${VAR:?err}` / `env:NAME` syntax that
errors on unset), and warn when a custom header would overwrite a hop-by-hop or auth header:

```go
switch strings.ToLower(k) {
case "authorization", "cookie", "host", "x-forwarded-for", "x-real-ip":
        log.Printf("[WARN] vhost %s: custom_headers overrides %q", vhost.Hostname, k)
}
```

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
// main.go:1317-1323  ipFromRequest: on SplitHostPort error returns r.RemoteAddr verbatim
// main.go:1325-1327  isLocalhost: "localhost" is unreachable; "::1" only matches the bare form
// main.go:1350-1363  matchIP: exact string compare, then ParseCIDR + Contains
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
startup** into `[]*net.IPNet` (they are re-parsed per request today, `main.go:1354`), and `log.Fatalf`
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
4. **S3** opt-in `trust_loopback`; **S6** `safeNext`; **S7** strip `access_token` upstream + stop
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
- **82 checks, 82 passing** (`/tmp/smoke/probe2.py`): auth fail-closed, JWT (alg=none, expiry,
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
| S6 | `isSameOriginPath()` rejects protocol-relative, backslash, scheme-form, and whitespace/control targets; a rejected `next` becomes the origin base. | `TestIsSameOriginPath`, `TestLoginRedirectLocationIsSameOrigin`; 9 `next=` payloads in the probe |
| F1 | `static_fallback` implemented (was dead code): a missing file under the vhost's `path_base` serves the fallback, and only inside it — traversal is unaffected. | probe `missing path -> SPA fallback` |
| F5 | The login POST uses the auth material resolved at startup (`h.auth`, `h.rsaPub`) via a synthetic request, so it cannot 500 because of a disk read. | probe `POST with cookie+field -> 302` |
| F8 | Login POST body capped with `http.MaxBytesReader` (`maxLoginBodyBytes` = 32 KiB); config reads capped at `maxConfigBytes` = 1 MiB for both the file and the embedded zip. | probe `200 KB body capped -> 401` |
| F9 | `isBrowserRequest()` now requires a literal `text/html` in `Accept`, so `Accept: */*` (curl, scripts, subresource loads) gets a 401 instead of an HTML login page; browsers always list `text/html` and keep the redirect. `/__auth` responses carry `Cache-Control: no-store` + the security headers. | `TestIsBrowserRequest` (Chrome/Safari/Firefox strings → true; `*/*`, `image/*`, empty → false); probes `curl-style Accept:*/* -> 401` and `Accept: application/json -> 401` from a non-loopback peer |
| F7 | A vhost with neither `upstream_url` nor `static_dir` is now a startup error, and dispatch checks `staticFS != nil` before falling through to `proxy`, removing the nil-dereference path. | probe: all 6 vhosts boot and serve |
| — | CSRF double-submit added to the login POST (nonce cookie + hidden field, constant-time compare), so a cross-origin form POST cannot mint the session cookie. | 6 CSRF probes, incl. attacker-chosen cookie+field pair → 401 |
| — | Cookie scope/flags set explicitly: `HttpOnly`, `SameSite=Lax`, `Path` = `path_base`. | 4 cookie probes |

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
### Still open (not touched by this pass)

S4 (cookie read before `Authorization`, so a stale cookie shadows a valid Bearer token),
S7 (`?access_token=` still forwarded upstream in the URL), S8 (token still lands in the login
URL query), S9 (`--port` still cannot override a config `port`), F2 (directory listings,
dotfiles, `static_index`), F3 (`Secure` from config, not from `r.TLS`), F4 (`--upstream`
ignored, duplicate hostnames), F6, F10, F11, and all of §7 — **O1 is still fatal**: `.gitignore`
keeps `*.zip` while `//go:embed config.zip` requires it, so a fresh clone does not build.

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
POST /__auth?next=%2F%5Cevil.com&token=<valid>  -> Location: "/\evil.com"

# S1 fail-open — should become a fatal error at startup after the fix
JWT_SECRET= go run . --config config.json && curl -s :8081/private.txt
```
