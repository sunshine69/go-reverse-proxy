# Reverse Proxy Server with SSL and JWT Authentication

A flexible reverse proxy server built in Go that supports:
- Multiple virtual hosts (vhosts)
- SSL/TLS termination
- JWT-based authentication
- IP access control
- Custom headers forwarding

---

## 📦 Installation

1. **Install Go** (version 1.20+ required)
2. **Clone the repository**
3. **Build or run directly**:
   ```bash
   go run main.go
   ```

---

## 🗂️ Configuration

### ✅ Required: `config.yaml` (a `.json` file also loads).

If not exists the command will extract default embed one to the current dir, you can edit it and re-run.

```json
{
  "port": 8080,
  "default_ssl": false,
  "default_crt": "",
  "default_key": "",
  "allowed_ips": ["192.168.1.0/24"],
  "denied_ips": [],
  "vhosts": [
    {
      "hostname": "example.com",
      "upstream_url": "https://backend.example.com",
      "jwt_secret": "your-secret-key",
      "ssl_enabled": true, // for listener
      "ssl_cert": "cert.pem",
      "ssl_key": "key.pem",
      "insecure_tls": false, // for upstream negotiation
      "custom_headers": {} // Extra header to send to upstream
    },
    {
      "hostname": "example1.com",
      "static_dir": "public",
      "jwt_secret": "${JWT_SECRET}", // read from env var
      "ssl_enabled": true,
      "ssl_cert": "cert.pem",
      "ssl_key": "key.pem",
    }
  ]
}

The same file in YAML, which is the format `config.yaml` uses:

```yaml
port: 8080

# Both lists are validated at startup; a typo is an error, not an inert rule.
allowed_ips: ["192.168.1.0/24"]
denied_ips: []

vhosts:
  - hostname: example.com
    upstream_url: https://backend.example.com
    jwt_secret: "${JWT_SECRET}"
    ssl_enabled: true
    ssl_cert: cert.pem
    ssl_key: key.pem
    # custom_headers are sent to the UPSTREAM (response_headers are what the
    # browser sees). An empty value removes the header rather than sending it
    # blank — use it to drop a header the client would otherwise pass through.
    custom_headers:
      X-Request-Id: "abc123"
      X-Forwarded-For: ""      # drop a header the client would pass through
                               # (an authenticating vhost already strips
                               # Authorization on its own)

  - hostname: api.internal
    upstream_url: http://127.0.0.1:3000
    jwt_secret: "${JWT_SECRET}"
    # This upstream runs its own JWT checks, so it needs the header back:
    forward_authorization: true
    # trust_loopback: true     # let a 127.0.0.1 peer through with no token

  - hostname: spa.example.com
    static_dir: public
    static_fallback: index.html   # serve this for unknown paths (SPA routing)
    static_index: index.html      # which file a directory resolves to
```

A YAML anchor keeps repeated settings in one place — `config.prod.yaml` does this:

```yaml
_shared: &shared
  port: 443
  ssl_enabled: true

vhosts:
  - <<: *shared
    hostname: a.example.com
    upstream_url: http://127.0.0.1:3000
```

Two things the loader insists on, because both fail silently in plain YAML. An
anchor must be **defined above** the vhosts that merge from it — `yaml.v3` does
not look ahead, and its error says `unknown anchor`, which reads like a typo in
the name rather than a matter of ordering. And a `_`-prefixed holder is not a
setting itself, but everything inside it is: a typo in `_shared` is a startup
error naming the line, whether or not any vhost currently merges from it.

### 🚀 Command Line Flags (overrides config file)
```bash
--config="path/to/config.json"     # Default: config.yaml (.json also loads)
--upstream="http://backend"        # Default: none
--port=8080                        # Default: 8080
--ssl                              # Enable SSL
--cert="cert.pem"                  # SSL certificate file
--key="key.pem"                    # SSL private key file
--insecure                         # Skip upstream TLS verification
--jwt-secret="your-secret-key"     # JWT secret for authentication
--debug                            # Enable debug logging
```

Flag precedence is one-directional and total: an explicitly passed flag wins
over the config file, which wins over the built-in default. A flag you did not
pass never overrides anything.

`--ssl`, `--cert` and `--key` only have an effect if something actually serves
TLS. If they cannot be honoured the process exits instead of quietly dropping
them, so this cannot start a plaintext listener by accident:

```bash
./reverse-proxy-go -config config.json -ssl -cert real.crt -key real.key
# If no vhost in config.json has "ssl_enabled": true, this is a hard error,
# not a plain-HTTP listener with two unread certificate files.
```

`--upstream` with no config file runs a single CLI-defined vhost and does not
create `config.json`. An explicit `-config path` whose file is missing is an
error too — the embedded template is extracted only for the default
`config.json` path when you asked for nothing else.

---

## 🔐 Security Features

### 🛡️ SSL/TLS
- Supports both default (`default_crt`/`default_key`) and vhost-specific
  (`ssl_cert`/`ssl_key`) certificates; per-vhost certs are selected by SNI
- **No certificate is ever generated, discovered, or overwritten.** A vhost with
  `"ssl_enabled": true` must name a cert/key pair, directly or via the defaults.
  If it does not, startup fails with a message naming the vhost and the missing
  fields — it will not fall back to a self-signed cert, and will not serve
  plaintext on a port you asked to be HTTPS
- A half-set pair (`default_crt` without `default_key`, or `--cert` without
  `--key`) is a startup error, not something silently ignored
- One listener per port serves every vhost bound to it, so all vhosts on a port
  must agree on `ssl_enabled`; mixing is a startup error
- Startup logs each cert it loaded with its subject and `not_after` date

### 🔒 Authentication
- JWT validation with:
  - HMAC (symmetric) or RSA (asymmetric)
  - Token verification from `Authorization` header, a session cookie, or
    `?access_token=` on the URL
  - A built-in login page per vhost at `<path_base>/__auth`
  - Optional IP-based access control
- **What the upstream is given.** A vhost that authenticates strips the client's
  `Authorization` header and removes `?access_token=` before proxying: that
  credential authorised *this* request, and forwarding it puts a token in the
  upstream's access log. An unauthenticated vhost forwards both, because there the
  credential may be the upstream's own. Override per vhost with
  `forward_authorization` and `strip_access_token`.
- **Session cookie flags.** `HttpOnly`, `SameSite=Lax`, `Path` = `path_base`, and
  `Secure` set from the **connection** the request arrived on — not from
  `ssl_enabled` in the file. A vhost with `ssl_enabled: true` that is reached in
  the clear issues the cookie *without* `Secure`, because that is the truth about
  that request; claiming otherwise would tell the browser something the transport
  does not. When TLS terminates at a proxy in front of this one, set
  `trust_forwarded_proto: true` to accept `X-Forwarded-Proto: https` as evidence.
  Off by default: that header is written by the caller, so trusting it
  unconditionally lets a plaintext request claim to be HTTPS.

### 🧩 Access Control
- Allow/deny IPs via CIDR notation, checked against the TCP peer address. Both
  lists are validated at startup, so a malformed entry is an error naming the
  entry rather than a rule that silently matches nothing
- **Loopback does not bypass authentication.** It used to, unconditionally, which
  meant a sidecar or an SSRF gadget on the same host was proxied with no
  credential at all. Set `trust_loopback: true` on a vhost to restore that

---

## 🚀 Usage Examples

### Basic Start
```bash
go run main.go --upstream="https://api.example.com" --port=8081
```

### With SSL
```bash
go run main.go --upstream="https://backend" --ssl --cert="server.pem" --key="server.key"
```

### Debug Mode
```bash
go run main.go --debug --config="dev-config.json"
```

---

## ⚠️ Security Notes

1. **Never use `--insecure` in production**
2. **Avoid exposing JWT secrets in URLs** (only use `Authorization` header)
3. **Regularly rotate SSL certificates**
4. **Validate all input data** in configuration files
5. **Restrict allowed IPs** in production environments

---

## 📝 License

MIT License
Copyright (c) 2023 Steve Kieu

---

For more details, see the [source code documentation](https://github.com/sunshine69/go-reverse-proxy).
