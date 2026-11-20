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
```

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
  - Token verification from `Authorization` header
  - Optional IP-based access control

### 🧩 Access Control
- Allow/deny IPs via CIDR notation
- Localhost bypasses authentication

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