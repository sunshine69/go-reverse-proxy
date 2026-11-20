package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"gopkg.in/yaml.v3"
)

// defaultConfigYAML is the built-in template written out when no config file
// exists yet. It is embedded directly — no zip, no extraction step, and
// nothing at build time can make the shipped binary disagree with the file in
// the repo. It is deliberately valid on its own: the server starts and serves
// plain HTTP with auth explicitly acknowledged as absent.
//
//go:embed config.yaml
var defaultConfigYAML []byte

// -----------------------------------------------------------------------
// Configuration types
// -----------------------------------------------------------------------
// Config represents the global server configuration.
//
// Field names are given by the `yaml` tag. These are the ONLY name mapping the
// program has: YAML is the config format, and because YAML is a superset of
// JSON a .json file still loads — but through these tags, so a tag and a key
// can never drift apart the way two parallel tag sets drift.
type Config struct {
	Port       int      `yaml:"port"`        // Default port (used when a vhost omits port)
	DefaultSSL bool     `yaml:"default_ssl"` // Enable SSL on default port
	DefaultCrt string   `yaml:"default_crt"`
	DefaultKey string   `yaml:"default_key"`
	AllowedIPs []string `yaml:"allowed_ips"` // Global IP allow-list (empty = allow all)
	DeniedIPs  []string `yaml:"denied_ips"`  // Global IP deny-list
	VHosts     []VHost  `yaml:"vhosts"`
}

// VHost represents a virtual host configuration.
type VHost struct {
	// Routing
	Hostname string `yaml:"hostname"`  // Hostname to match ("*" = catch-all for this port)
	Port     int    `yaml:"port"`      // 0 = inherit Config.Port
	BindAddr string `yaml:"bind_addr"` // Optional bind address, default "0.0.0.0"

	// Proxy mode
	UpstreamURL   string            `yaml:"upstream_url"`
	UpstreamHost  string            `yaml:"upstream_host"`
	InsecureTLS   bool              `yaml:"insecure_tls"`
	CustomHeaders map[string]string `yaml:"custom_headers"`
	// ResponseHeaders are added to every proxied/static response for this
	// vhost, mirroring nginx "add_header ... always". An upstream that already
	// sends the header is overridden.
	ResponseHeaders map[string]string `yaml:"response_headers"`
	// ProxyTimeoutSeconds bounds the time waiting for the upstream's response
	// headers (nginx "proxy_read_timeout"). 0 = default 300s. Raise it for
	// long-running endpoints such as LLM APIs.
	ProxyTimeoutSeconds int `yaml:"proxy_timeout_seconds"`
	// MaxBodyBytes caps the request body for this vhost, mirroring nginx
	// "client_max_body_size". 0 = no limit.
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
	// ConnectTimeoutSeconds bounds dialing the upstream (nginx
	// "proxy_connect_timeout"). 0 = default 30s.
	ConnectTimeoutSeconds int `yaml:"connect_timeout_seconds"`

	// Static file mode (takes priority over proxy when set)
	StaticDir       string `yaml:"static_dir"`        // Root directory to serve
	StaticIndex     string `yaml:"static_index"`      // Index file (default: index.html)
	StaticFallback  string `yaml:"static_fallback"`   // SPA fallback (e.g. "index.html")
	StaticStripPath string `yaml:"static_strip_path"` // Strip URL prefix before resolving

	// Path base — strip this prefix from all incoming URLs before routing.
	// Useful in Kubernetes when an ingress forwards /myapp/... without
	// rewriting to / so the app sees the full path including the prefix.
	// The login page and cookie path are also scoped under this prefix.
	// Example: "/myapp"  (no trailing slash; empty = disabled)
	PathBase string `yaml:"path_base"`

	// Session cookie name for this vhost (default "jwt_session").
	SessionCookieName string `yaml:"session_cookie_name"`

	// Auth — three modes:
	//   • jwt_secret set              → HS256 (shared secret)
	//   • jwt_pub set                 → RS256 (jwt_key optional, verify-only)
	//   • all empty                   → authentication disabled, ONLY if
	//                                    allow_insecure is true. Otherwise the
	//                                    server refuses to start (fail closed).
	JWTSecret  string `yaml:"jwt_secret"` // HS256 shared secret
	JWTKeyFile string `yaml:"jwt_key"`    // RS256: path to PEM private-key file (optional for proxy/verify-only)
	JWTPubFile string `yaml:"jwt_pub"`    // RS256: path to PEM public-key file  (required for RS256)

	// AllowInsecure must be set to serve a vhost with NO authentication.
	// Absence of auth configuration is treated as a configuration error, not
	// as "publicly reachable is intended" — see resolveAuth.
	AllowInsecure bool `yaml:"allow_insecure"`

	// TLS (per-vhost / per-port)
	SSLEnabled bool   `yaml:"ssl_enabled"`
	SSLCert    string `yaml:"ssl_cert"`
	SSLKey     string `yaml:"ssl_key"`
}

// -----------------------------------------------------------------------
// Runtime handler types
// -----------------------------------------------------------------------

// authMode describes which JWT algorithm a vhost uses.
type authMode int

// maxConfigBytes caps how much config the server will read, from disk or from
// the embedded zip. A config file is a few kilobytes; anything approaching this
// limit is a mistake or an attack on memory.
const maxConfigBytes = 1 << 20 // 1 MiB

// defaultConfigFileName is both the -config default and the path
// extractDefaultConfig writes to. Naming it once keeps "where the file goes" and
// "where we read it back from" from drifting apart — when they did, the extracted
// config was never read.
const defaultConfigFileName = "config.yaml"

// maxLoginBodyBytes caps the body of a POST to the built-in login page. The
// only field is a JWT (a few KB), so anything larger is either abuse or a
// client bug; without a cap ParseForm would happily buffer an unbounded body.
const maxLoginBodyBytes = 32 << 10 // 32 KiB

const (
	authNone  authMode = iota // no authentication
	authHS256                 // HMAC-SHA256 shared secret
	authRS256                 // RSA-SHA256 public/private key pair
)

// vhostHandler holds the fully-initialised handler for one vhost.
type vhostHandler struct {
	vhost        VHost
	proxy        *httputil.ReverseProxy // proxy mode; nil in static mode
	staticFS     http.Handler           // static mode; nil in proxy mode
	requiresAuth bool
	auth         authMode
	rsaPub       *rsa.PublicKey // pre-parsed at startup; nil for HS256/none
}

// portGroup bundles all vhosts that share the same listen address:port.
// One http.Server is created per portGroup — this is the key RAM-saving
// design: N vhosts on the same port share a single listener, read buffer,
// and goroutine pool instead of each paying the overhead of their own server.
type portGroup struct {
	addr           string // e.g. "0.0.0.0:9000"
	sslEnabled     bool
	tlsCfg         *tls.Config
	handlers       map[string]*vhostHandler // keyed by lowercase hostname
	defaultHandler *vhostHandler            // catch-all ("*")
}

// -----------------------------------------------------------------------
// Global state (CLI flags + loaded config)
// -----------------------------------------------------------------------

var (
	configFile  string
	upstreamURL string
	port        int
	sslEnabled  bool
	sslCert     string
	sslKey      string
	insecureTLS bool
	jwtSecret   string
	DEBUG       bool

	// Which TLS flags were explicitly passed. loadConfig records these and
	// main() consults them once every listener exists — that is the only point at
	// which "would this flag be ignored?" has a true answer.
	flagsSSL, flagsCert, flagsKey bool

	config    Config
	version   string // Will hold the version number
	buildTime string // Will hold the build time
)

func printVersionBuildInfo() {
	fmt.Printf("Version: %s\nBuild time: %s\n", version, buildTime)
}

func init() {
	flag.StringVar(&configFile, "config", defaultConfigFileName, "Path to configuration file (.yaml, .yml or .json)")
	flag.StringVar(&upstreamURL, "upstream", "", "Upstream server URL (CLI-only mode)")
	flag.IntVar(&port, "port", 8080, "Default port to listen on")
	flag.BoolVar(&sslEnabled, "ssl", false, "Enable SSL on default port")
	flag.StringVar(&sslCert, "cert", "", "SSL certificate file")
	flag.StringVar(&sslKey, "key", "", "SSL key file")
	flag.BoolVar(&insecureTLS, "insecure", false, "Skip upstream certificate verification")
	flag.StringVar(&jwtSecret, "jwt-secret", "", "JWT secret for token validation")
	flag.BoolVar(&DEBUG, "debug", false, "Enable debug mode")
}

// writeDefaultConfig writes the embedded template to defaultConfigFileName.
func writeDefaultConfig() error {
	// 0600, not 0666: users routinely paste jwt_secret into this file.
	return os.WriteFile(defaultConfigFileName, defaultConfigYAML, 0o600)
}

// -----------------------------------------------------------------------
// main
// -----------------------------------------------------------------------

func main() {
	flag.Parse()
	if len(os.Args) > 1 {
		if os.Args[1] == "version" {
			printVersionBuildInfo()
			os.Exit(0)
		}
	}
	if DEBUG {
		log.Println("Debug mode enabled")
	}
	// CONFIG_FILE is a fallback for the -config flag, not an override of it, and
	// an UNSET variable must not blank the path. The old assignment ran
	// unconditionally, so with no config.json present and no CONFIG_FILE set,
	// configFile became "" — and extraction then wrote config.json to disk while
	// loadConfig read "" and ran on CLI defaults alone. The operator got a config
	// file on disk that the process demonstrably was not using, including its
	// default_ssl / default_crt / default_key settings.
	if _, err := os.Stat(configFile); errors.Is(err, os.ErrNotExist) {
		if env := os.Getenv("CONFIG_FILE"); env != "" {
			configFile = env
			log.Printf("Using config file from CONFIG_FILE: %s", configFile)
		}
	}
	if _, err := os.Stat(configFile); errors.Is(err, os.ErrNotExist) {
		// An explicit -config/CONFIG_FILE that does not exist is a mistake, not an
		// invitation to invent a config. Falling back to the embedded template would
		// run the server with TLS settings the operator never wrote while their own
		// file sits one typo away — so name the missing path and stop.
		if flagGiven("config") || os.Getenv("CONFIG_FILE") != "" {
			fmt.Printf("Config file %q not found, and it was requested explicitly. Not falling back to "+
				"the embedded template (it has its own default_ssl/default_crt settings): fix the path,\n"+
				"or drop -config to run from flags, or remove -config to extract %s.\n",
				configFile, defaultConfigFileName)
			os.Exit(1)
		}
		// -upstream is an explicit request for flag-only mode: no vhosts, one
		// wildcard listener. Extracting a template here would produce a config.json
		// whose vhosts take over, and -upstream would be silently dead — on the
		// second run onward, which is exactly how it read before.
		if flagGiven("upstream") {
			fmt.Println("Config not found; -upstream given, running in CLI-only mode " +
				"(no config file will be created).")
		} else {
			fmt.Println("Config not found. Writing embedded defaults...")

			if err := writeDefaultConfig(); err != nil {
				fmt.Printf("Failed to write config %s: %v\n", defaultConfigFileName, err)
				os.Exit(1)
			}
			// writeDefaultConfig always writes defaultConfigFileName, so that is
			// what has to be read next. Not doing so is what made the extracted
			// file inert once upon a time.
			configFile = defaultConfigFileName
			fmt.Println("Successfully wrote " + configFile)
		}
	} else {
		fmt.Println("Config found on disk. Loading...")
	}

	if jwtSecret == "" {
		if v := os.Getenv("JWT_SECRET"); v != "" {
			jwtSecret = v
			log.Println("Loaded JWT_SECRET from environment")
		}
	}

	loadConfig()

	// ---- Group vhosts by (bindAddr:port) --------------------------------
	// Vhosts that share a port are served by one http.Server → minimal RAM.
	groups := make(map[string]*portGroup)

	for i := range config.VHosts {
		vh := config.VHosts[i]

		effectivePort := vh.Port
		if effectivePort == 0 {
			effectivePort = config.Port
		}
		bindAddr := vh.BindAddr
		if bindAddr == "" {
			bindAddr = "0.0.0.0"
		}
		addr := fmt.Sprintf("%s:%d", bindAddr, effectivePort)

		grp, exists := groups[addr]
		if !exists {
			grp = &portGroup{
				addr:     addr,
				handlers: make(map[string]*vhostHandler),
			}
			groups[addr] = grp
		}

		if vh.SSLEnabled {
			grp.sslEnabled = true
		}

		h, err := createVHostHandler(vh)
		if err != nil {
			// Never register a port group with a half-configured vhost set:
			// skipping the vhost silently would leave its hostname unregistered,
			// so requests for it would fall through to the "*" catch-all (which
			// is often unauthenticated) instead of being served with auth.
			log.Fatalf("Failed to create vhost %s: %v", vh.Hostname, err)
		}

		key := canonicalHost(vh.Hostname)
		if _, dup := grp.handlers[key]; dup {
			log.Fatalf("Duplicate vhost %q on %s", key, addr)
		}
		grp.handlers[key] = h
		if vh.Hostname == "*" {
			grp.defaultHandler = h
		}

		mode := "proxy"
		if vh.StaticDir != "" {
			mode = "static"
		}
		log.Printf("Registered vhost %-30s [%-6s] auth=%-5v ssl=%-5v addr=%s",
			vh.Hostname, mode, h.requiresAuth, vh.SSLEnabled, addr)
	}

	// Refuse to start with a port whose "*" catch-all is weaker than the
	// named vhosts beside it: any request whose Host matches none of the
	// names would land on the unauthenticated catch-all and read the same
	// upstream that the named vhost protects.
	for _, grp := range groups {
		if grp.defaultHandler == nil || grp.defaultHandler.requiresAuth {
			continue
		}
		for name, h := range grp.handlers {
			if name != "*" && h.requiresAuth {
				log.Fatalf("vhost '*' on %s has authentication disabled but vhost %q on the same port requires it: "+
					"requests for any other hostname would bypass auth via the catch-all. "+
					"Enable auth on the '*' vhost, or run the protected vhost on its own port.",
					grp.addr, name)
			}
		}
	}

	// CLI-only mode: one wildcard vhost on the default port
	defaultAddr := fmt.Sprintf("0.0.0.0:%d", config.Port)
	if _, exists := groups[defaultAddr]; !exists && upstreamURL != "" {
		grp := &portGroup{
			addr:       defaultAddr,
			sslEnabled: config.DefaultSSL,
			handlers:   make(map[string]*vhostHandler),
		}
		vh := VHost{
			Hostname:    "*",
			UpstreamURL: upstreamURL,
			JWTSecret:   jwtSecret,
			SSLEnabled:  config.DefaultSSL,
			SSLCert:     config.DefaultCrt,
			SSLKey:      config.DefaultKey,
			InsecureTLS: insecureTLS,
		}
		h, err := createVHostHandler(vh)
		if err != nil {
			log.Fatalf("Failed to create default handler: %v", err)
		}
		grp.handlers["*"] = h
		grp.defaultHandler = h
		groups[defaultAddr] = grp
	}

	if len(groups) == 0 {
		log.Fatal("No vhosts configured. Provide a config file or --upstream flag.")
	}

	// A listener is either TLS or it is not — one http.Server per address cannot
	// be both. Previously any vhost with ssl_enabled set flipped the whole port
	// to TLS, so a neighbouring "ssl_enabled": false was silently ignored and
	// its traffic arrived over HTTPS anyway (and its "Secure: false" session
	// cookie was then refused by the browser). State the mode once per port.
	for _, grp := range groups {
		var on, off []string
		for name, h := range grp.handlers {
			if h.vhost.SSLEnabled {
				on = append(on, name)
			} else {
				off = append(off, name)
			}
		}
		if len(on) > 0 && len(off) > 0 {
			sort.Strings(on)
			sort.Strings(off)
			log.Fatalf("port %s mixes TLS and non-TLS vhosts — ssl_enabled=%v on %v but ssl_enabled=%v on %v: "+
				"one listener on one port serves every vhost bound to it, so the false setting is ignored. "+
				"Give the non-TLS vhost its own port, or set \"ssl_enabled\": true on all of them.",
				grp.addr, true, on, false, off)
		}
	}

	// ---- Build TLS config for each group that needs it ------------------
	for _, grp := range groups {
		if !grp.sslEnabled {
			continue
		}
		tc, err := loadTLSConfig(grp)
		if err != nil {
			log.Fatalf("TLS error for %s: %v", grp.addr, err)
		}
		grp.tlsCfg = tc
	}

	// Now every listener exists, so "would this flag be ignored?" has a true
	// answer rather than a guess.
	var tlsAddrs []string
	for _, grp := range groups {
		if grp.tlsCfg != nil {
			tlsAddrs = append(tlsAddrs, grp.addr)
		}
	}
	checkCLITLSFlags(flagsSSL && sslEnabled, flagsCert || flagsKey, tlsAddrs)

	// ---- Start one lightweight http.Server per port group ---------------
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	for _, grp := range groups {
		grp := grp
		wg.Add(1)
		go func() {
			defer wg.Done()
			runServer(ctx, grp)
		}()
	}

	wg.Wait()
	log.Println("All listeners stopped.")
}

// runServer starts an http.Server for one portGroup and shuts it down
// gracefully when ctx is cancelled.
func runServer(ctx context.Context, grp *portGroup) {
	srv := &http.Server{
		Addr:    grp.addr,
		Handler: http.HandlerFunc(grp.route),
		// ReadHeaderTimeout is the slowloris guard: it bounds the time to
		// arrive at the end of headers, and is not a body limit.
		ReadHeaderTimeout: 10 * time.Second,
		// ReadTimeout must be 0. It bounds reading the whole request, so any
		// finite value caps upload size by how fast the client can send —
		// a 30s cap makes multi-GB uploads (nginx "client_max_body_size 4G")
		// impossible. Slow-client exposure is handled by ReadHeaderTimeout
		// plus IdleTimeout.
		ReadTimeout: 0,
		// Matches nginx "proxy_read_timeout 3600": long-lived streaming and
		// LLM completion responses must not be cut off at 10 minutes.
		WriteTimeout: 1 * time.Hour,
		IdleTimeout:  120 * time.Second,
	}

	// Graceful shutdown when the root context is cancelled.
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			log.Printf("[WARN] shutdown %s: %v", grp.addr, err)
		}
	}()

	var err error
	if grp.tlsCfg != nil {
		srv.TLSConfig = grp.tlsCfg
		log.Printf("TLS listener ready on %s", grp.addr)
		err = srv.ListenAndServeTLS("", "")
	} else {
		log.Printf("Listener ready on %s", grp.addr)
		err = srv.ListenAndServe()
	}

	if err != nil && err != http.ErrServerClosed {
		log.Printf("[ERROR] %s: %v", grp.addr, err)
	}
}

// -----------------------------------------------------------------------
// Request routing (one per portGroup — shared across all its vhosts)
// -----------------------------------------------------------------------

func (grp *portGroup) route(w http.ResponseWriter, r *http.Request) {
	remoteIP := ipFromRequest(r)

	if DEBUG {
		log.Printf("[%s] %s %s%s from %s", grp.addr, r.Method, r.Host, r.URL.Path, remoteIP)
	}

	// Global IP checks
	if isIPDenied(remoteIP) {
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}
	if !isIPAllowed(remoteIP) {
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

	// Hostname-based vhost selection.
	host := canonicalHost(r.Host)
	h := grp.handlerFor(host)
	if h == nil {
		// No exact vhost, and this group has no catch-all. Do NOT route the
		// request anywhere else: the only other handler in the group is the
		// "*" catch-all, and reaching it via a near-miss hostname (a trailing
		// dot, an unexpected port form, a typo) is an authentication bypass
		// when the catch-all is unauthenticated.
		http.Error(w, fmt.Sprintf("No vhost for '%s'", host), http.StatusNotFound)
		return
	}

	// Built-in login page — serves before auth so unauthenticated browsers
	// can reach it. Matches the full path including PathBase (e.g. /myapp/__auth).
	if h.requiresAuth && r.URL.Path == loginPath(h.vhost) {
		serveLoginPage(w, r, h.vhost)
		return
	}

	// JWT auth (localhost requests bypass auth)
	if h.requiresAuth && !isLocalhost(remoteIP) {
		res, err := validateJWT(r, h)
		if err != nil {
			log.Printf("JWT [%s]: %v", h.vhost.Hostname, err)
			// API clients (non-browser or explicit token requests) get a plain 401.
			// Browser requests get a redirect to the built-in login page instead.
			if isBrowserRequest(r) {
				redirectToLogin(w, r, h.vhost)
			} else {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
			}
			return
		}
		// On first auth (token arrived via header / query param, not cookie),
		// set a session cookie so subsequent browser requests work seamlessly.
		// Errors from Set-Cookie are silently ignored — API clients that don't
		// support cookies continue working via their existing token source.
		if _, cookieErr := r.Cookie(cookieName(h.vhost)); cookieErr != nil {
			setSessionCookie(w, r, res, h.vhost)
		}
	}

	// Security headers (nginx "add_header ... always"). Exactly one value per
	// name must reach the client: when several X-Frame-Options are present
	// browsers honour the most restrictive, so a duplicate silently defeats the
	// per-vhost override.
	//
	// Static responses: nothing appends, so they are applied here.
	// Proxied responses: ReverseProxy appends the upstream's headers onto w, so
	// ModifyResponse owns them instead (it strips the upstream's copies), and
	// proxyErrorHandler covers the 502 path where ModifyResponse never runs.
	// nginx "client_max_body_size".
	if h.vhost.MaxBodyBytes > 0 {
		// Reject on the declared length first: that answers with a clean 413
		// before any body bytes are read, the way nginx does. Relying on the
		// reader alone makes net/http close the connection mid-upload, so the
		// client sees a broken pipe instead of a status code.
		if r.ContentLength > h.vhost.MaxBodyBytes {
			applySecurityHeaders(w.Header(), h.vhost)
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		// Backstop for chunked / undeclared bodies.
		r.Body = http.MaxBytesReader(w, r.Body, h.vhost.MaxBodyBytes)
	}

	if h.staticFS != nil {
		applySecurityHeaders(w.Header(), h.vhost)
		h.staticFS.ServeHTTP(w, r)
	} else {
		h.proxy.ServeHTTP(w, r)
	}
}

// canonicalHost normalises a value for vhost matching: it trims and lowercases
// the name, strips the port (including IPv6 brackets), and drops a trailing
// FQDN dot, so that "APP.example.com:8443", "app.example.com." and
// "app.example.com" all resolve to the same vhost.
func canonicalHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return ""
	}
	// SplitHostPort handles both "host:port" and "[::1]:port". If it fails the
	// value carries no port and is already just the host part.
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSpace(h)
	return strings.TrimSuffix(h, ".")
}

func (grp *portGroup) handlerFor(hostname string) *vhostHandler {
	if h, ok := grp.handlers[hostname]; ok {
		return h
	}
	return grp.defaultHandler // may be nil
}

// -----------------------------------------------------------------------
// Handler construction
// -----------------------------------------------------------------------

// resolveAuth determines the auth mode for a vhost, pre-parses the RSA
// public key from disk when RS256 is configured, and reports ambiguous or
// incomplete configurations as errors.
//
// Auth resolution FAILS CLOSED: a vhost with no auth material configured is a
// configuration error, not an instruction to serve publicly. Serving publicly
// has to be stated explicitly with "allow_insecure": true. This matters
// because config values may come from environment expansion — a missing
// ${JWT_SECRET} expands to "" and would otherwise silently expose whatever
// the vhost fronts.
func resolveAuth(vhost VHost) (authMode, *rsa.PublicKey, error) {
	hasSecret := strings.TrimSpace(vhost.JWTSecret) != ""
	hasPub := strings.TrimSpace(vhost.JWTPubFile) != ""
	hasKey := strings.TrimSpace(vhost.JWTKeyFile) != ""

	switch {
	case hasSecret && !hasPub:
		// HS256 — shared secret only. jwt_key without jwt_pub has no meaning
		// here (this server verifies, it never signs), so say so instead of
		// treating it as an ambiguous config.
		if hasKey {
			log.Printf("[WARN] vhost %s: jwt_key %q set without jwt_pub — ignored under HS256",
				vhost.Hostname, vhost.JWTKeyFile)
		}
		return authHS256, nil, nil

	case !hasSecret && hasPub:
		// RS256 — public key file required; private key file is optional
		// (proxy/static servers only need to verify, not sign)
		pemBytes, err := os.ReadFile(vhost.JWTPubFile)
		if err != nil {
			return authNone, nil, fmt.Errorf("jwt_pub %q: %v", vhost.JWTPubFile, err)
		}
		pub, err := parseRSAPublicKey(string(pemBytes))
		if err != nil {
			return authNone, nil, fmt.Errorf("jwt_pub %q: %v", vhost.JWTPubFile, err)
		}
		if hasKey {
			// Validate the private key file is readable at startup even though
			// this process only uses it for verification (future signing support).
			if _, err := os.Stat(vhost.JWTKeyFile); err != nil {
				log.Printf("[WARN] vhost %s: jwt_key %q not accessible: %v", vhost.Hostname, vhost.JWTKeyFile, err)
			}
		}
		return authRS256, pub, nil

	case !hasSecret && !hasPub && hasKey:
		// A private key alone cannot verify anything. Previously this fell into
		// the generic "ambiguous config" error and the vhost was skipped — which
		// in turn left its hostname to be served by the "*" catch-all.
		return authNone, nil, fmt.Errorf(
			"vhost %s: jwt_key requires jwt_pub (this server verifies tokens, it does not sign them) — "+
				"set jwt_pub, or set \"allow_insecure\": true to serve without authentication",
			vhost.Hostname)

	case !hasSecret && !hasPub && !hasKey:
		if vhost.AllowInsecure {
			log.Printf("[WARN] vhost %s: allow_insecure=true and no jwt_secret/jwt_pub — serving WITHOUT authentication",
				vhost.Hostname)
			return authNone, nil, nil
		}
		return authNone, nil, fmt.Errorf(
			"vhost %s: no jwt_secret or jwt_pub configured — refusing to start. "+
				"Set jwt_secret (HS256) or jwt_pub (RS256); if a value came from ${ENV}, that variable is unset. "+
				"To serve this vhost publicly on purpose, set \"allow_insecure\": true",
			vhost.Hostname)

	default:
		// Ambiguous: jwt_secret together with jwt_pub and/or jwt_key
		return authNone, nil, fmt.Errorf(
			"vhost %s: ambiguous auth config — set either jwt_secret (HS256) or jwt_pub+jwt_key (RS256), not both",
			vhost.Hostname,
		)
	}
}

func createVHostHandler(vhost VHost) (*vhostHandler, error) {
	// Normalise PathBase once at startup so all comparisons are consistent.
	vhost.PathBase = normPathBase(vhost.PathBase)

	mode, rsaPub, err := resolveAuth(vhost)
	if err != nil {
		return nil, err
	}

	var h *vhostHandler
	if vhost.StaticDir != "" {
		h, err = createStaticHandler(vhost)
	} else {
		h, err = createProxyHandler(vhost)
	}
	if err != nil {
		return nil, err
	}

	h.auth = mode
	h.rsaPub = rsaPub
	h.requiresAuth = mode != authNone
	return h, nil
}

// -----------------------------------------------------------------------
// Reverse proxy helpers
// -----------------------------------------------------------------------

// errFlagKey carries a per-request "failure already reported" flag through the
// request context so ErrorHandler is idempotent. ReverseProxy hands ErrorHandler
// the inbound request, so the flag stored in route() is visible on every call.
type errFlagKey struct{}

type errorFlag struct {
	mu   sync.Mutex
	done bool
}

func (e *errorFlag) reported() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.done
}

func (e *errorFlag) setReported() {
	e.mu.Lock()
	e.done = true
	e.mu.Unlock()
}

// proxyErrorHandler reports an upstream failure as 502 exactly once.
// ReverseProxy can invoke ErrorHandler more than once for a single request —
// notably when the failure surfaces while the response body is being copied
// after headers have already been written. A second write makes net/http log
// "superfluous response.WriteHeader call" and turns the client's response into
// a 500 stacked on the 502, hiding the real cause.
// defaultSecurityHeaders are applied to every response unless a vhost
// overrides them via "response_headers".
var defaultSecurityHeaders = map[string]string{
	"X-Frame-Options":        "DENY",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy":        "same-origin",
}

// overridableSecurityHeaders is a fixed-order list (map iteration is random)
// so emitted header order is stable.
var overridableSecurityHeaders = []string{
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
}

// effectiveSecurityHeader returns the value a vhost wants for a security
// header, case-insensitively honouring its "response_headers" override.
func effectiveSecurityHeader(vhost VHost, name string) string {
	for k, v := range vhost.ResponseHeaders {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return defaultSecurityHeaders[name]
}

// applySecurityHeaders writes the effective security header set into h.
func applySecurityHeaders(h http.Header, vhost VHost) {
	for _, n := range overridableSecurityHeaders {
		h.Set(n, effectiveSecurityHeader(vhost, n))
	}
	for k, v := range vhost.ResponseHeaders {
		h.Set(k, v)
	}
}

func proxyErrorHandler(vhost VHost) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("Proxy error [%s]: %v", vhost.Hostname, err)
		ef, _ := r.Context().Value(errFlagKey{}).(*errorFlag)
		if ef != nil && ef.reported() {
			log.Printf("Proxy error [%s]: response already started, cannot send 502", vhost.Hostname)
			return
		}
		if ef != nil {
			ef.setReported()
		}
		// ModifyResponse does not run on this path, so apply them here.
		applySecurityHeaders(w.Header(), vhost)
		// A body over "max_body_bytes" surfaces here as a copy error. nginx
		// answers "client_max_body_size" with 413, so report that, not 502.
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}
}

func createProxyHandler(vhost VHost) (*vhostHandler, error) {
	log.Printf("Creating createProxyHandler for VHOST %s => %s\n", vhost.Hostname, vhost.UpstreamURL)
	if vhost.UpstreamURL == "" {
		return nil, fmt.Errorf("upstream_url required for proxy mode")
	}
	targetURL, err := url.Parse(vhost.UpstreamURL)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %v", err)
	}

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			// nginx "proxy_connect_timeout 5s" on the signing vhost.
			Timeout:   proxyConnectTimeout(vhost),
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          500,
		MaxIdleConnsPerHost:   200,
		MaxConnsPerHost:       200,
		ResponseHeaderTimeout: proxyResponseTimeout(vhost),
		IdleConnTimeout:       180 * time.Second,
		TLSHandshakeTimeout:   20 * time.Second,
		ExpectContinueTimeout: 10 * time.Second,
	}

	// Never negotiate SSLv3/TLS1.0/1.1 to an upstream, and never rely on Go's
	// automatic HTTP/2 upgrade for a self-signed upstream: Go's http2 transport
	// logs its own panics through Transport.ErrorLog with a bogus stream ID.
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	if vhost.InsecureTLS {
		log.Printf("VHOST %s enable InsecureTLS for upstream %s\n", vhost.Hostname, vhost.UpstreamURL)
		tr.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec
	}
	// Allow to use IP in the Upstream URL but sending hostname
	if vhost.UpstreamHost != "" {
		tr.TLSClientConfig.ServerName = vhost.UpstreamHost
	}

	log.Printf("Proxy from %s => %s\n", vhost.Hostname, vhost.UpstreamURL)

	// Use Rewrite instead of the deprecated Director.
	// Rewrite runs on the outbound copy of the request, so:
	//   - hop-by-hop headers are already stripped before Rewrite is called
	//   - inbound X-Forwarded-* headers are NOT copied to preq.Out by default,
	//     preventing client IP-spoofing; we reconstruct them explicitly via
	//     SetXForwarded() and then add our own accurate X-Real-IP.
	proxy := &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport:     tr,
		Rewrite: func(preq *httputil.ProxyRequest) {
			// Point the outbound request at the upstream.
			preq.SetURL(targetURL)
			// Rewrite() clears Host; restore it to the upstream host so that
			// virtual hosting on the upstream side works correctly.
			if vhost.UpstreamHost != "" {
				// log.Printf("Upstream host is set for vhost %s - upstream %s - set to %s\n", vhost.Hostname, vhost.UpstreamURL, vhost.UpstreamHost)
				preq.Out.Host = vhost.UpstreamHost
			} else {
				preq.Out.Host = targetURL.Host
			}

			// Strip PathBase so the upstream sees a clean "/" root.
			// (Static mode handles this via StripPrefix instead.)
			if pb := vhost.PathBase; pb != "" {
				stripped := strings.TrimPrefix(preq.Out.URL.Path, pb)
				if stripped == "" {
					stripped = "/"
				}
				preq.Out.URL.Path = stripped
				if preq.Out.URL.RawPath != "" {
					raw := strings.TrimPrefix(preq.Out.URL.RawPath, pb)
					if raw == "" {
						raw = "/"
					}
					preq.Out.URL.RawPath = raw
				}
			}

			// Populate X-Forwarded-Host / X-Forwarded-Proto from the verified
			// inbound connection data (not from client headers).
			preq.SetXForwarded()

			// X-Forwarded-For: REPLACE with the TCP peer address, matching
			// nginx "proxy_set_header X-Forwarded-For $remote_addr".
			// SetXForwarded appends the peer to any client-supplied list, so
			// an inbound "X-Forwarded-For: 1.2.3.4" would reach the upstream
			// as "1.2.3.4, <peer>" — an upstream that reads the first entry
			// trusts a forged IP. This listener is the edge, so no inbound
			// XFF is trusted.
			preq.Out.Header.Set("X-Forwarded-For", ipFromRequest(preq.In))

			// Overwrite X-Forwarded-Host with the original Host header value
			// (SetXForwarded uses req.Host which may already be correct, but
			// being explicit avoids any ambiguity).
			preq.Out.Header.Set("X-Forwarded-Host", preq.In.Host)

			// X-Real-IP derived from the actual TCP remote address — immune to
			// spoofing because we never read it from an inbound header.
			preq.Out.Header.Set("X-Real-IP", ipFromRequest(preq.In))

			// Custom headers defined in the vhost config.
			for k, v := range vhost.CustomHeaders {
				preq.Out.Header.Set(k, v)
			}
			if DEBUG {
				log.Printf("Rewrite [%s] → %s%s", vhost.Hostname, targetURL.Host, preq.Out.URL.Path)
			}
		},
		ErrorHandler: proxyErrorHandler(vhost),
	}

	// Response headers, applied on the way out. Set after ServeHTTP would have
	// written them, so an upstream header of the same name is overridden —
	// matching nginx "add_header ... always".
	// Guarantee exactly one value for each security header. The proxy appends
	// upstream headers to the ones route() already set, so two X-Frame-Options
	// values would reach the client and browsers honour the strictest one.
	// Strip those names from the upstream response and re-assert the effective
	// (config-overridden) value.
	proxy.ModifyResponse = func(resp *http.Response) error {
		for _, n := range overridableSecurityHeaders {
			resp.Header.Del(n)
			resp.Header.Set(n, effectiveSecurityHeader(vhost, n))
		}
		for k, v := range vhost.ResponseHeaders {
			resp.Header.Set(k, v)
		}
		return nil
	}

	return &vhostHandler{
		vhost: vhost,
		proxy: proxy,
		// requiresAuth / auth / rsaPub are set by createVHostHandler
	}, nil
}

// proxyResponseTimeout is the transport's ResponseHeaderTimeout for a vhost —
// the time allowed for an upstream to start responding (nginx
// "proxy_read_timeout"). Defaults to 5 minutes; raise it per-vhost with
// "proxy_timeout_seconds" for slow endpoints such as LLM completion APIs.
// proxyConnectTimeout is the dial timeout for a vhost (nginx
// "proxy_connect_timeout"). Defaults to 30s.
func proxyConnectTimeout(vhost VHost) time.Duration {
	if vhost.ConnectTimeoutSeconds > 0 {
		return time.Duration(vhost.ConnectTimeoutSeconds) * time.Second
	}
	return 30 * time.Second
}

func proxyResponseTimeout(vhost VHost) time.Duration {
	if vhost.ProxyTimeoutSeconds > 0 {
		return time.Duration(vhost.ProxyTimeoutSeconds) * time.Second
	}
	return 5 * time.Minute
}

func createStaticHandler(vhost VHost) (*vhostHandler, error) {
	info, err := os.Stat(vhost.StaticDir)
	if err != nil {
		return nil, fmt.Errorf("static_dir %q: %v", vhost.StaticDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("static_dir %q is not a directory", vhost.StaticDir)
	}

	fs := http.FileServer(http.Dir(vhost.StaticDir))

	// Use a per-vhost ServeMux registered at the full route path (pathBase+"/").
	// This mirrors the reference implementation exactly:
	//   mux.Handle(routePath, http.StripPrefix(stripPrefix, fileServer))
	//
	// Because the mux pattern includes PathBase, http.ServeMux sets r.URL.Path
	// correctly before FileServer sees it, so all generated hrefs and redirects
	// already include PathBase — no response rewriting needed.
	routePath := vhost.PathBase + "/"
	stripPrefix := vhost.PathBase
	if vhost.StaticStripPath != "" {
		// Explicit override takes full control.
		routePath = vhost.StaticStripPath + "/"
		stripPrefix = vhost.StaticStripPath
	}

	log.Printf("Static [%s] routePath=%q stripPrefix=%q dir=%q", vhost.Hostname, routePath, stripPrefix, vhost.StaticDir)

	fileHandler := http.StripPrefix(stripPrefix, fs)

	if vhost.StaticFallback != "" {
		staticDir := vhost.StaticDir
		fallback := strings.TrimPrefix(vhost.StaticFallback, "/")
		inner := fileHandler
		fileHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := strings.TrimPrefix(r.URL.Path, stripPrefix)
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}

			full := filepath.Join(staticDir, p)

			f, err := os.Open(full)
			if err == nil {
				info, _ := f.Stat()
				f.Close()

				if !info.IsDir() {
					inner.ServeHTTP(w, r)
					return
				}
			}

			http.ServeFile(w, r, filepath.Join(staticDir, fallback))
		})
		// fileHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 	// Derive on-disk path from the already-stripped URL.
		// 	p := strings.TrimPrefix(r.URL.Path, stripPrefix)
		// 	if !strings.HasPrefix(p, "/") {
		// 		p = "/" + p
		// 	}
		// 	if _, serr := os.Stat(staticDir + p); os.IsNotExist(serr) {
		// 		http.ServeFile(w, r, staticDir+"/"+fallback)
		// 		return
		// 	}
		// 	inner.ServeHTTP(w, r)
		// })
	}

	return &vhostHandler{
		vhost: vhost,
		// fileHandler, not the bare StripPrefix result: the fallback wrapper is
		// what honours static_fallback, and it already wraps StripPrefix.
		// Assigning StripPrefix(stripPrefix, fs) here silently discarded the
		// wrapper and turned every SPA route into a 404.
		staticFS: fileHandler,
		// requiresAuth / auth / rsaPub are set by createVHostHandler
	}, nil
}

// -----------------------------------------------------------------------
// TLS — one config per portGroup
//
// Certificates are never generated, discovered, or written. See loadTLSConfig.
// -----------------------------------------------------------------------

// loadTLSConfig loads the certificates this port group's config explicitly
// names and builds its *tls.Config.
//
// There is NO self-signed fallback and NO cert discovery: every cert served on
// this listener is one the config named, and every cert the config names must
// load — otherwise the process exits. The fallback this replaces would, the
// moment any vhost's cert failed to load, generate a throwaway key pair and
// WRITE it over default_crt/default_key. That is what made "set the cert"
// impossible: the real files were silently clobbered at first startup, every
// later start re-generated a new pair, and the browser kept rejecting a cert
// nobody had asked for. It also hid which cert file was broken behind a
// [WARN] and a working-looking listener.
func loadTLSConfig(grp *portGroup) (*tls.Config, error) {
	// A vhost that asks for TLS must name the cert it wants, or the config must
	// name one globally in default_crt/default_key. Silence here used to mean
	// "serve a generated cert"; it now means "startup failure".
	for _, h := range grp.handlers {
		if !h.vhost.SSLEnabled {
			continue
		}
		if h.vhost.SSLCert == "" || h.vhost.SSLKey == "" {
			if config.DefaultCrt == "" || config.DefaultKey == "" {
				// Say exactly which names are missing, on both levels. "default_crt
				// is set but default_key is not" reads very differently from
				// "neither exists" when you are staring at a failed startup.
				var want []string
				if h.vhost.SSLCert == "" {
					want = append(want, "\"ssl_cert\"")
				}
				if h.vhost.SSLKey == "" {
					want = append(want, "\"ssl_key\"")
				}
				var also []string
				if config.DefaultCrt == "" {
					also = append(also, "default_crt")
				}
				if config.DefaultKey == "" {
					also = append(also, "default_key")
				}
				return nil, fmt.Errorf(
					"vhost %q on %s: \"ssl_enabled\": true but %s missing, and %s missing too — "+
						"refusing to start rather than generating a certificate. Name the cert "+
						"on this vhost, or set both of default_crt and default_key",
					h.vhost.Hostname, grp.addr, strings.Join(want, " and "),
					strings.Join(also, " and "))
			}
		}
	}

	var certs []tls.Certificate
	var defaultCert *tls.Certificate
	sniMap := make(map[string]*tls.Certificate)

	// A half-set default pair is always a mistake, even if every vhost happens
	// to name its own cert — in which case the stray half would be silently
	// ignored, which is exactly the class of behaviour being removed.
	if (config.DefaultCrt == "") != (config.DefaultKey == "") {
		set, half, val := "default_crt", "default_key", config.DefaultCrt
		if config.DefaultKey != "" {
			set, half, val = "default_key", "default_crt", config.DefaultKey
		}
		return nil, fmt.Errorf("%s: %s is set (%q) but %s is not — a key pair needs both. "+
			"Set both or neither", grp.addr, set, val, half)
	}

	// default_crt/default_key is the fallback for a vhost that names no cert of
	// its own. A vhost that does name one never gets the default swapped in.
	if config.DefaultCrt != "" && config.DefaultKey != "" {
		c, err := tls.LoadX509KeyPair(config.DefaultCrt, config.DefaultKey)
		if err != nil {
			return nil, fmt.Errorf("default_crt/default_key (%q, %q): %w",
				config.DefaultCrt, config.DefaultKey, err)
		}
		certs = append(certs, c)
		defaultCert = &certs[len(certs)-1]
		log.Printf("TLS default cert %s + %s [%s]",
			config.DefaultCrt, config.DefaultKey, certFileSummary(config.DefaultCrt))
	}

	// Per-vhost certs, keyed for SNI by the hostname as routing matches it.
	for _, h := range grp.handlers {
		vh := h.vhost
		if !vh.SSLEnabled || vh.SSLCert == "" || vh.SSLKey == "" {
			continue
		}
		c, err := tls.LoadX509KeyPair(vh.SSLCert, vh.SSLKey)
		if err != nil {
			return nil, fmt.Errorf("vhost %q on %s: ssl_cert/ssl_key (%q, %q): %w",
				vh.Hostname, grp.addr, vh.SSLCert, vh.SSLKey, err)
		}
		log.Printf("TLS cert for %s: %s + %s [%s]",
			vh.Hostname, vh.SSLCert, vh.SSLKey, certFileSummary(vh.SSLCert))
		if vh.SSLCert == config.DefaultCrt && vh.SSLKey == config.DefaultKey && defaultCert != nil {
			continue // already loaded and registered as the default
		}
		certs = append(certs, c)
		ce := &certs[len(certs)-1]
		if defaultCert == nil {
			defaultCert = ce
		}
		if vh.Hostname != "*" {
			sniMap[canonicalHost(vh.Hostname)] = ce
		}
	}

	if defaultCert == nil {
		// Unreachable given the checks above; kept so a future caller cannot
		// reintroduce a cert-less TLS listener by accident.
		return nil, fmt.Errorf("%s: TLS is enabled but no certificate is configured — refusing to "+
			"start rather than generating a self-signed one", grp.addr)
	}

	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		Certificates: certs,
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if info.ServerName != "" {
				if c, ok := sniMap[canonicalHost(info.ServerName)]; ok {
					return c, nil
				}
			}
			return defaultCert, nil
		},
	}, nil
}

// certFileSummary describes a certificate file for the startup log — subject /
// SANs and expiry — so an operator can see at a glance which cert actually got
// loaded, instead of discovering it from a browser warning. The leaf (first PEM
// block) of a chain file is what gets described. Errors are reported inline
// rather than returned: the cert has already loaded successfully, and a summary
// is not worth failing startup over.
func certFileSummary(certFile string) string {
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return "unreadable: " + err.Error()
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return "no PEM CERTIFICATE block"
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "unparsable: " + err.Error()
	}
	names := crt.DNSNames
	if len(names) == 0 && crt.Subject.CommonName != "" {
		names = []string{crt.Subject.CommonName}
	}
	subject := "(no subject)"
	if len(names) > 0 {
		subject = strings.Join(names, ",")
	}
	return fmt.Sprintf("subject=%s not_after=%s", subject, crt.NotAfter.UTC().Format("2006-01-02"))
}

// expandEnvString substitutes ${NAME} and $NAME references in one already
// extracted YAML scalar, and — unlike os.ExpandEnv — reports a referenced-but-
// unset variable as an error instead of silently substituting "".
//
// Silently substituting "" is what turns a missing ${JWT_SECRET} into a
// publicly reachable vhost (auth material becomes empty → no authentication),
// so an unset reference must be loud.
//
// This works on a single value, not on a file: see expandEnvInNode for why
// running it over the raw bytes of a YAML document is the wrong layer.
//
// Supported forms:
//
//	${NAME}            value of NAME, error if unset/empty
//	${NAME:-fallback}  value of NAME, or fallback when unset/empty
//	$NAME              bare form, same rules as ${NAME}
//	$$                 a literal '$' (escape for values like passwords or regexes)
//
// A '$' followed by something that cannot start a name is left untouched, so
// ordinary text like "cost is 5$" is preserved.
func expandEnvString(data []byte) ([]byte, error) {
	var errOnce error
	out := make([]byte, 0, len(data))

	for i := 0; i < len(data); {
		if data[i] != '$' {
			out = append(out, data[i])
			i++
			continue
		}

		// $$ → literal '$'
		if i+1 < len(data) && data[i+1] == '$' {
			out = append(out, '$')
			i += 2
			continue
		}

		// ${NAME} or ${NAME:-default}
		if i+1 < len(data) && data[i+1] == '{' {
			end := bytes.IndexByte(data[i:], '}')
			if end < 0 {
				return nil, fmt.Errorf("unterminated ${ at offset %d", i)
			}
			end += i // absolute index of '}'
			body := string(data[i+2 : end])

			name, fallback, hasDefault := strings.Cut(body, ":-")
			if name == "" {
				return nil, fmt.Errorf("empty variable name at offset %d", i)
			}
			if err := validateEnvName(name); err != nil {
				return nil, fmt.Errorf("%w at offset %d", err, i)
			}

			val, ok := os.LookupEnv(name)
			switch {
			case ok && val != "":
				out = append(out, val...)
			case hasDefault:
				out = append(out, fallback...)
			default:
				// Record the first error but keep scanning so we can report
				// every missing variable at once.
				if errOnce == nil {
					errOnce = fmt.Errorf("environment variable %s is not set (in the value at position %d)", name, i)
				}
				// Emit nothing; the error is fatal before unmarshal anyway.
			}
			i = end + 1
			continue
		}

		// $NAME (bare)
		if i+1 < len(data) && isNameStart(data[i+1]) {
			j := i + 1
			for j < len(data) && isNameChar(data[j]) {
				j++
			}
			name := string(data[i+1 : j])
			val, ok := os.LookupEnv(name)
			if !ok || val == "" {
				if errOnce == nil {
					errOnce = fmt.Errorf("environment variable %s is not set (in the value at position %d)", name, i)
				}
			} else {
				out = append(out, val...)
			}
			i = j
			continue

		}

		// Not a reference (e.g. "5$" or "$-"): leave as-is.
		out = append(out, data[i])
		i++
	}

	return out, errOnce
}

// decodeConfig parses one config document into cfg.
//
// The format is YAML, which is a superset of JSON — so an existing .json file
// still parses, through the same `yaml` tags and therefore the same key names.
// .json is accepted by extension only so a legacy file is never silently
// ignored; the name is irrelevant to parsing.
//
// Three properties are enforced rather than assumed, each because the default
// YAML behaviour is a silent misconfiguration:
//
//  1. Unknown keys are rejected (equivalent of json DisallowUnknownFields).
//     "static_404: index.html" must not parse into a vhost that quietly has no
//     SPA fallback.
//  2. Exactly one document. "port: 1\n---\nport: 2" parses as the first
//     document and the rest of the file is discarded with no error at all.
//  3. Integers must not have a leading zero. In YAML 0443 is octal 291, while
//     in JSON and nginx and every operator's mental model it is 443. Accepting
//     it would bind the wrong port in total silence.
func decodeConfig(cfg *Config, data []byte) error {
	// Parse to a node tree rather than straight into the struct. The tree is
	// what makes the rest of this possible: it keeps comments separate from
	// values so ${ENV} expansion cannot rewrite documentation, it keeps anchors
	// and merge keys intact through a re-marshal, and it records line numbers,
	// which every message below depends on.
	root, err := parseSingleDocument(data)
	if err != nil {
		return err
	}
	doc := root.Content[0]
	// A file holding nothing but comments parses to a null document; the typed
	// decode below would accept it as a zero Config, i.e. no vhosts at all.
	if doc.Tag == "!!null" {
		return emptyFileError
	}

	// Key names are checked on this original tree, before expansion, because
	// that is the only version whose line numbers match the file the operator
	// has open. Expansion cannot change a key name, so nothing is missed.
	if err := checkUnknownFields(root, reflect.TypeOf(Config{}), ""); err != nil {
		return err
	}

	// Hand-typed octals, with accurate line context.
	if err := rejectImplicitlyBasedInts(root, ""); err != nil {
		return err
	}

	// Expand ${ENV}, then re-parse. The re-parse is not redundant: a value like
	// port: ${PORT} is a plain string to the parser until it has been
	// substituted, and only a fresh parse re-derives the scalar tags so that
	// "8080" can land in an int field. It also means a value fetched from the
	// environment is subject to the same octal check as one typed into the file.
	if err := expandEnvInNode(root); err != nil {
		return err
	}
	expanded, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}

	var expandedRoot yaml.Node
	if err := yaml.Unmarshal(expanded, &expandedRoot); err != nil {
		return err
	}
	if err := rejectImplicitlyBasedInts(&expandedRoot, ""); err != nil {
		return fmt.Errorf("%w (note: the value may have come from an environment variable, "+
			"where nobody typed a leading zero)", err)
	}

	// Decode the re-parsed tree, not the original one. In the original, a value
	// like port: ${PORT} was a plain string to the parser and keeps that tag
	// even after substitution, so it would fail to land in an int field; the
	// re-parse is what gives it the tag its substituted content deserves.
	// Decoding also resolves merge keys, so a vhost that inherited its settings
	// through "<<: *defaults" is treated exactly as if they were written out.
	if len(expandedRoot.Content) == 0 {
		return emptyFileError
	}
	return expandedRoot.Content[0].Decode(cfg)
}

var (
	emptyFileError       = errors.New("file is empty")
	expansionFailedError = errors.New("environment variable expansion failed")
	multiDocumentError   = errors.New("contains more than one YAML document (a \"---\" line); " +
		"only the first would be used and the rest silently ignored")
)

// rejectImplicitlyBasedInts refuses plain integers written with a leading zero.
//
// YAML resolves 0443 to octal 291 and 0777 to 511. That is a real, documented
// difference from JSON, from nginx's "listen 0443", and from what anyone typing
// it means — and it is applied with no warning. Quoting ('0443') is not a
// workaround: a quoted string does not decode into an int, so the field simply
// fails to parse, which is the correct outcome.
func rejectImplicitlyBasedInts(n *yaml.Node, path string) error {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := rejectImplicitlyBasedInts(c, path); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		// Content is [key0, value0, key1, value1, ...]
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, val := n.Content[i], n.Content[i+1]
			child := path + "." + key.Value
			if strings.TrimPrefix(child, ".") == "" {
				child = key.Value
			}
			if err := rejectImplicitlyBasedInts(val, child); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			if err := rejectImplicitlyBasedInts(c, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		// Tagged !!int by the parser. Only a plain (unquoted) scalar can be an
		// octal literal, and only a leading zero makes it one; 0x/0o/0b are
		// explicit bases and mean what they say.
		if n.Tag == "!!int" && n.Style == 0 && isLeadingZeroInt(n.Value) {
			return fmt.Errorf("%s: %q is read as %s in YAML (a leading zero means octal); "+
				"write %s if you meant decimal",
				path, n.Value, decimalOrUnknown(n.Value), strings.TrimLeft(n.Value, "0"))
		}
	}
	return nil
}

// isLeadingZeroInt reports whether text is a plain decimal-looking integer with
// a leading zero, i.e. the one YAML reads as a different number than it looks.
func isLeadingZeroInt(text string) bool {
	s := text
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	if len(s) < 2 || s[0] != '0' {
		return false
	}
	switch s[1] {
	case 'x', 'X', 'o', 'O', 'b', 'B':
		return false // explicit base, unambiguous
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// decimalOrUnknown renders what YAML will make of a leading-zero literal, so
// the message can say "0443 is read as 291" rather than merely objecting.
func decimalOrUnknown(text string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(text, "+"), "-")
	n, err := strconv.ParseInt(s, 8, 64)
	if err != nil {
		return "a different number"
	}
	if strings.HasPrefix(text, "-") {
		n = -n
	}
	return fmt.Sprintf("%d", n)
}

// validateEnvName rejects anything that is not a plausible shell variable name.
// A typo like ${JWT-SECRET} should be a hard error rather than a no-op.
func validateEnvName(s string) error {
	if !isNameStart(s[0]) {
		return fmt.Errorf("invalid variable name ${%s}", s)
	}
	for i := 1; i < len(s); i++ {
		if !isNameChar(s[i]) {
			return fmt.Errorf("invalid variable name ${%s}", s)
		}
	}
	return nil
}

func isNameStart(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isNameChar(b byte) bool {
	return isNameStart(b) || (b >= '0' && b <= '9')
}

// -----------------------------------------------------------------------
// Config loading
// -----------------------------------------------------------------------

func loadConfig() {
	// What the operator explicitly typed. flagGiven distinguishes "--ssl=false"
	// and "no --ssl" — and, critically, "--cert=x" from "no --cert".
	sslFlagSet, certFlagSet, keyFlagSet, portFlagSet :=
		flagGiven("ssl"), flagGiven("cert"), flagGiven("key"), flagGiven("port")

	// Decode into a ZERO Config, never into the global one. The old code seeded
	// config.DefaultSSL/DefaultCrt/DefaultKey from the flags and then json-decoded
	// the file over the top of them — and json leaves fields the file omits
	// untouched. So a config file with no "default_ssl" key silently inherited
	// --ssl, and more importantly the reverse: the flags appeared to be honoured
	// while nothing in the loaded file actually requested TLS, and the vhosts
	// section — which is what really picks the listeners — decided everything.
	var file Config
	data, err := os.ReadFile(configFile)
	switch {
	case err == nil:
		// Parsing performs the ${ENV} expansion too, on values only. Reporting
		// the two failures apart is deliberate: a missing variable is an
		// operational mistake to fix in the environment, not in the file.
		if err := decodeConfig(&file, data); err != nil {
			if errors.Is(err, expansionFailedError) {
				log.Fatalf("Failed to expand config %s: %v", configFile, err)
			}
			log.Fatalf("Failed to parse config %s: %v", configFile, err)
		}
	case errors.Is(err, os.ErrNotExist):
		log.Printf("Config file %s not found — CLI flags only", configFile)
	default:
		// A permission error or EIO is not "no config": continuing here would
		// start the server with CLI defaults while the operator believes their
		// carefully configured file is in force.
		log.Fatalf("Config file %s: %v", configFile, err)
	}

	// Precedence is stated once, in one direction: an explicit flag wins over the
	// file, the file wins over the built-in default. Anything not explicitly given
	// simply does not override.
	config = file
	if portFlagSet || config.Port == 0 {
		// Explicit --port wins; a file that omitted "port" (or no file at all)
		// falls back to the flag's default. Leaving it 0 would make the listener
		// bind an ephemeral port while the operator expects 8080.
		config.Port = port
	}
	if sslFlagSet {
		config.DefaultSSL = sslEnabled
	}
	if certFlagSet {
		config.DefaultCrt = sslCert
	}
	if keyFlagSet {
		config.DefaultKey = sslKey
	}

	log.Printf("Loaded config: %s", config.String())

	// Carried to main(), where the listeners actually exist. Checking the flags
	// here would mean guessing which listeners get built; guessing wrong in the
	// permissive direction reproduces the silent-override this is meant to catch.
	flagsSSL, flagsCert, flagsKey = sslFlagSet, certFlagSet, keyFlagSet
}

// flagGiven reports whether a flag was actually passed on the command line, as
// opposed to left at its zero value. Without this, "--ssl=false" and "no --ssl"
// are indistinguishable, and a half-specified TLS request (--cert with no
// --key) cannot be told apart from the default of both being empty.
func flagGiven(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// checkCLITLSFlags rejects command-line TLS options that would otherwise be
// discarded without a word.
//
// The old code copied the flags into DefaultSSL/DefaultCrt/DefaultKey and then
// let the config file's "vhosts" decide everything, so
//
//	-config=config.json --ssl --cert=real.crt --key=real.key
//
// started a PLAIN HTTP listener and never mentioned the certificates. An
// operator who believes the flags were honoured ships plaintext on 443. Now:
// either the flag takes effect, or the process says why it cannot.
// checkCLITLSFlags rejects TLS flags that would be discarded without a word.
//
// It covers only the two cases nothing else catches. An incomplete or mismatched
// cert/key pair is already fatal in loadTLSConfig, which reports the exact vhost
// and files involved — repeating that here would just give a worse message.
//
//  1. --ssl requested, but no listener ends up with TLS. The flag would be
//     dropped and every vhost on that port would serve plaintext.
//  2. --cert/--key named, but no listener ends up with TLS, so the certificate
//     files would never be read from disk.
//
// tlsAddrs is the set of addresses that actually got a *tls.Config. Anything that
// got one is serving the certificates this process loaded, so the flags are
// honoured and there is nothing to report.
func checkCLITLSFlags(sslWanted, certKeyGiven bool, tlsAddrs []string) {
	if len(tlsAddrs) > 0 {
		return
	}
	if sslWanted {
		log.Fatalf("--ssl was given but no listener has TLS enabled, so the flag would be ignored and " +
			"every vhost would serve PLAIN TEXT over HTTP. Set \"ssl_enabled\": true on the vhost(s) that " +
			"should serve HTTPS and name their ssl_cert/ssl_key (or default_crt/default_key). To run one " +
			"TLS listener from the command line alone, drop -config and use -upstream.")
	}
	if certKeyGiven {
		log.Fatalf("--cert/--key were given but no listener has TLS enabled, so the certificate files " +
			"would never be read from disk. Add --ssl, or set \"default_ssl\": true / " +
			"\"ssl_enabled\": true on a vhost in the config.")
	}
}

// -----------------------------------------------------------------------
// JWT validation
// -----------------------------------------------------------------------

// cookieName returns the session cookie name for a vhost,
// falling back to "jwt_session" when not configured.
func cookieName(vhost VHost) string {
	if vhost.SessionCookieName != "" {
		return vhost.SessionCookieName
	}
	return "jwt_session"
}

// normPathBase ensures PathBase has a leading slash and no trailing slash,
// e.g. "" → "", "myapp" → "/myapp", "/myapp/" → "/myapp".
// Called once at startup so every path comparison is consistent.
func normPathBase(s string) string {
	if s == "" {
		return ""
	}
	s = strings.TrimRight(s, "/")
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return s
}

// loginPath returns the absolute path of the built-in login page for a vhost,
// respecting the vhost's PathBase prefix.
func loginPath(vhost VHost) string {
	return vhost.PathBase + "/__auth"
}

// jwtResult carries the validated token string, its parsed form, and the
// expiry time extracted from the mandatory "exp" claim.
type jwtResult struct {
	raw    string
	token  *jwt.Token
	expiry time.Time
}

// extractTokenString looks for a JWT in (priority order):
//  1. Session cookie (name configured per-vhost, default "jwt_session")
//  2. Authorization: Bearer <token>
//  3. ?access_token= query parameter
func extractTokenString(r *http.Request, vhost VHost) string {
	if c, err := r.Cookie(cookieName(vhost)); err == nil && c.Value != "" {
		return c.Value
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	return r.URL.Query().Get("access_token")
}

// parseRSAPublicKey parses a PEM-encoded RSA public key (PKIX or PKCS#1).
func parseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	switch block.Type {
	case "PUBLIC KEY": // PKIX / SubjectPublicKeyInfo
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ParsePKIXPublicKey: %v", err)
		}
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("not an RSA public key")
		}
		return rsaPub, nil
	case "RSA PUBLIC KEY": // PKCS#1
		return x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}

// validateJWT validates the JWT from the request and returns a jwtResult.
// It enforces:
//   - correct signing method (HS256 or RS256 based on resolved authMode)
//   - presence and validity of the "exp" claim
func validateJWT(r *http.Request, h *vhostHandler) (*jwtResult, error) {
	raw := extractTokenString(r, h.vhost)
	if raw == "" {
		return nil, fmt.Errorf("no token provided")
	}

	// Choose the key-func based on the pre-resolved auth mode.
	var keyFunc jwt.Keyfunc
	switch h.auth {
	case authHS256:
		keyFunc = func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("expected HS256, got %v", t.Header["alg"])
			}
			return []byte(h.vhost.JWTSecret), nil
		}
	case authRS256:
		// rsaPub was parsed from disk at startup — zero allocation per request.
		pub := h.rsaPub
		keyFunc = func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("expected RS256, got %v", t.Header["alg"])
			}
			return pub, nil
		}
	default:
		// authNone should never reach here (route() guards on requiresAuth),
		// but be defensive.
		return nil, fmt.Errorf("auth not configured for this vhost")
	}

	parsed, err := jwt.Parse(raw,
		keyFunc,
		jwt.WithExpirationRequired(), // "exp" claim is mandatory
		jwt.WithIssuedAt(),           // reject tokens with future iat
	)
	if err != nil {
		return nil, err
	}
	if !parsed.Valid {
		return nil, fmt.Errorf("token invalid")
	}

	// Extract expiry from the validated claims.
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("unexpected claims type")
	}
	expVal, ok := claims["exp"]
	if !ok {
		return nil, fmt.Errorf("missing exp claim")
	}
	expFloat, ok := expVal.(float64)
	if !ok {
		return nil, fmt.Errorf("exp claim is not a number")
	}
	expiry := time.Unix(int64(expFloat), 0)
	if time.Now().After(expiry) {
		return nil, fmt.Errorf("token expired")
	}

	if DEBUG {
		log.Printf("JWT valid [%s] exp=%s claims=%+v", h.vhost.Hostname, expiry.UTC(), claims)
	}

	return &jwtResult{raw: raw, token: parsed, expiry: expiry}, nil
}

// setSessionCookie writes the JWT as an HttpOnly session cookie whose Max-Age
// matches the token's exp claim. Errors are intentionally swallowed — clients
// that do not support cookies (e.g. API callers) must keep using the
// Authorization header or ?access_token= on every request.
func setSessionCookie(w http.ResponseWriter, r *http.Request, res *jwtResult, vhost VHost) {
	ttl := time.Until(res.expiry)
	if ttl <= 0 {
		return // already expired; do not bother setting
	}
	// Scope the cookie to PathBase so it does not bleed into sibling apps.
	cookiePath := vhost.PathBase
	if cookiePath == "" {
		cookiePath = "/"
	}
	cookie := &http.Cookie{
		Name:     cookieName(vhost),
		Value:    res.raw,
		Path:     cookiePath,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   vhost.SSLEnabled,
	}
	// Best-effort: if the client ignores Set-Cookie we simply fall through.
	// http.SetCookie itself never returns an error; we just guard against
	// any future-proof concern by discarding implicitly.
	http.SetCookie(w, cookie)
	if DEBUG {
		log.Printf("Set-Cookie %s for %s (ttl=%s secure=%v)",
			cookieName(vhost), vhost.Hostname, ttl.Round(time.Second), vhost.SSLEnabled)
	}
}

// -----------------------------------------------------------------------
// Login page (built-in, served at /__auth)
// -----------------------------------------------------------------------

// isBrowserRequest returns true when the client is likely a browser —
// it accepts HTML and is not sending an explicit Authorization header.
// API clients that carry a Bearer token never see the login page.
func isBrowserRequest(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return false
	}
	// Only a literal "text/html" in Accept means "I can render a login page".
	// Real browsers always list text/html, so they keep getting the redirect.
	// "Accept: */*" — the signature of curl, scripts and API clients — must NOT
	// count: it asks for any representation, and a login page is not one the
	// caller can use. Those clients get a 401 they can act on instead of a 302
	// to an HTML form. Subresource loads (<img>, <script>; "Accept: */*") cannot
	// render a login page either, so a 401 is the honest answer for them too.
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// redirectToLogin sends a 302 to the built-in login page, encoding the
// original URL as a ?next= query parameter so the page can redirect back.
// The login path is prefixed with vhost.PathBase when set.
// redirectToLogin sends an unauthenticated browser to the login page, carrying
// the requested URI in ?next. The request URI is reflected into Location, so the
// response is marked uncacheable: a shared cache that stored this 302 would hand
// the next visitor a login redirect for someone else's path. API clients (which
// carry an Authorization header) are sent 401 instead, by the caller.
func redirectToLogin(w http.ResponseWriter, r *http.Request, vhost VHost) {
	next := r.URL.RequestURI()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, loginPath(vhost)+"?next="+url.QueryEscape(next), http.StatusFound)
}

// -----------------------------------------------------------------------
// Login page helpers
// -----------------------------------------------------------------------

// originBase returns the safe fallback redirect target for a vhost.
func originBase(vhost VHost) string {
	if vhost.PathBase == "" {
		return "/"
	}
	return vhost.PathBase + "/"
}

// isSameOriginPath reports whether target is an absolute path on this origin,
// i.e. whether it is safe to put in a Location header. It rejects everything a
// browser would resolve to a different host:
//   - "//host" and "///host" — protocol-relative, so the authority becomes the
//     attacker's host. The raw string is tested because path.Clean collapses
//     "//evil" to "/evil", hiding the danger from the cleaned-form check.
//   - "/\host" and "/./\host" — browsers normalise a backslash to a slash,
//     turning these into "//host". Backslashes are rejected outright.
//   - targets with a scheme ("http://evil.example.com", "https:/evil")
//   - targets containing whitespace, control characters or NUL, which browsers
//     strip before resolving ("/\t/evil.example.com").
//
// Duplicate slashes inside a path ("/a/..//evil.com") are deliberately allowed:
// a Location that begins with a single "/" is always resolved against the
// current origin, so those stay on this host (verified against the WHATWG URL
// parser: they resolve to https://origin//evil.com).
func isSameOriginPath(target string) bool {
	if target == "" || target[0] != '/' {
		return false
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c == '\\' || c <= ' ' || c == 0x7f {
			return false
		}
	}
	// Protocol-relative check on the raw value, before path.Clean erases it.
	if strings.HasPrefix(target, "//") {
		return false
	}
	// Normalise dot-segments the way a URL resolver would, then re-check that
	// nothing host-like survived ("/..//evil.example.com" → "/evil.example.com").
	cleaned := path.Clean(target)
	if strings.HasPrefix(cleaned, "//") {
		return false
	}
	// url.Parse is the authoritative check for a smuggled-in scheme or authority.
	u, err := url.Parse(cleaned)
	if err != nil || u.Host != "" || u.Scheme != "" || u.Opaque != "" {
		return false
	}
	return true
}

// authCSRFNonceCookie is the double-submit cookie used to tie a login POST to
// a login page the server actually rendered.
func authCSRFNonceCookie(vhost VHost) string {
	return cookieName(vhost) + "_csrf"
}

// csrfNonce is a per-process random value. It is not per-session: the goal is
// to make an attacker-originated POST impossible to forge without having
// fetched the login page from this origin, not to bind tokens to sessions.
var csrfNonce = func() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}()

// setCSRFNonceCookie plants the double-submit nonce and returns the value that
// must be echoed in the form. Same attributes as the session cookie so a
// Secure-only session cookie is not weakened by a plain-text nonce cookie.
func setCSRFNonceCookie(w http.ResponseWriter, vhost VHost) string {
	if csrfNonce == "" {
		return ""
	}
	cookiePath := vhost.PathBase
	if cookiePath == "" {
		cookiePath = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     authCSRFNonceCookie(vhost),
		Value:    csrfNonce,
		Path:     cookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   vhost.SSLEnabled,
	})
	return csrfNonce
}

// checkCSRFNonce compares the cookie against the hidden form field with a
// constant-time compare. A missing cookie is treated as a failure: the client
// must render our login page before it can submit a token.
func checkCSRFNonce(r *http.Request, vhost VHost) bool {
	if csrfNonce == "" {
		return false
	}
	c, err := r.Cookie(authCSRFNonceCookie(vhost))
	if err != nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(csrfNonce)) == 1
}

func serveLoginPage(w http.ResponseWriter, r *http.Request, vhost VHost) {
	next := r.URL.Query().Get("next")
	if next == "" {
		base := vhost.PathBase
		if base == "" {
			base = "/"
		}
		next = base
	}
	// Sanitise the redirect target — only same-origin absolute paths.
	if !isSameOriginPath(next) {
		next = originBase(vhost)
	}

	switch r.Method {
	case http.MethodPost:
		serveLoginPost(w, r, vhost, next)
	default:
		serveLoginGet(w, r, next, vhost)
	}
}

// serveLoginGet renders the token-entry form. It also plants the CSRF nonce
// cookie that serveLoginPost requires, and sends no-store so the browser never
// re-uses a stale nonce page from cache.
func serveLoginGet(w http.ResponseWriter, r *http.Request, next string, vhost VHost) {
	nonce := setCSRFNonceCookie(w, vhost)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
	_ = loginPageTmpl(w, next, "", vhost.PathBase, nonce)
}

// serveLoginPost validates the submitted token, sets the session cookie on
// success, and redirects to next. On failure it re-renders the form with an
// error message — never a bare 401 so the user can try again.
func serveLoginPost(w http.ResponseWriter, r *http.Request, vhost VHost, next string) {
	fail := func(msg string) {
		// Re-plant the nonce so a retry from the re-rendered form still works.
		nonce := setCSRFNonceCookie(w, vhost)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_ = loginPageTmpl(w, next, msg, vhost.PathBase, nonce)
	}

	// The only thing in this form is a JWT, and a JWT is at most a few KB.
	// Without a cap a client can stream an unbounded body into ParseForm and
	// pin memory on a token-forgery attempt.
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		fail("Could not parse form.")
		return
	}

	// Double-submit CSRF check: the login page sets a nonce cookie that must be
	// echoed in the form. Without it a cross-origin form POST carrying a
	// guessed/stolen token could mint the session cookie on our origin.
	nonceField := r.FormValue("csrf")
	if !checkCSRFNonce(r, vhost) || subtle.ConstantTimeCompare([]byte(nonceField), []byte(csrfNonce)) != 1 {
		if DEBUG {
			log.Printf("Login page POST rejected (CSRF) for %s from %s", vhost.Hostname, ipFromRequest(r))
		}
		fail("Session expired, please try again.")
		return
	}

	tokenStr := strings.TrimSpace(r.FormValue("token"))
	if tokenStr == "" {
		fail("Please enter a token.")
		return
	}

	// Build a synthetic request so we can reuse validateJWT unchanged.
	synthReq := r.Clone(r.Context())
	synthReq.Header.Set("Authorization", "Bearer "+tokenStr)

	// We need a vhostHandler to call validateJWT; build a minimal one.
	// resolveAuth already ran at startup — we just need the cached pub key.
	// Find the real handler from the portGroup via the host header.
	// Simpler: call validateJWT directly with a temporary handler shell that
	// carries only what the function needs (auth mode + key material).
	//
	// Because we cannot cheaply look up the portGroup here, we rely on the
	// vhost value passed in (which was captured from the real handler above).
	mode, rsaPub, err := resolveAuth(vhost)
	if err != nil {
		nonce := setCSRFNonceCookie(w, vhost)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_ = loginPageTmpl(w, next, "Server auth configuration error.", vhost.PathBase, nonce)
		return
	}
	tmpHandler := &vhostHandler{vhost: vhost, auth: mode, rsaPub: rsaPub, requiresAuth: true}

	res, err := validateJWT(synthReq, tmpHandler)
	if err != nil {
		if DEBUG {
			log.Printf("Login page token rejected for %s: %v", vhost.Hostname, err)
		}
		fail("Invalid or expired token.")
		return
	}

	// Token is good — set the session cookie and redirect. This response carries
	// the session token in Set-Cookie, and a 302 with an Expires/Last-Modified is
	// cacheable by heuristic; a shared cache in front of us would then replay this
	// victim's cookie to the next visitor. Mark it uncacheable.
	setSessionCookie(w, r, res, vhost)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, next, http.StatusFound)
}

// loginPageTmpl writes the HTML login form to w and returns any write error.
// Uses strings.NewReplacer instead of fmt.Fprintf so that the % characters
// inside the CSS rules (e.g. width:100%) are never misread as format verbs.
// pathBase is the vhost's PathBase (already normalised, may be "").
func loginPageTmpl(w http.ResponseWriter, next, errMsg, pathBase, nonce string) error {
	errHTML := ""
	if errMsg != "" {
		errHTML = `<p class="err">` + htmlEscape(errMsg) + `</p>`
	}
	csrfHTML := ""
	if nonce != "" {
		csrfHTML = `<input type="hidden" name="csrf" value="` + htmlEscape(nonce) + `">`
	}
	// The form action must include PathBase so the browser POSTs to the full
	// ingress path. The stripped "/__auth" alone would 404 through the ingress.
	loginAction := pathBase + "/__auth"
	replacer := strings.NewReplacer(
		"{{.Next}}", htmlEscape(next),
		"{{.Error}}", errHTML,
		"{{.CSRF}}", csrfHTML,
		"{{.LoginPath}}", htmlEscape(loginAction),
	)
	_, err := replacer.WriteString(w, loginHTML)
	return err
}

// htmlEscape escapes the five characters that are significant in HTML/attribute context.
func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&#34;")
	s = strings.ReplaceAll(s, "'", "&#39;")
	return s
}

// loginHTML is the self-contained login page template.
// %s args: next (URL-safe, already escaped), optional error paragraph HTML.
const loginHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authentication required</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0 }
  body {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    background: #0f1117;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    color: #e2e8f0;
  }
  .card {
    background: #1a1d27;
    border: 1px solid #2d3148;
    border-radius: 12px;
    padding: 2.5rem 2rem;
    width: 100%;
    max-width: 420px;
    box-shadow: 0 8px 32px rgba(0,0,0,.4);
  }
  .icon {
    width: 48px; height: 48px;
    background: linear-gradient(135deg, #6366f1, #8b5cf6);
    border-radius: 12px;
    display: flex; align-items: center; justify-content: center;
    margin-bottom: 1.25rem;
    font-size: 1.5rem;
  }
  h1 { font-size: 1.25rem; font-weight: 600; margin-bottom: .35rem }
  .sub { font-size: .875rem; color: #94a3b8; margin-bottom: 1.75rem }
  label { display: block; font-size: .8rem; font-weight: 500;
          color: #94a3b8; margin-bottom: .4rem; letter-spacing: .03em }
  textarea {
    width: 100%; min-height: 120px;
    background: #0f1117;
    border: 1px solid #2d3148;
    border-radius: 8px;
    color: #e2e8f0;
    font-family: "SFMono-Regular", Consolas, monospace;
    font-size: .78rem;
    line-height: 1.5;
    padding: .65rem .75rem;
    resize: vertical;
    outline: none;
    transition: border-color .15s;
  }
  textarea:focus { border-color: #6366f1 }
  .err {
    margin-top: .9rem;
    background: rgba(239,68,68,.12);
    border: 1px solid rgba(239,68,68,.35);
    color: #fca5a5;
    border-radius: 6px;
    padding: .55rem .75rem;
    font-size: .825rem;
  }
  button {
    margin-top: 1.25rem;
    width: 100%;
    padding: .7rem;
    background: linear-gradient(135deg, #6366f1, #8b5cf6);
    border: none;
    border-radius: 8px;
    color: #fff;
    font-size: .95rem;
    font-weight: 600;
    cursor: pointer;
    transition: opacity .15s;
  }
  button:hover { opacity: .88 }
  .hint { margin-top: 1rem; font-size: .775rem; color: #475569; text-align: center }
</style>
</head>
<body>
<div class="card">
  <div class="icon">&#128274;</div>
  <h1>Authentication required</h1>
  <p class="sub">Paste your JWT token below to continue.</p>
  <form method="POST" action="{{.LoginPath}}?next={{.Next}}">
    {{.CSRF}}
    <label for="token">JWT Token</label>
    <textarea id="token" name="token" placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." autofocus spellcheck="false" autocomplete="off"></textarea>
    {{.Error}}
    <button type="submit">Sign in &#8594;</button>
  </form>
  <p class="hint">Token is stored as a secure session cookie and expires with the token.</p>
<p class="hint"><a href="https://note.kaykraft.org/assets/media/html/jwt-tool.html" target="_blank">JWT Tool</a></p>
</div>
</body>
</html>`

// -----------------------------------------------------------------------
// IP helpers
// -----------------------------------------------------------------------

func ipFromRequest(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func isLocalhost(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1" || ip == "localhost"
}

func isIPDenied(ip string) bool {
	for _, p := range config.DeniedIPs {
		if matchIP(ip, p) {
			return true
		}
	}
	return false
}

func isIPAllowed(ip string) bool {
	if len(config.AllowedIPs) == 0 {
		return true
	}
	for _, p := range config.AllowedIPs {
		if matchIP(ip, p) {
			return true
		}
	}
	return false
}

func matchIP(ip, pattern string) bool {
	if ip == pattern {
		return true
	}
	_, ipNet, err := net.ParseCIDR(pattern)
	if err != nil {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return ipNet.Contains(parsed)
}

// String renders the config for the startup log with secrets redacted. The
// struct used to be logged with %+v, and it carries jwt_secret — printing it
// verbatim writes the HS256 signing key to stdout, which in a container means
// it lands in the platform log collector and stays there.
func (c Config) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "port=%d default_ssl=%v allowed_ips=%v denied_ips=%d vhosts=%d",
		c.Port, c.DefaultSSL, c.AllowedIPs, len(c.DeniedIPs), len(c.VHosts))
	for _, v := range c.VHosts {
		auth := "none"
		switch {
		case strings.TrimSpace(v.JWTSecret) != "":
			auth = fmt.Sprintf("HS256(secret=%d chars)", len(v.JWTSecret))
		case strings.TrimSpace(v.JWTPubFile) != "":
			auth = "RS256"
		}
		mode := "proxy:" + v.UpstreamURL
		if v.StaticDir != "" {
			mode = "static:" + v.StaticDir
		}
		fmt.Fprintf(&b, "\n  vhost %q port=%d auth=%s ssl=%v %s",
			v.Hostname, v.Port, auth, v.SSLEnabled, mode)
	}
	return b.String()
}

// expandEnvInNode substitutes ${NAME} / $NAME references in the VALUES of a
// parsed YAML node tree.
//
// Expansion deliberately happens here rather than on the raw bytes, and the
// difference is not cosmetic:
//
//   - Comments are stored by yaml.v3 in a node's HeadComment/LineComment/
//     FootComment fields, never in its Value. Documenting the syntax in a
//     comment therefore cannot trigger an expansion. When the expander ran over
//     raw bytes it could not tell comments from config, so a single line like
//     "# set ${JWT_SECRET} first" made the file unparseable — an entirely new
//     class of failure that JSON configs never had.
//   - Keys are never expanded. Only odd-indexed entries of a mapping (the
//     values) are visited, so a stray "$" in a key is left as written.
//   - Block scalars keep their content verbatim apart from the substitutions.
//
// Single-quoted values ARE expanded. There is no quoting-based way to write a
// literal "${NAME}"; the escape hatch is "$${NAME}", which yields "${NAME}".
// That is uniform across quoting styles, which is easier to reason about than
// one style behaving differently from the others.
//
// An unset or empty variable is an error, reported for the first occurrence
// only. Substituting nothing would, for example, blank a jwt_secret and turn
// authentication off while looking completely healthy.
func expandEnvInNode(n *yaml.Node) error {
	if n == nil {
		return nil
	}

	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			if err := expandEnvInNode(c); err != nil {
				return err
			}
		}

	case yaml.MappingNode:
		// Content is key, value, key, value... — expand the values only.
		for i := 1; i < len(n.Content); i += 2 {
			if err := expandEnvInNode(n.Content[i]); err != nil {
				return err
			}
		}

	case yaml.AliasNode:
		// An alias shares its target's node, which is expanded when reached
		// through its own anchor. Nothing to do; recursing would loop.
		return nil

	case yaml.ScalarNode:
		if !strings.Contains(n.Value, "$") {
			return nil
		}
		exp, err := expandEnvString([]byte(n.Value))
		if err != nil {
			return fmt.Errorf("%s (%s): %w", err, nodePath(n), expansionFailedError)
		}
		n.Value = string(exp)

		// Drop the tag so the encoder re-derives it from the substituted text
		// rather than from the placeholder. Without this, port: ${PORT} keeps
		// the !!str tag it had while it was still "${PORT}" and gets written
		// back as port: "8080", which then fails to decode into an int.
		//
		// Clearing the tag is also what keeps secrets safe: the encoder picks
		// the quoting on the substituted value, so a key containing ": " or a
		// "#" or newlines comes back out as a block scalar that parses to
		// exactly what it was. (Leaving Tag set would instead be safe for
		// strings and wrong for numbers; forcing !!str would be wrong the same
		// way. Re-deriving is right for both.)
		n.Tag = ""
	}

	return nil
}

// nodePath describes where a scalar sits, for error messages. The node tree
// does not carry a path, so this reports the line, which is what an operator
// actually needs in order to find it.
func nodePath(n *yaml.Node) string {
	if n.Line == 0 {
		return "the config"
	}
	return fmt.Sprintf("config line %d", n.Line)
}

// checkUnknownFields refuses keys the config format does not define, using the
// ORIGINAL document's line numbers.
//
// This is why the strict check is done on the node tree rather than with
// Decoder.KnownFields: KnownFields reports the offset of the value it choked
// on, which after any re-serialisation is no longer the line the operator is
// looking at. It also cannot tell a merge key ("<<") from an unknown one, which
// would make anchors unusable.
//
// Merge keys are allowed and their contents checked against the same schema, so
// a typo inside an anchor is caught too.
func checkUnknownFields(n *yaml.Node, typ reflect.Type, path string) error {
	if n == nil {
		return nil
	}
	typ = derefType(typ)

	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := checkUnknownFields(c, typ, path); err != nil {
				return err
			}
		}
		return nil

	case yaml.AliasNode:
		// Reached through a merge key; check the anchor's own node.
		return checkUnknownFields(n.Alias, typ, path)

	case yaml.SequenceNode:
		elem := typ
		if typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
			elem = typ.Elem()
		}
		for i, c := range n.Content {
			if err := checkUnknownFields(c, elem, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil

	case yaml.MappingNode:
		switch typ.Kind() {
		case reflect.Struct:
			fields := yamlFieldMap(typ)
			for i := 0; i+1 < len(n.Content); i += 2 {
				key, val := n.Content[i], n.Content[i+1]
				if key.Value == "<<" {
					// YAML merge key. The values come from an anchor, which may
					// be a single mapping or a list of them; check whatever it
					// expands to against this same type so a typo inside the
					// anchor cannot hide behind the merge.
					if val.Kind == yaml.SequenceNode {
						for _, a := range val.Content {
							if err := checkUnknownFields(a, typ, path); err != nil {
								return err
							}
						}
					} else if err := checkUnknownFields(val, typ, path); err != nil {
						return err
					}
					continue
				}
				if strings.HasPrefix(key.Value, "_") {
					// Leading underscore marks a key that exists only to hold an
					// anchor for merge keys, e.g. "_defaults: &common". YAML has no
					// comments-that-carry-data construct otherwise, and without this
					// there is no legal place to put a shared block at the top level.
					continue
				}
				child := joinPath(path, key.Value)
				ft, ok := fields[key.Value]
				if !ok {
					return unknownFieldError(key, typ, path, fields)
				}
				if err := checkUnknownFields(val, ft, child); err != nil {
					return err
				}
			}
			return nil

		case reflect.Map:
			for i := 1; i < len(n.Content); i += 2 {
				// Keys here are operator-defined (header names), so only the
				// value side has a schema.
				if err := checkUnknownFields(n.Content[i], typ.Elem(), path); err != nil {
					return err
				}
			}
			return nil
		}
		return nil
	}
	return nil
}

// yamlFieldMap maps config key names to the type of the value they hold.
func yamlFieldMap(typ reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.PkgPath != "" {
			continue // unexported
		}
		name := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if name == "" || name == "-" {
			name = strings.ToLower(f.Name)
		}
		out[name] = f.Type
	}
	return out
}

func unknownFieldError(key *yaml.Node, typ reflect.Type, path string, fields map[string]reflect.Type) error {
	where := path
	if where == "" {
		where = "top level"
	}
	guess := suggestField(key.Value, fields)
	if guess != "" {
		return fmt.Errorf("%s: unknown key %q on line %d (did you mean %q?)",
			where, key.Value, key.Line, guess)
	}
	return fmt.Errorf("%s: unknown key %q on line %d", where, key.Value, key.Line)
}

// suggestField returns the closest known key, but only when it is close enough
// to be a likely typo rather than a different word entirely.
func suggestField(given string, fields map[string]reflect.Type) string {
	best, bestDist := "", 3
	for name := range fields {
		if d := editDistance(given, name); d < bestDist {
			best, bestDist = name, d
		}
	}
	return best
}

// editDistance is Levenshtein, on strings this short.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(cur[j-1]+1, min(prev[j]+1, prev[j-1]+cost))
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func derefType(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	return t
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// parseSingleDocument parses config bytes into one document node, refusing a
// file that holds more than one.
//
// The check has to be written by hand. Feeding the same bytes to
// yaml.Unmarshal with a *yaml.Node target only ever reads the first document
// and reports no problem at all, whereas the same bytes into a struct produce
// an error. Silently keeping the first document and discarding the rest is the
// worst of the outcomes, because the discarded text usually contains the
// settings someone believed they were adding: a stray "---" turns half the
// config into a comment.
func parseSingleDocument(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))

	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, emptyFileError
		}
		return nil, err
	}
	if len(root.Content) == 0 {
		return nil, emptyFileError
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, err
		}
		return nil, multiDocumentError
	}
	return &root, nil
}
