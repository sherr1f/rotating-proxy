// Package integration exercises the whole proxy as a running server: the real
// middleware chain from internal/server wrapped around a real proxy.Router
// whose upstreams are httptest servers (spec §14).
//
// Nothing here stubs a component. Everything a request touches — admission,
// body limits, the request-id, the access log, the header policy engine, the
// per-upstream transport and its SSRF dialer guard — is the production code
// path. The only concessions to the test environment are the ones §14 names
// explicitly: the upstreams are on loopback, so the fixture config sets
// allow_private_ips: true and allowed_destinations: ["127.0.0.1"], and TLS
// upstreams have their httptest certificate written out as a ca_bundle.
//
// Determinism is a hard requirement. No test synchronises with time.Sleep;
// every ordering constraint is expressed with a channel, a WaitGroup or an
// atomic. Timeouts appear only as failure backstops (so a broken build fails
// with a message instead of hanging until the go test deadline) and in the two
// places the contract calls for an observation window: the backpressure
// snapshot of T-INT-06 and the upstream stall of T-INT-12.
package integration

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/logging"
	"github.com/local/go-proxy/internal/proxy"
	"github.com/local/go-proxy/internal/server"
)

const (
	// sharedSecret satisfies §8.2: at least 32 bytes, no whitespace, quotes,
	// braces or backslashes.
	sharedSecret = "integration-test-secret-0123456789abcdef"
	secretEnvVar = "PROXY_SHARED_SECRET"

	alphaDomain = "alpha.test"
	betaDomain  = "beta.test"

	// failDeadline bounds every "this should already have happened" wait. It
	// is never load-bearing for a passing run: the condition is always
	// signalled through a channel, and the timer exists so that a regression
	// reports a useful failure instead of hanging.
	failDeadline = 10 * time.Second

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

// logSink is the io.Writer behind the proxy's slog logger. It keeps every line
// so that tests can assert on the access log, and signals on a channel each
// time a line lands so a test can *wait* for a log line rather than poll for
// one.
type logSink struct {
	mu     sync.Mutex
	raw    bytes.Buffer
	lines  []string
	notify chan struct{}
}

func newLogSink() *logSink {
	return &logSink{notify: make(chan struct{}, 1)}
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.raw.Write(p)
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if line != "" {
			s.lines = append(s.lines, line)
		}
	}
	s.mu.Unlock()
	select {
	case s.notify <- struct{}{}:
	default:
	}
	return len(p), nil
}

// String returns everything written so far.
func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.raw.String()
}

// wait blocks until a JSON log line satisfying pred has been written, and
// returns it. The wait is driven by the sink's notify channel, so a passing
// run never sleeps; the deadline only turns a missing log line into a readable
// failure.
func (s *logSink) wait(t *testing.T, what string, pred func(map[string]any) bool) map[string]any {
	t.Helper()
	timer := time.NewTimer(failDeadline)
	defer timer.Stop()

	scanned := 0
	for {
		s.mu.Lock()
		fresh := append([]string(nil), s.lines[scanned:]...)
		scanned = len(s.lines)
		s.mu.Unlock()

		for _, line := range fresh {
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				continue
			}
			if pred(m) {
				return m
			}
		}

		select {
		case <-s.notify:
		case <-timer.C:
			t.Fatalf("no log line matching %s within %s\n--- log ---\n%s", what, failDeadline, s.String())
			return nil
		}
	}
}

// accessLogFor waits for the access-log line belonging to one request id.
// The access log is the only line that carries both a request_id and a status.
func (s *logSink) accessLogFor(t *testing.T, requestID string) map[string]any {
	t.Helper()
	return s.wait(t, "access log for request "+requestID, func(m map[string]any) bool {
		if id, _ := m["request_id"].(string); id != requestID {
			return false
		}
		_, hasStatus := m["status"]
		return hasStatus
	})
}

// ---------------------------------------------------------------------------
// Fixture definition
// ---------------------------------------------------------------------------

// upstreamFixture describes one httptest upstream and the YAML block the
// proxy config gets for it. The YAML fragments are raw text because the
// configuration surface under test *is* the YAML: building config structs by
// hand would skip decoding, defaulting and §8.2 validation.
type upstreamFixture struct {
	Name        string
	LocalDomain string
	Handler     http.Handler

	TLS       bool
	HTTP2     bool                           // implies TLS
	ConnState func(net.Conn, http.ConnState) // installed before Start (T-INT-17)
	// NoCABundle suppresses the automatic ca_bundle for a TLS upstream, which
	// is what makes the certificate unverifiable (T-INT-11).
	NoCABundle bool

	// DisableKeepAlives turns off keep-alives on the upstream server. Its one
	// user is T-INT-13's "upstream answered first" case: when keep-alives are
	// on, net/http sets closeAfterReply false and, while flushing the
	// response headers, politely drains up to 256 KiB of the request body so
	// the connection can be reused. That drain blocks on a body the test is
	// deliberately holding back, and deadlocks before the response is ever
	// written. With keep-alives off the server marks the connection as
	// closing and skips the drain, which is the only way to stage "the
	// upstream responded before reading the body" against a Go server.
	DisableKeepAlives bool

	// TargetHostName replaces the host part of `target`, keeping the real
	// port. T-INT-25 uses it to point at "localhost" so that a loopback
	// destination can be configured with allow_private_ips: false without
	// tripping §8.2's IP-literal rule at startup, which leaves the
	// connect-time dialer guard as the thing actually under test.
	TargetHostName string

	// Options are extra upstream-level keys (4-space indent), e.g.
	// "rewrite_location: false".
	Options string
	// Transport holds keys inside `transport:` (6-space indent). ca_bundle is
	// added automatically for TLS upstreams.
	Transport string
	// Cookies holds keys inside `cookies:` (6-space indent); omitted entirely
	// when empty, which leaves every flag false.
	Cookies string
	// RequestHeaders / ResponseHeaders hold the policy block bodies (6-space
	// indent) and must contain an explicit `mode:` (§8.2).
	RequestHeaders  string
	ResponseHeaders string

	srv    *httptest.Server
	caFile string
}

// HostPort returns the upstream's authority as the proxy target sees it.
func (u *upstreamFixture) HostPort() string {
	parsed, err := url.Parse(u.srv.URL)
	if err != nil {
		panic(err)
	}
	return parsed.Host
}

// fixture is the whole proxy configuration for one test.
type fixture struct {
	Upstreams []*upstreamFixture

	// AllowPrivateIPs defaults to true (§14 fixture rule: upstreams are
	// loopback). T-INT-25 sets it false.
	AllowPrivateIPs *bool
	// ExtraDestinations are appended to allowed_destinations, which always
	// contains 127.0.0.1.
	ExtraDestinations []string
	// MaxBodySize overrides security.max_request_body_size.
	MaxBodySize int64
	// Env is consulted by ${env:…} expansion in addition to the shared secret.
	Env map[string]string

	// FrontKeepAlivesOff disables keep-alives on the httptest server that
	// fronts the proxy. net/http skips its courtesy drain of an unread
	// request body when closeAfterReply is already set (server.go: "if
	// header.get(\"Connection\") == \"close\" || !keepAlivesEnabled"), and that
	// drain takes the request body's mutex while flushing response headers.
	// T-INT-13's "upstream answered first" case deliberately holds the
	// request body open across that flush, so without this the proxy's own
	// inbound server deadlocks against its outbound transport.
	FrontKeepAlivesOff bool

	// Listen / HealthListen override the server block. In-process harnesses
	// never bind them (httptest owns the socket); T-INT-26, which runs the
	// real binary, does.
	Listen       string
	HealthListen string
}

func boolPtr(b bool) *bool { return &b }

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

// harness is a running proxy: the real middleware chain around a real router,
// published through an httptest server that stands in for the Caddy→Go hop.
type harness struct {
	t       *testing.T
	cfg     *config.Config
	log     *logSink
	router  *proxy.Router
	handler http.Handler
	front   *httptest.Server
	client  *http.Client
	ups     map[string]*upstreamFixture
}

// startUpstreams boots every upstream server and, for TLS upstreams, writes
// its certificate out as a PEM bundle (§14 fixture rule).
func startUpstreams(t *testing.T, f *fixture) {
	t.Helper()
	dir := t.TempDir()
	for _, u := range f.Upstreams {
		srv := httptest.NewUnstartedServer(u.Handler)
		if u.ConnState != nil {
			srv.Config.ConnState = u.ConnState
		}
		if u.DisableKeepAlives {
			srv.Config.SetKeepAlivesEnabled(false)
		}
		if u.HTTP2 {
			u.TLS = true
			srv.EnableHTTP2 = true
		}
		if u.TLS {
			srv.StartTLS()
			if !u.NoCABundle {
				block := &pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}
				u.caFile = filepath.Join(dir, "ca-"+u.Name+".pem")
				if err := os.WriteFile(u.caFile, pem.EncodeToMemory(block), 0o600); err != nil {
					t.Fatalf("write ca bundle: %v", err)
				}
			}
		} else {
			srv.Start()
		}
		u.srv = srv
		t.Cleanup(srv.Close)
	}
}

// configYAML renders the fixture as a configuration file.
func configYAML(f *fixture) string {
	allowPrivate := true
	if f.AllowPrivateIPs != nil {
		allowPrivate = *f.AllowPrivateIPs
	}
	maxBody := f.MaxBodySize
	if maxBody == 0 {
		maxBody = 10 << 20
	}
	dests := append([]string{"127.0.0.1"}, f.ExtraDestinations...)
	quoted := make([]string, len(dests))
	for i, d := range dests {
		quoted[i] = fmt.Sprintf("%q", d)
	}

	listen := f.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	healthListen := f.HealthListen
	if healthListen == "" {
		healthListen = "127.0.0.1:1"
	}

	var b strings.Builder
	fmt.Fprintf(&b, `server:
  listen:              %q
  health_listen:       %q
  read_header_timeout: 10s
  read_timeout:        0s
  write_timeout:       0s
  idle_timeout:        120s
  max_header_bytes:    1048576
  shutdown_grace:      5s

security:
  shared_secret_env:     %s
  max_request_body_size: %d
  allow_private_ips:     %t
  allowed_destinations:  [%s]

logging:
  level:          "debug"
  format:         "json"
  redact_headers: ["Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Proxy-Auth"]

upstreams:
`, listen, healthListen, secretEnvVar, maxBody, allowPrivate, strings.Join(quoted, ", "))

	for _, u := range f.Upstreams {
		scheme := "http"
		if u.TLS {
			scheme = "https"
		}
		host := u.HostPort()
		if u.TargetHostName != "" {
			if _, port, err := net.SplitHostPort(host); err == nil {
				host = net.JoinHostPort(u.TargetHostName, port)
			}
		}
		fmt.Fprintf(&b, "  %s:\n", u.Name)
		fmt.Fprintf(&b, "    local_domain: %q\n", u.LocalDomain)
		fmt.Fprintf(&b, "    target:       %q\n", scheme+"://"+host)
		if scheme == "http" {
			b.WriteString("    allow_insecure_upstream: true\n")
		}
		if u.Options != "" {
			b.WriteString(indentBlock(u.Options, "    "))
		}
		if u.caFile != "" || u.Transport != "" {
			b.WriteString("    transport:\n")
			if u.caFile != "" {
				fmt.Fprintf(&b, "      ca_bundle: %q\n", u.caFile)
			}
			if u.Transport != "" {
				b.WriteString(indentBlock(u.Transport, "      "))
			}
		}
		if u.Cookies != "" {
			b.WriteString("    cookies:\n")
			b.WriteString(indentBlock(u.Cookies, "      "))
		}
		b.WriteString("    request_headers:\n")
		b.WriteString(indentBlock(orDefault(u.RequestHeaders, "mode: denylist"), "      "))
		b.WriteString("    response_headers:\n")
		b.WriteString(indentBlock(orDefault(u.ResponseHeaders, "mode: denylist"), "      "))
	}
	return b.String()
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// indentBlock re-indents a YAML fragment written as a raw Go string literal,
// preserving the relative indentation of its lines.
func indentBlock(block, prefix string) string {
	lines := strings.Split(strings.Trim(block, "\n"), "\n")
	base := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		n := len(l) - len(strings.TrimLeft(l, "\t "))
		if base < 0 || n < base {
			base = n
		}
	}
	if base < 0 {
		base = 0
	}
	var b strings.Builder
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		b.WriteString(prefix)
		b.WriteString(l[base:])
		b.WriteString("\n")
	}
	return b.String()
}

// lookupEnvFor builds the hermetic environment the config loader sees. The
// process environment is deliberately never consulted.
func lookupEnvFor(f *fixture) func(string) (string, bool) {
	return func(key string) (string, bool) {
		if key == secretEnvVar {
			return sharedSecret, true
		}
		if v, ok := f.Env[key]; ok {
			return v, true
		}
		return "", false
	}
}

// parseFixture renders and parses the fixture's configuration, returning the
// loader's error so that tests of startup validation can assert on it.
func parseFixture(t *testing.T, f *fixture) (*config.Config, error) {
	t.Helper()
	startUpstreams(t, f)
	return config.Parse(strings.NewReader(configYAML(f)), lookupEnvFor(f))
}

// newHarness builds and starts the whole proxy for one test.
func newHarness(t *testing.T, f *fixture) *harness {
	t.Helper()

	cfg, err := parseFixture(t, f)
	if err != nil {
		t.Fatalf("config did not validate:\n%v\n--- config ---\n%s", err, configYAML(f))
	}
	return harnessFromConfig(t, f, cfg)
}

// harnessFromConfig wires an already-parsed configuration into the real chain.
// It is separate from newHarness so that T-INT-25 can flip
// Security.AllowPrivateIPs after validation: §8.2 refuses to *start* with a
// loopback IP literal as a target, but the behaviour under test is the
// connect-time guard, which lives in the transport's dialer.
func harnessFromConfig(t *testing.T, f *fixture, cfg *config.Config) *harness {
	t.Helper()

	handler, sink, router := buildStack(t, cfg)

	front := httptest.NewUnstartedServer(handler)
	if f.FrontKeepAlivesOff {
		front.Config.SetKeepAlivesEnabled(false)
	}
	front.Start()
	t.Cleanup(front.Close)

	h := &harness{
		t:       t,
		cfg:     cfg,
		log:     sink,
		router:  router,
		handler: handler,
		front:   front,
		client:  newClient(t, nil),
		ups:     map[string]*upstreamFixture{},
	}
	for _, u := range f.Upstreams {
		h.ups[u.Name] = u
	}
	return h
}

// buildStack turns a validated configuration into the real router wrapped in
// the real middleware chain, plus the sink holding everything it logged.
func buildStack(t *testing.T, cfg *config.Config) (http.Handler, *logSink, *proxy.Router) {
	t.Helper()

	sink := newLogSink()
	logger, err := logging.New(sink, cfg.Logging.Level, cfg.Logging.Format, cfg.Logging.RedactHeaders)
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}

	ups := make([]*proxy.Upstream, 0, len(cfg.Upstreams))
	for _, name := range sortedNames(cfg.Upstreams) {
		u, err := proxy.NewUpstream(cfg.Upstreams[name], &cfg.Security, logger)
		if err != nil {
			t.Fatalf("proxy.NewUpstream(%s): %v", name, err)
		}
		t.Cleanup(u.CloseIdleConnections)
		ups = append(ups, u)
	}

	router, err := proxy.NewRouter(ups)
	if err != nil {
		t.Fatalf("proxy.NewRouter: %v", err)
	}

	return buildChain(router, cfg, logger), sink, router
}

// buildChain assembles the production middleware chain exactly as cmd/proxy
// does:
//
//	Recover → RequestID → AccessLog → Admission → UpgradeGuard → BodyLimit → Router
//
// This is §3.4's order with BodyLimit moved from second to innermost. The
// move is forced: §3.4 also says reqctx.Info is created by RequestID and that
// the access log reports body_limit_exceeded, which a BodyLimit sitting above
// RequestID could never record because the Info does not exist yet and lives
// on a derived *http.Request an outer layer never sees. §3.4's stated reason
// for putting BodyLimit outside — that http.MaxBytesReader type-asserts its
// ResponseWriter against net/http's unexported requestTooLarger and does not
// unwrap — is answered by handing MaxBytesReader the raw writer, which is
// what server.BodyLimit does. T-INT-13 is the test that would catch either
// mistake, and it asserts both the Connection: close and the log flag.
func buildChain(router http.Handler, cfg *config.Config, logger *slog.Logger) http.Handler {
	return server.Chain(router,
		server.Recover(logger),
		server.RequestID(),
		server.AccessLog(logger),
		server.Admission(cfg.Security.SharedSecret),
		server.UpgradeGuard(),
		server.BodyLimit(cfg.Security.MaxRequestBodySize),
	)
}

func sortedNames(m map[string]*config.UpstreamConfig) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return names
}

// newClient returns a client that never follows redirects (the proxy must not
// either, and a following client would hide a Location bug) and never times
// out (streaming tests outlive any sensible default).
func newClient(t *testing.T, tr *http.Transport) *http.Client {
	t.Helper()
	if tr == nil {
		tr = &http.Transport{
			DialContext:       (&net.Dialer{}).DialContext,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives: false,
		}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ---------------------------------------------------------------------------
// Request helpers
// ---------------------------------------------------------------------------

// Addr is the proxy's listening address, for tests that speak raw TCP.
func (h *harness) Addr() string { return h.front.Listener.Addr().String() }

// newRequest builds a request as Caddy would hand it over: X-Proxy-Auth and
// X-Forwarded-Host are always present (§14), and X-Forwarded-Proto states the
// client-facing scheme.
func (h *harness) newRequest(method, domain, target string, body io.Reader) *http.Request {
	h.t.Helper()
	req, err := http.NewRequest(method, h.front.URL+target, body)
	if err != nil {
		h.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Proxy-Auth", sharedSecret)
	req.Header.Set("X-Forwarded-Host", domain)
	req.Header.Set("X-Forwarded-Proto", "https")
	return req
}

// do sends a request and registers the body for cleanup.
func (h *harness) do(req *http.Request) *http.Response {
	h.t.Helper()
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	h.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// get issues a plain GET and returns the response together with its body.
func (h *harness) get(domain, target string) (*http.Response, []byte) {
	h.t.Helper()
	resp := h.do(h.newRequest(http.MethodGet, domain, target, nil))
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("read body: %v", err)
	}
	resp.Body.Close()
	return resp, body
}

// ---------------------------------------------------------------------------
// Assertions
// ---------------------------------------------------------------------------

// errorBody is the §7.6 wire shape.
type errorBody struct {
	Error     string `json:"error"`
	RequestID string `json:"request_id"`
}

// assertErrorBody checks the whole §7.6 wire shape: status, JSON content type,
// the closed-set error code, and a request_id that is both present and equal
// to the X-Request-Id header on the same response.
//
// The request_id check applies to every error the proxy can emit. In the chain
// as built, BodyLimit is innermost, so even its Content-Length precheck runs
// after RequestID and its 413 carries the id like any other error.
func assertErrorBody(t *testing.T, resp *http.Response, body []byte, status int, code proxy.Code) errorBody {
	t.Helper()
	if resp.StatusCode != status {
		t.Errorf("status = %d, want %d (body %q)", resp.StatusCode, status, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var eb errorBody
	if err := json.Unmarshal(body, &eb); err != nil {
		t.Fatalf("error body %q is not JSON: %v", body, err)
	}
	if eb.Error != string(code) {
		t.Errorf("error code = %q, want %q", eb.Error, code)
	}
	if eb.RequestID == "" {
		t.Errorf("error body has no request_id: %q", body)
	}
	if header := resp.Header.Get("X-Request-Id"); eb.RequestID != header {
		t.Errorf("error body request_id = %q but X-Request-Id header = %q; they must be the same id",
			eb.RequestID, header)
	}
	return eb
}

func assertHeader(t *testing.T, h http.Header, name, want string) {
	t.Helper()
	if got := h.Get(name); got != want {
		t.Errorf("header %s = %q, want %q", name, got, want)
	}
}

func assertNoHeader(t *testing.T, h http.Header, name string) {
	t.Helper()
	if _, ok := h[http.CanonicalHeaderKey(name)]; ok {
		t.Errorf("header %s = %q, want it absent", name, h.Values(name))
	}
}

// awaitClose waits for ch to be closed (or to yield a value), failing the test
// if that does not happen. The channel is the synchronisation; the deadline is
// only there so a regression reports rather than hangs.
func awaitClose[T any](t *testing.T, ch <-chan T, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(failDeadline):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// awaitCloseWithin is awaitClose with an explicit contract-mandated budget.
func awaitCloseWithin[T any](t *testing.T, ch <-chan T, d time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(d):
		t.Fatalf("timed out after %s waiting for %s", d, what)
	}
}

// watchdog closes a connection-like resource if a streaming test stalls, so a
// buffering regression fails loudly instead of hanging. It is cancelled on
// cleanup and never fires on a passing run.
func watchdog(t *testing.T, c io.Closer) {
	t.Helper()
	timer := time.AfterFunc(failDeadline*3, func() { _ = c.Close() })
	t.Cleanup(func() { timer.Stop() })
}

// ---------------------------------------------------------------------------
// WebSocket helpers (stdlib only, §14 test 8)
// ---------------------------------------------------------------------------

// wsAccept computes Sec-WebSocket-Accept per RFC 6455.
func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// wsKey returns a fresh base64 Sec-WebSocket-Key.
func wsKey(t *testing.T) string {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw[:])
}

// wsEchoHandler is the upstream side of the handshake: it validates the
// request, writes the 101 by hand after hijacking, and then echoes raw bytes.
// Frames are opaque to the proxy, so no RFC 6455 framing is involved.
func wsEchoHandler(t *testing.T, done chan<- struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
			t.Errorf("upstream: Upgrade = %q, want websocket", r.Header.Get("Upgrade"))
			http.Error(w, "not an upgrade", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		if key == "" {
			t.Error("upstream: missing Sec-WebSocket-Key")
			http.Error(w, "no key", http.StatusBadRequest)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("upstream: hijack: %v", err)
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\n\r\n", wsAccept(key))
		if err := brw.Flush(); err != nil {
			t.Errorf("upstream: flush 101: %v", err)
			return
		}
		_, _ = io.Copy(conn, brw.Reader)
	}
}

// dialWebSocket performs the client half of the handshake against addr
// (the proxy) and returns the live connection plus the buffered reader that
// http.ReadResponse was given — echo bytes must be read from the reader, not
// the raw conn, because ReadResponse may already have buffered them.
func dialWebSocket(t *testing.T, addr, domain, path string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	key := wsKey(t)
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("X-Proxy-Auth", sharedSecret)
	req.Header.Set("X-Forwarded-Host", domain)
	req.Header.Set("X-Forwarded-Proto", "https")

	if err := req.Write(conn); err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d, want 101", resp.StatusCode)
	}
	assertHeader(t, resp.Header, "Upgrade", "websocket")
	if got, want := resp.Header.Get("Sec-WebSocket-Accept"), wsAccept(key); got != want {
		t.Fatalf("Sec-WebSocket-Accept = %q, want %q", got, want)
	}
	// §4.1: exactly one X-Request-Id on every response, including a 101.
	if ids := resp.Header.Values("X-Request-Id"); len(ids) != 1 {
		t.Errorf("101 response carried %d X-Request-Id values (%v), want exactly 1", len(ids), ids)
	}
	return conn, br
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

// blockingReader yields a fixed prelude, then blocks until gate is closed,
// then yields the remainder. It lets a test decide exactly when a request body
// crosses the size limit, which is what makes the three T-INT-13 variants
// deterministic instead of a race between the body write and the response.
type blockingReader struct {
	prelude []byte
	gate    <-chan struct{}
	rest    []byte
	opened  bool
}

func (r *blockingReader) Read(p []byte) (int, error) {
	if len(r.prelude) > 0 {
		n := copy(p, r.prelude)
		r.prelude = r.prelude[n:]
		return n, nil
	}
	if !r.opened {
		<-r.gate
		r.opened = true
	}
	if len(r.rest) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

// chunkedBody wraps a reader so http.NewRequest cannot infer a Content-Length,
// forcing a chunked request body.
type chunkedBody struct{ io.Reader }

// ---------------------------------------------------------------------------
// Upstream observation
// ---------------------------------------------------------------------------

// observation is what an upstream reports back about the request it received.
// Returning it as the response body keeps assertions on the test goroutine,
// where t.Fatalf is legal, instead of inside a handler.
type observation struct {
	Method        string      `json:"method"`
	RequestURI    string      `json:"request_uri"`
	EscapedPath   string      `json:"escaped_path"`
	RawQuery      string      `json:"raw_query"`
	Host          string      `json:"host"`
	Proto         string      `json:"proto"`
	ProtoMajor    int         `json:"proto_major"`
	ContentLength int64       `json:"content_length"`
	Body          string      `json:"body"`
	Header        http.Header `json:"header"`
}

// observeHandler echoes the request it received as JSON.
func observeHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		obs := observation{
			Method:        r.Method,
			RequestURI:    r.RequestURI,
			EscapedPath:   r.URL.EscapedPath(),
			RawQuery:      r.URL.RawQuery,
			Host:          r.Host,
			Proto:         r.Proto,
			ProtoMajor:    r.ProtoMajor,
			ContentLength: r.ContentLength,
			Body:          string(body),
			Header:        r.Header.Clone(),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(obs)
	}
}

// decodeObservation parses an observeHandler response.
func decodeObservation(t *testing.T, body []byte) observation {
	t.Helper()
	var obs observation
	if err := json.Unmarshal(body, &obs); err != nil {
		t.Fatalf("upstream observation %q is not JSON: %v", body, err)
	}
	return obs
}

// ---------------------------------------------------------------------------
// Raw HTTP/1.1 client
// ---------------------------------------------------------------------------

// rawRoundTrip speaks HTTP/1.1 to the proxy over a bare TCP connection. It
// exists for requests net/http's Transport would reinterpret — upgrade
// requests in particular — and returns the buffered reader so that bytes the
// response parser may already have consumed are not lost.
func rawRoundTrip(t *testing.T, addr string, req *http.Request) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := req.Write(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return conn, br, resp
}

// lineReader reads newline-delimited text, skipping blank separator lines. It
// is how the SSE test consumes one event at a time without ever asking for
// more bytes than the event it is waiting for.
type lineReader struct{ br *bufio.Reader }

func newLineReader(r io.Reader) *lineReader { return &lineReader{br: bufio.NewReader(r)} }

func (l *lineReader) next() (string, error) {
	for {
		line, err := l.br.ReadString('\n')
		if err != nil {
			return "", err
		}
		if line = strings.TrimRight(line, "\r\n"); line != "" {
			return line, nil
		}
	}
}

// freeAddr reserves and immediately releases a loopback port, which is how a
// child process can be told where to listen. Nothing else in the suite binds
// a fixed port, so the window between release and bind is uncontended.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	return addr
}
