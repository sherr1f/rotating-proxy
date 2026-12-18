package proxy

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/headers"
	"github.com/local/go-proxy/internal/reqctx"
)

// Upstream is one configured destination: its target URL, its compiled header
// policies, its cookie policy, and the single *http.Transport and
// *httputil.ReverseProxy that serve it.
//
// Every field is written once by NewUpstream and only read afterwards. That is
// what makes an *Upstream safe to share across all requests without a lock:
// the constructor's return is the happens-before edge, and no exported method
// mutates anything (§11.3). Reload builds a whole new Upstream rather than
// patching one in place (§8.3).
type Upstream struct {
	name        string
	localDomain string
	target      *url.URL

	cookies         config.CookieConfig
	rewriteLocation bool

	// hosts is the whole-domain subdomain mapper, or nil when the subdomains
	// feature is off for this upstream. When non-nil the request path resolves
	// the outbound host dynamically instead of always dialling target.Host.
	hosts *hostMap
	// destinations is an immutable copy of the security destination policy,
	// kept per-upstream so the request path can re-check a dynamically resolved
	// subdomain host against the allowlist — defence in depth behind the
	// transport's dial-time SSRF guard (§9.1, §9.2).
	destinations config.SecurityConfig

	requestPolicy  *headers.Policy
	responsePolicy *headers.Policy
	bodyRewriter   *bodyRewriter

	transport *http.Transport
	proxy     *httputil.ReverseProxy
	log       *slog.Logger
}

// NewUpstream compiles one upstream from its config.
//
// It revalidates the parts of §8.2 it depends on rather than trusting the
// caller: an Upstream built from an unvalidated config must fail loudly here
// instead of producing a proxy whose path handling is subtly wrong. In
// particular the target must have no path — joinURLPath only preserves RawPath
// (and therefore %2F and //) when the target path is empty (§4.3).
func NewUpstream(cfg *config.UpstreamConfig, sec *config.SecurityConfig, log *slog.Logger) (*Upstream, error) {
	if cfg == nil {
		return nil, fmt.Errorf("proxy: nil upstream config")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if sec == nil {
		sec = &config.SecurityConfig{}
	}

	name := cfg.Name
	if name == "" {
		name = cfg.LocalDomain
	}

	// The routing key is always lower-case, so the stored domain is too:
	// otherwise a config with mixed case would build a router nothing could
	// ever hit.
	localDomain := strings.ToLower(strings.TrimSpace(cfg.LocalDomain))
	if localDomain == "" {
		return nil, fmt.Errorf("proxy: upstream %q: empty local_domain", name)
	}

	target, err := parseTarget(cfg)
	if err != nil {
		return nil, err
	}

	requestPolicy, err := compilePolicy(headers.Request, cfg.RequestHeaders)
	if err != nil {
		return nil, fmt.Errorf("proxy: upstream %q: request_headers: %w", name, err)
	}
	responsePolicy, err := compilePolicy(headers.Response, cfg.ResponseHeaders)
	if err != nil {
		return nil, fmt.Errorf("proxy: upstream %q: response_headers: %w", name, err)
	}

	// The whole-domain subdomain mapper (nil when the feature is off). Built
	// before the body rewriter so its suffix can feed the auto-host pairs.
	hosts, err := newHostMap(cfg, localDomain, target)
	if err != nil {
		return nil, err
	}

	// Response-body text rewriting is the §1.2 content-rewriting exclusion
	// opted into per upstream. The rewriter is nil (feature off) unless
	// body_rewrite.enabled is set and resolves to at least one rule. When the
	// subdomains feature is on, the registrable suffix is also handed to the
	// rewriter so sub.<suffix> occurrences fold to sub.<localDomain>.
	subdomainSuffix := ""
	if hosts != nil {
		subdomainSuffix = hosts.upstreamSuffix
	}
	rewriter, err := compileBodyRewriter(name, target, localDomain, cfg.BodyRewrite, subdomainSuffix)
	if err != nil {
		return nil, err
	}

	tr, err := newTransport(&cfg.Transport, sec.AllowPrivateIPs)
	if err != nil {
		return nil, fmt.Errorf("proxy: upstream %q: %w", name, err)
	}

	u := &Upstream{
		name:            name,
		localDomain:     localDomain,
		target:          target,
		cookies:         cfg.Cookies,
		rewriteLocation: cfg.RewriteLocation,
		hosts:           hosts,
		destinations:    *sec,
		requestPolicy:   requestPolicy,
		responsePolicy:  responsePolicy,
		bodyRewriter:    rewriter,
		transport:       tr,
		log:             log.With(slog.String("upstream", name)),
	}

	u.proxy = &httputil.ReverseProxy{
		Rewrite:        u.rewrite,
		ModifyResponse: u.modifyResponse,
		ErrorHandler:   u.errorHandler,
		Transport:      tr,
		// -1 flushes after every write. flushInterval() already forces this
		// for text/event-stream and unknown-length bodies; -1 makes it
		// unconditional so a chunked drip-feed reaches the client as it
		// arrives rather than in 32 KiB lumps (§7).
		FlushInterval: -1,
		BufferPool:    newBufferPool(),
		ErrorLog:      slog.NewLogLogger(u.log.Handler(), slog.LevelError),
	}

	return u, nil
}

// parseTarget validates the upstream URL against §8.2.
func parseTarget(cfg *config.UpstreamConfig) (*url.URL, error) {
	target, err := url.Parse(cfg.Target)
	if err != nil {
		return nil, fmt.Errorf("proxy: upstream %q: target %q: %w", cfg.Name, cfg.Target, err)
	}
	switch target.Scheme {
	case "https":
	case "http":
		if !cfg.AllowInsecureUpstream {
			return nil, fmt.Errorf("proxy: upstream %q: target %q: scheme http requires allow_insecure_upstream", cfg.Name, cfg.Target)
		}
	default:
		return nil, fmt.Errorf("proxy: upstream %q: target %q: scheme must be https", cfg.Name, cfg.Target)
	}
	if target.Host == "" {
		return nil, fmt.Errorf("proxy: upstream %q: target %q: empty host", cfg.Name, cfg.Target)
	}
	// A target path (even a bare "/") would send joinURLPath down the
	// path-joining branch and break the RawPath guarantees of §4.3.
	if target.Path != "" || target.RawPath != "" || target.RawQuery != "" || target.Fragment != "" || target.User != nil {
		return nil, fmt.Errorf("proxy: upstream %q: target %q: must have no path, query, fragment or userinfo", cfg.Name, cfg.Target)
	}
	return target, nil
}

// compilePolicy maps the YAML mode string onto headers.Mode and compiles.
// An absent mode is treated as denylist here; requiring it to be explicit is
// config's validation job (§8.2), not a reason to fail at construction.
func compilePolicy(dir headers.Direction, c config.HeaderPolicyConfig) (*headers.Policy, error) {
	var mode headers.Mode
	switch strings.ToLower(strings.TrimSpace(c.Mode)) {
	case "", "denylist":
		mode = headers.Denylist
	case "allowlist":
		mode = headers.Allowlist
	default:
		return nil, fmt.Errorf("unknown mode %q", c.Mode)
	}
	return headers.Compile(dir, headers.Spec{
		Mode:   mode,
		Remove: c.Remove,
		Pass:   c.Pass,
		Set:    c.Set,
		Add:    c.Add,
	})
}

// Name returns the configured upstream name (the map key in the config file).
func (u *Upstream) Name() string {
	if u == nil {
		return ""
	}
	return u.name
}

// LocalDomain returns the lower-cased local domain this upstream answers for.
func (u *Upstream) LocalDomain() string {
	if u == nil {
		return ""
	}
	return u.localDomain
}

// ServeHTTP records the per-request facts the proxy callbacks and the access
// log need, then hands off to the upstream's one ReverseProxy.
//
// The reqctx fields are filled in only where the middleware chain left them
// empty. That keeps internal/proxy usable (and testable) on its own while
// never overwriting a value an earlier stage derived from a richer view of the
// request. All of these writes happen on the handler goroutine before
// ReverseProxy.ServeHTTP is entered, so they are ordered before every read by
// Rewrite, ModifyResponse and the access log.
func (u *Upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r, rc := ensureInfo(r)
	rc.Upstream = u.name
	if rc.ClientHost == "" {
		if key, ok := RoutingKey(r); ok {
			rc.ClientHost = key
		} else {
			rc.ClientHost = u.localDomain
		}
	}
	if rc.ClientProto == "" {
		rc.ClientProto = clientProto(r)
	}
	if rc.ClientIP == "" {
		rc.ClientIP = clientIP(r)
	}

	// Resolve the outbound host. For a non-subdomain upstream (hosts == nil) it
	// is always target.Host, so every existing direct-call test — which drives
	// arbitrary client hosts through a plain upstream — behaves exactly as
	// before. For a subdomain upstream, a client host strictly UNDER the local
	// domain is mapped to the matching upstream subdomain; a prefix the mapper
	// rejects, or a resolved host the allowlist does not cover, is a 421 here
	// (no new error code: the closed set of §11.2 is unchanged, and the miss is
	// indistinguishable from a routing miss). The apex (ClientHost ==
	// localDomain) is deliberately left on the target.Host path. This write
	// happens on the handler goroutine before ReverseProxy.ServeHTTP, so it is
	// ordered before every read by Rewrite, ModifyResponse and the access log.
	rc.UpstreamHost = u.target.Host
	if u.hosts != nil && isUnderDomain(rc.ClientHost, u.localDomain) {
		resolved, ok := u.hosts.toUpstream(rc.ClientHost)
		if !ok || !u.destinations.DestinationAllowed(resolved) {
			rc.ErrorCode = string(CodeNoRoute)
			WriteJSONError(w, http.StatusMisdirectedRequest, CodeNoRoute, rc.RequestID)
			return
		}
		rc.UpstreamHost = withTargetPort(resolved, u.target)
	}

	// ReverseProxy merges the upstream's headers into w with copyHeader,
	// which Adds rather than replaces, so an X-Request-Id an earlier
	// middleware already stamped here would sit alongside the one
	// modifyResponse sets and the client would see two (§4.1 requires
	// exactly one). Clearing the slot is safe on every path: for a normal
	// response the access-log wrapper re-stamps it at WriteHeader, for a 101
	// copyHeader supplies the single value modifyResponse set, and
	// WriteJSONError sets its own.
	w.Header().Del("X-Request-Id")

	u.proxy.ServeHTTP(w, r)
}

// CloseIdleConnections closes the upstream's idle keep-alive connections. It
// is called on reload and on shutdown (§8.3, §10.4) and is safe to call on an
// upstream that never served a request.
func (u *Upstream) CloseIdleConnections() {
	if u == nil || u.transport == nil {
		return
	}
	u.transport.CloseIdleConnections()
}

// errorHandler is ReverseProxy.ErrorHandler. It is reached for Rewrite
// failures, RoundTrip errors, ModifyResponse errors and upgrade-handshake
// failures — but never for an error while copying the response body, which
// ReverseProxy signals by panicking with http.ErrAbortHandler (§7.6).
//
// Nothing from err reaches the client: the classified code goes into the JSON
// body and the cause goes into the log line.
func (u *Upstream) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	rc := reqctx.From(ctx)
	pe := Classify(err, ctx)

	// Written on the handler goroutine and read by the access log after the
	// handler returns (§11.3).
	rc.ErrorCode = string(pe.Code)

	attrs := []any{
		slog.String("request_id", rc.RequestID),
		slog.String("client_host", rc.ClientHost),
		slog.String("error_code", string(pe.Code)),
		slog.Int("status", pe.Status),
		slog.String("error", errText(err)),
	}
	switch pe.Code {
	case CodeClientGone:
		u.log.DebugContext(ctx, "client disconnected before response", attrs...)
	case CodeBlockedDestination, CodeUpstreamTLS, CodeUpstreamTimeout, CodeBodyTooLarge:
		u.log.WarnContext(ctx, "upstream request failed", attrs...)
	default:
		u.log.ErrorContext(ctx, "upstream request failed", attrs...)
	}

	WriteJSONError(w, pe.Status, pe.Code, rc.RequestID)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ensureInfo returns the request's reqctx.Info, attaching a fresh one first if
// the request never passed through the RequestID middleware.
//
// The detection relies on a documented property of reqctx.From: when the
// context carries no Info it returns a freshly allocated zero value on every
// call, precisely so that two unrelated callers cannot race on a shared
// fallback. Two calls returning the same pointer therefore mean a real Info is
// present; two different pointers mean there is none, and anything the proxy
// records would otherwise be written to a value with no reader.
//
// In the production chain the middleware always publishes an Info, so this
// costs one extra context lookup and no allocation. It matters for direct
// callers — a reload path, a test, a future embedding of this package —
// because without it Rewrite would stamp an empty X-Forwarded-Host.
func ensureInfo(r *http.Request) (*http.Request, *reqctx.Info) {
	ctx := r.Context()
	rc := reqctx.From(ctx)
	if again := reqctx.From(ctx); again != rc {
		rc = again
		rc.Start = time.Now()
		r = r.WithContext(reqctx.With(ctx, rc))
	}
	return r, rc
}

// isUnderDomain reports whether host is a strict subdomain of domain (ends in
// "."+domain). The apex (host == domain) is NOT under it, which is what keeps
// the apex on the static-target path.
func isUnderDomain(host, domain string) bool {
	return strings.HasSuffix(host, "."+domain)
}

// withTargetPort re-attaches target's port (if any) to a resolved host, so the
// outbound authority keeps the port the operator configured on the target (a
// test backend on 127.0.0.1:NNNN, say). host is never an IP literal here, so
// net.JoinHostPort's bracketing never applies.
func withTargetPort(host string, target *url.URL) string {
	if p := target.Port(); p != "" {
		return net.JoinHostPort(host, p)
	}
	return host
}

// clientProto derives the client-facing scheme from the inbound
// X-Forwarded-Proto that Caddy sets (§3.2).
//
// The inbound request's own TLS state is useless here: the Caddy to Go hop is
// always plaintext, so r.TLS is nil even for an HTTPS client. Anything other
// than a literal http or https is treated as https, because under-reporting
// the scheme is what would cause a Secure cookie to be dropped or a Location
// to be downgraded.
func clientProto(r *http.Request) string {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))) {
	case "http":
		return "http"
	case "https":
		return "https"
	default:
		return "https"
	}
}

// clientIP is the first inbound X-Forwarded-For element that parses as an IP,
// else the address part of RemoteAddr (§5.7).
func clientIP(r *http.Request) string {
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if addr, err := netip.ParseAddr(part); err == nil {
				return addr.String()
			}
			return remoteIP(r.RemoteAddr)
		}
	}
	return remoteIP(r.RemoteAddr)
}

// remoteIP strips the port from a RemoteAddr. A RemoteAddr with no port (a
// synthesised request in a test, or a Unix socket) is returned as is.
func remoteIP(remoteAddr string) string {
	if remoteAddr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// nowNanos is the clock the proxy stamps reqctx with. It exists as a variable
// only so the timestamps stay in one place.
func nowNanos() int64 { return time.Now().UnixNano() }
