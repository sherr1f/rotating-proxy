package config

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/local/go-proxy/internal/headers"
	"github.com/local/go-proxy/internal/netguard"
)

// minSharedSecretLen is the smallest shared secret the proxy will start with.
//
// Spec §8.2 requires at least 32 bytes. The secret is the only thing standing
// between the open internet and the proxy when Caddy is bypassed, and it is
// compared in constant time on every request, so there is no reason to allow a
// guessable one.
const minSharedSecretLen = 32

// redactedSecretChars are the bytes a shared secret may not contain. Caddy
// substitutes the value into the Caddyfile as a single parse-time token (§12):
// whitespace would split it in two, and quotes, braces and backslashes change
// how the tokeniser reads the rest of the file. The failure would be silent —
// the proxy would simply reject every request — so it is caught here.
const forbiddenSecretChars = " \t\r\n\v\f\"'{}\\"

// hostnameRE is the local_domain shape required by §8.2: lowercase LDH labels
// separated by dots, no port, no trailing dot.
var hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// warnf reports a non-fatal configuration problem (§8.2 calls these warnings,
// not errors). Validate runs before the logger exists, so warnings go to
// stderr; it is a package variable only so tests can capture them.
var warnf = func(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "config: WARNING: "+format+"\n", args...)
}

// collector accumulates every problem found so that one run of Validate
// reports the whole list instead of making the operator fix the file one error
// per restart.
type collector struct{ errs []error }

// add records one offending key. Key is the dotted path into the file.
func (c *collector) add(key, format string, args ...any) {
	c.errs = append(c.errs, &ValidationError{Key: key, Msg: fmt.Sprintf(format, args...)})
}

// Validate checks the whole configuration and reports *every* violation at
// once as an errors.Join of *ValidationError values, each naming the offending
// key (§8.2, acceptance criterion 9).
//
// It is pure: it never reads the environment and never mutates c. Among other
// things it compiles both header policies of every upstream as a dry run, so a
// policy that could not be compiled at request-routing time is a startup error
// here instead.
func (c *Config) Validate() error {
	v := &collector{}
	if c == nil {
		v.add("", "no configuration")
		return errors.Join(v.errs...)
	}
	c.validateServer(v)
	c.validateSecurity(v)
	c.validateLogging(v)
	c.validateUpstreams(v)

	if len(v.errs) == 0 {
		return nil
	}
	return errors.Join(v.errs...)
}

func (c *Config) validateServer(v *collector) {
	s := &c.Server
	validateHostPort(v, "server.listen", s.Listen)
	validateHostPort(v, "server.health_listen", s.HealthListen)

	if s.Listen != "" && s.Listen == s.HealthListen {
		v.add("server.health_listen", "must differ from server.listen (%q): the health endpoints are deliberately not reachable through Caddy", s.Listen)
	}
	if s.ShutdownGrace <= 0 {
		v.add("server.shutdown_grace", "must be greater than 0: without a grace period in-flight requests are cut off at shutdown")
	}
	if s.ReadHeaderTimeout <= 0 {
		v.add("server.read_header_timeout", "must be greater than 0: a 0 value lets a slowloris client hold a connection open forever")
	}
	// read_timeout and write_timeout are deliberately allowed to be 0
	// (unlimited) so streaming bodies are not truncated; negatives are not.
	for _, f := range []struct {
		key string
		d   Duration
	}{
		{"server.read_timeout", s.ReadTimeout},
		{"server.write_timeout", s.WriteTimeout},
		{"server.idle_timeout", s.IdleTimeout},
	} {
		if f.d < 0 {
			v.add(f.key, "must not be negative")
		}
	}
	if s.MaxHeaderBytes < 0 {
		v.add("server.max_header_bytes", "must not be negative")
	}
}

func (c *Config) validateSecurity(v *collector) {
	s := &c.Security

	switch {
	case s.SharedSecretEnv == "":
		v.add("security.shared_secret_env", "is required: it names the environment variable holding the admission secret (§3.2)")
	case !isEnvName(s.SharedSecretEnv):
		v.add("security.shared_secret_env", "%q is not a valid environment variable name", s.SharedSecretEnv)
	case len(s.SharedSecret) == 0:
		v.add("security.shared_secret_env", "environment variable %q is unset or empty", s.SharedSecretEnv)
	default:
		if n := len(s.SharedSecret); n < minSharedSecretLen {
			v.add("security.shared_secret_env", "environment variable %q holds %d bytes; at least %d are required", s.SharedSecretEnv, n, minSharedSecretLen)
		}
		if i := strings.IndexAny(string(s.SharedSecret), forbiddenSecretChars); i >= 0 {
			v.add("security.shared_secret_env", "environment variable %q contains a forbidden character at offset %d: the secret must survive Caddyfile tokenisation as a single token, so whitespace, quotes, braces and backslashes are rejected (§12)", s.SharedSecretEnv, i)
		}
	}

	if s.MaxRequestBodySize <= 0 {
		v.add("security.max_request_body_size", "must be greater than 0")
	}

	if len(s.AllowedDestinations) == 0 {
		v.add("security.allowed_destinations", "must list at least one host: every upstream target host has to appear here (§9.1)")
	}
	seen := make(map[string]bool, len(s.AllowedDestinations))
	for i, d := range s.AllowedDestinations {
		key := fmt.Sprintf("security.allowed_destinations[%d]", i)
		if strings.TrimSpace(d) == "" {
			v.add(key, "is empty")
			continue
		}
		// A wildcard "*.<base>" entry widens the destination surface to every
		// host under base (§9.1, subdomain mode). It is handled separately
		// because normaliseHost would reject the leading "*." as a stray label.
		if base, isWild := strings.CutPrefix(strings.TrimSpace(d), "*."); isWild {
			validateWildcardDestination(v, key, d, base, seen)
			continue
		}
		host := normaliseHost(d)
		if host != d {
			v.add(key, "%q must be a bare lowercase host with no port, scheme or path (did you mean %q?)", d, host)
			continue
		}
		if seen[host] {
			v.add(key, "duplicate entry %q", host)
		}
		seen[host] = true
	}

	if s.AllowPrivateIPs {
		warnf("security.allow_private_ips is true: SSRF containment is DISABLED. " +
			"The proxy may now dial loopback, link-local (169.254.169.254 cloud metadata), " +
			"RFC1918 and CGNAT addresses. Use this only in tests or on an isolated network.")
	}
}

// validateWildcardDestination checks a "*.<base>" allowed_destinations entry.
// base is the tail after the "*.". A wildcard turns a single host into "every
// host under base", so it is shape-checked strictly and the enlarged surface is
// always announced with a warning.
//
// It must be a bare lowercase hostname (no scheme, port or path) with at least
// two labels and must not be an IP: "*.net"/"*.com" would hand the proxy a
// whole public suffix, and "*.1.2.3.4" is meaningless. There is deliberately no
// public-suffix list here (the dependency rule allows only yaml.v3), so a
// multi-label public suffix such as "*.co.uk" is NOT recognised as over-broad —
// that breadth is the operator's responsibility, and the warning says so.
func validateWildcardDestination(v *collector, key, raw, base string, seen map[string]bool) {
	if base == "" {
		v.add(key, "%q has no base after \"*.\"", raw)
		return
	}
	if _, err := netip.ParseAddr(base); err == nil {
		v.add(key, "%q: an IP address cannot be a wildcard base", raw)
		return
	}
	if !hostnameRE.MatchString(base) {
		v.add(key, "%q: %q is not a bare lowercase hostname tail (no scheme, port or path)", raw, base)
		return
	}
	if strings.Count(base, ".") < 1 {
		v.add(key, "%q: a wildcard base needs at least two labels; %q is a public suffix and would be far too broad", raw, base)
		return
	}
	entry := "*." + base
	if seen[entry] {
		v.add(key, "duplicate entry %q", entry)
		return
	}
	seen[entry] = true
	warnf("security.allowed_destinations: %q permits dialling EVERY host under %q, a much larger destination surface than a single host. No public-suffix list is available, so a multi-label public suffix (e.g. \"*.co.uk\") is NOT rejected as over-broad; that is the operator's responsibility.", entry, base)
}

func (c *Config) validateLogging(v *collector) {
	// These two are re-checked here rather than delegated to logging.New
	// because §11.1 keeps config independent of logging; the sets must stay in
	// step with logging.New.
	switch strings.ToLower(c.Logging.Level) {
	case "debug", "info", "warn", "error":
	default:
		v.add("logging.level", "%q is not a known level (debug, info, warn, error)", c.Logging.Level)
	}
	switch strings.ToLower(c.Logging.Format) {
	case "json", "text":
	default:
		v.add("logging.format", "%q is not a known format (json, text)", c.Logging.Format)
	}
	for i, h := range c.Logging.RedactHeaders {
		if err := headers.ValidateName(h); err != nil {
			v.add(fmt.Sprintf("logging.redact_headers[%d]", i), "%v", err)
		}
	}
}

func (c *Config) validateUpstreams(v *collector) {
	if len(c.Upstreams) == 0 {
		v.add("upstreams", "at least one upstream must be configured")
		return
	}

	domains := make(map[string]string, len(c.Upstreams)) // local_domain → upstream name
	for _, name := range sortedUpstreamNames(c.Upstreams) {
		u := c.Upstreams[name]
		base := "upstreams." + name
		if u == nil {
			v.add(base, "is empty")
			continue
		}
		if name == "" {
			v.add("upstreams", "an upstream name may not be empty")
		}
		c.validateLocalDomain(v, u, base+".local_domain", name, domains)
		c.validateTarget(v, u, base+".target")
		validateCABundle(v, base+".transport.ca_bundle", u.Transport.CABundle)
		validateTransport(v, u, base+".transport")
		validatePolicy(v, base+".request_headers", &u.RequestHeaders, headers.Request)
		validatePolicy(v, base+".response_headers", &u.ResponseHeaders, headers.Response)
		validateBodyRewrite(v, base+".body_rewrite", &u.BodyRewrite)
		c.validateSubdomains(v, base+".subdomains", u)
	}
}

// validateSubdomains checks the opt-in whole-domain mode. Like
// validateBodyRewrite it is a no-op for a disabled block: the fields are inert
// and warning about an unused suffix would be noise.
//
// The rules (§9.1, subdomain mode):
//
//   - The effective suffix (SubdomainSuffix) must be a bare lowercase hostname
//     with at least two labels — a single-label suffix would route a whole
//     public suffix through one upstream.
//   - The target host must be the suffix or a host under it, and must not be an
//     IP: the static target and the subdomains it fans out to have to agree.
//   - allowed_destinations must cover "*.<suffix>", otherwise the per-request
//     destination check would reject every mapped host at runtime. The error
//     names the exact entry to add.
//   - Each allow entry is a lowercase LDH label sequence, with no duplicates.
//   - max_depth is in 0..5 (0 means "no label cap beyond the 253-byte limit").
//
// The 253-byte local_domain+prefix bound is left to runtime: it depends on the
// client-supplied prefix, which validation never sees.
func (c *Config) validateSubdomains(v *collector, base string, u *UpstreamConfig) {
	s := &u.Subdomains
	if !s.Enabled {
		return
	}

	suffix := u.SubdomainSuffix()
	switch {
	case suffix == "":
		v.add(base+".upstream_suffix", "cannot be determined: set it explicitly, or give the upstream a target whose host is the registrable domain")
	case !hostnameRE.MatchString(suffix):
		v.add(base+".upstream_suffix", "%q is not a bare lowercase hostname", suffix)
	case strings.Count(suffix, ".") < 1:
		v.add(base+".upstream_suffix", "%q must have at least two labels: a single-label suffix would route an entire public suffix through this upstream", suffix)
	default:
		c.validateSubdomainTarget(v, base, u, suffix)
		c.validateSubdomainAllowlist(v, base, suffix)
	}

	seen := make(map[string]bool, len(s.Allow))
	for i, a := range s.Allow {
		key := fmt.Sprintf("%s.allow[%d]", base, i)
		if a == "" {
			v.add(key, "is empty")
			continue
		}
		if a != strings.ToLower(a) || !hostnameRE.MatchString(a) {
			v.add(key, "%q is not a lowercase LDH label sequence (e.g. \"askaj-api\")", a)
			continue
		}
		tooLong := false
		for _, label := range strings.Split(a, ".") {
			if len(label) > 63 {
				v.add(key, "label %q is longer than 63 bytes", label)
				tooLong = true
				break
			}
		}
		if tooLong {
			continue
		}
		if seen[a] {
			v.add(key, "duplicate entry %q", a)
			continue
		}
		seen[a] = true
	}

	if s.MaxDepth < 0 || s.MaxDepth > 5 {
		v.add(base+".max_depth", "must be between 0 and 5 (got %d)", s.MaxDepth)
	}

	if c.Security.AllowPrivateIPs {
		warnf("%s is enabled together with security.allow_private_ips: a client-chosen subdomain prefix now controls part of the dialled host AND SSRF containment is off; keep allow_private_ips false outside tests.", base)
	}
}

// validateSubdomainTarget enforces that the static target host agrees with the
// subdomain suffix (target errors themselves are left to validateTarget).
func (c *Config) validateSubdomainTarget(v *collector, base string, u *UpstreamConfig, suffix string) {
	t, err := url.Parse(u.Target)
	if err != nil || t.Hostname() == "" {
		return
	}
	host := strings.ToLower(t.Hostname())
	if _, err := netip.ParseAddr(host); err == nil {
		v.add(base, "the target host %q is an IP address; subdomain proxying needs a hostname target under %q", host, suffix)
		return
	}
	if host != suffix && !strings.HasSuffix(host, "."+suffix) {
		v.add(base, "the target host %q is not under upstream_suffix %q: the static target and the subdomain suffix must agree", host, suffix)
	}
}

// validateSubdomainAllowlist requires a wildcard allowed_destinations entry that
// covers every host the mapper can produce ("<prefix>."+suffix). A broader
// wildcard that already covers the suffix as a host covers every subdomain of
// it too, so DestinationAllowed-style coverage of the suffix itself is the
// exact condition.
func (c *Config) validateSubdomainAllowlist(v *collector, base, suffix string) {
	for _, d := range c.Security.AllowedDestinations {
		if wbase, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(d)), "*."); ok {
			if suffix == wbase || strings.HasSuffix(suffix, "."+wbase) {
				return
			}
		}
	}
	v.add(base, "subdomain proxying under %q requires a wildcard destination: add %q to security.allowed_destinations", suffix, "*."+suffix)
}

// validateBodyRewrite checks the opt-in response-body rewriter. compile time
// (proxy.compileBodyRewriter) rejects the same malformed entries, but doing it
// here too is what gives the operator the dotted key and the whole list of
// problems at once (§8.2) instead of one error per restart.
//
// A disabled block is not checked at all: it is inert, and warning about a
// commented-out mapping that nothing reads would be noise.
func validateBodyRewrite(v *collector, base string, b *BodyRewriteConfig) {
	if !b.Enabled {
		return
	}
	if b.MaxBytes < 0 {
		v.add(base+".max_bytes", "must not be negative (got %d)", b.MaxBytes)
	}
	for i, h := range b.Hosts {
		key := fmt.Sprintf("%s.hosts[%d]", base, i)
		// Trim + lowercase only, matching what the compiler stores: going
		// through normaliseHost would quietly accept "https://instagram.com"
		// (net.SplitHostPort reads it as host "https"), and hostnameRE is what
		// actually rejects a scheme, port or path here.
		from := strings.ToLower(strings.TrimSpace(h.From))
		to := strings.ToLower(strings.TrimSpace(h.To))
		// A CR/LF/NUL is caught before the hostname shape so the operator sees
		// the injection, not the vaguer "not a bare hostname" — though
		// hostnameRE would reject a control char on its own (it is anchored
		// and the char class has no control bytes), so this is belt and braces
		// for the one field that is also a header-value source.
		switch {
		case from == "":
			v.add(key+".from", "is required: it is the hostname to replace")
		case checkRewriteValue(v, key+".from", h.From):
			// CR/LF/NUL already reported; skip the hostname check.
		case !hostnameRE.MatchString(from):
			v.add(key+".from", "%q is not a bare hostname: no scheme, port or path (use body_rewrite.rules for a non-hostname replacement)", h.From)
		}
		switch {
		case to == "":
			v.add(key+".to", "is required: it is the local domain to point at")
		case checkRewriteValue(v, key+".to", h.To):
		case !hostnameRE.MatchString(to):
			v.add(key+".to", "%q is not a bare hostname: no scheme, port or path", h.To)
		}
		if from != "" && from == to {
			v.add(key, "from == to (%q): the mapping would do nothing", from)
		}
	}
	for i, r := range b.Rules {
		key := fmt.Sprintf("%s.rules[%d]", base, i)
		if r.From == "" {
			v.add(key+".from", "is required: it is the literal text to replace")
			continue
		}
		// Both ends are substituted verbatim into response bodies AND, via
		// rewrite_headers, into response header values, so a CR/LF/NUL here is
		// a header-injection vector in the very component meant to sanitise
		// (§5.6). "to" is checked even though it may legitimately be empty
		// (a deletion rule), because an empty string passes the guard anyway.
		fromBad := checkRewriteValue(v, key+".from", r.From)
		toBad := checkRewriteValue(v, key+".to", r.To)
		if !fromBad && !toBad && r.From == r.To {
			v.add(key, "from == to (%q): the rule would do nothing", r.From)
		}
	}
	validateRewriteHeaders(v, base, b.RewriteHeaders)
}

// bodyRewriteExcludedHeaders mirrors proxy.bodyRewriteExcludedHeaders: the
// response headers the body rewriter silently refuses to touch. Set-Cookie
// and Location have their own rewrite paths (§7.4 cookies, rewrite_location);
// the hop-by-hop headers are framing-owned and must never be text-rewritten.
// config cannot import proxy (that would be an import cycle), so the set is
// restated here; it is small and stable.
var bodyRewriteExcludedHeaders = func() map[string]struct{} {
	m := map[string]struct{}{}
	for _, h := range []string{
		"Set-Cookie", "Location",
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		m[textproto.CanonicalMIMEHeaderKey(h)] = struct{}{}
	}
	return m
}()

// validateRewriteHeaders warns — rather than errors — about rewrite_headers
// entries the compiler will silently drop. A nil pointer means "use the
// built-in default set" and names nothing to warn about; an explicit list may
// mix headers that work with ones that do not, and the operator must keep the
// working ones, so a dropped entry is a warning (§8.2 style, like
// allow_private_ips), never a fatal error. Each warning names the exact key
// and why the entry is ignored so a config that "rewrites Set-Cookie" does not
// quietly do nothing.
func validateRewriteHeaders(v *collector, base string, names *[]string) {
	if names == nil {
		return
	}
	for i, h := range *names {
		name := strings.TrimSpace(h)
		if name == "" {
			continue
		}
		canon := textproto.CanonicalMIMEHeaderKey(name)
		if _, excluded := bodyRewriteExcludedHeaders[canon]; excluded {
			warnf("%s.rewrite_headers[%d]: header %q cannot be rewritten by the body rewriter and will be ignored; it has its own rewrite path (Set-Cookie via the cookies block, Location via rewrite_location) or is a framing-owned hop-by-hop header", base, i, canon)
		}
	}
}

// checkRewriteValue rejects CR/LF/NUL in a body-rewrite replacement value and
// reports it against key, returning true when the value was rejected. These
// values reach response header values as well as bodies (via rewrite_headers),
// so the same injection guard the header engine applies to set/add values
// (§5.6) is applied here.
func checkRewriteValue(v *collector, key, value string) bool {
	if err := headers.ValidateValue(value); err != nil {
		v.add(key, "%v", err)
		return true
	}
	return false
}

func (c *Config) validateLocalDomain(v *collector, u *UpstreamConfig, key, name string, domains map[string]string) {
	d := u.LocalDomain
	switch {
	case d == "":
		v.add(key, "is required: it is the Host Caddy forwards under (§3.2)")
		return
	case d != strings.ToLower(d):
		v.add(key, "%q must be lowercase: routing keys are lowercased before lookup, so an uppercase domain could never match", d)
		return
	case strings.Contains(d, ":"):
		v.add(key, "%q must not include a port", d)
		return
	case len(d) > 253:
		v.add(key, "%q is longer than 253 bytes", d)
		return
	case !hostnameRE.MatchString(d):
		v.add(key, "%q is not a valid hostname", d)
		return
	}
	for _, label := range strings.Split(d, ".") {
		if len(label) > 63 {
			v.add(key, "label %q is longer than 63 bytes", label)
			return
		}
	}
	if other, dup := domains[d]; dup {
		v.add(key, "duplicate local_domain %q: already used by upstreams.%s", d, other)
		return
	}
	domains[d] = name
}

// validateTarget enforces §8.2's target rules.
//
// The "no path" rule is load-bearing, not cosmetic: httputil.ReverseProxy's
// Rewrite helper SetURL joins the target path with the inbound path, and that
// join only leaves the request's RawPath untouched when the target contributes
// no path of its own. Give the target even a bare trailing "/" and the join
// re-derives the outbound path from the *decoded* URL.Path, so "%2F" collapses
// to "/" and "//" collapses to "/" — the proxy would silently hand the upstream
// a different path than the client asked for (T-PRX-09). Hence: empty Path,
// RawPath, RawQuery, Fragment and User.
func (c *Config) validateTarget(v *collector, u *UpstreamConfig, key string) {
	if u.Target == "" {
		v.add(key, "is required")
		return
	}
	t, err := url.Parse(u.Target)
	if err != nil {
		v.add(key, "%q is not a valid URL: %v", u.Target, err)
		return
	}

	switch t.Scheme {
	case "https":
	case "http":
		if !u.AllowInsecureUpstream {
			v.add(key, "%q uses scheme \"http\"; set allow_insecure_upstream: true on this upstream to accept an unencrypted hop", u.Target)
		}
	case "":
		v.add(key, "%q has no scheme; it must be an absolute https:// URL", u.Target)
	default:
		v.add(key, "scheme %q is not supported; use https (or http with allow_insecure_upstream)", t.Scheme)
	}

	if t.Opaque != "" {
		v.add(key, "%q is not a hierarchical URL", u.Target)
		return
	}
	if t.Path != "" || t.RawPath != "" {
		v.add(key, "%q must have no path (a trailing %q counts as a path): a target path makes ReverseProxy re-join and normalise the request path, destroying %%2F and empty segments", u.Target, "/")
	}
	if t.RawQuery != "" || t.ForceQuery {
		v.add(key, "%q must have no query string", u.Target)
	}
	if t.Fragment != "" {
		v.add(key, "%q must have no fragment", u.Target)
	}
	if t.User != nil {
		v.add(key, "%q must have no userinfo: credentials belong in a request_headers set rule, not in the target", u.Target)
	}

	host := t.Hostname()
	if host == "" {
		v.add(key, "%q has no host", u.Target)
		return
	}
	if port := t.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			v.add(key, "%q has an invalid port %q", u.Target, port)
		}
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		// An IP literal target bypasses DNS entirely, so it is the one case
		// netguard's dial-time Control hook cannot warn about early (§8.2).
		if !c.Security.AllowPrivateIPs && !netguard.IsPublicUnicast(ip) {
			v.add(key, "%q is not a public unicast address; set security.allow_private_ips: true to permit it", host)
		}
	}

	// DestinationAllowed is the same matcher the request path uses, so an exact
	// entry still matches exactly while a wildcard "*.<base>" can now cover a
	// static target host that falls under base too.
	if !c.Security.DestinationAllowed(host) {
		v.add(key, "host %q does not appear in security.allowed_destinations", host)
	}
}

func validateTransport(v *collector, u *UpstreamConfig, base string) {
	t := &u.Transport
	for _, f := range []struct {
		key string
		d   Duration
	}{
		{base + ".dial_timeout", t.DialTimeout},
		{base + ".tls_handshake_timeout", t.TLSHandshakeTimeout},
		{base + ".response_header_timeout", t.ResponseHeaderTimeout},
		{base + ".idle_conn_timeout", t.IdleConnTimeout},
		{base + ".expect_continue_timeout", t.ExpectContinueTimeout},
	} {
		if f.d < 0 {
			v.add(f.key, "must not be negative")
		}
	}
	for _, f := range []struct {
		key string
		n   int
	}{
		{base + ".max_idle_conns", t.MaxIdleConns},
		{base + ".max_idle_conns_per_host", t.MaxIdleConnsPerHost},
		{base + ".max_conns_per_host", t.MaxConnsPerHost},
	} {
		if f.n < 0 {
			v.add(f.key, "must not be negative (0 means unlimited)")
		}
	}
}

// validateCABundle checks that a configured bundle exists and holds at least
// one parseable certificate, so a typo'd path is a boot error rather than a
// handshake failure on the first request (§6).
func validateCABundle(v *collector, key, path string) {
	if path == "" {
		return
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		v.add(key, "cannot read %q: %v", path, err)
		return
	}
	n := 0
	for rest := pemBytes; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			v.add(key, "%q contains an unparseable certificate: %v", path, err)
			return
		}
		n++
	}
	if n == 0 {
		v.add(key, "%q contains no PEM certificate", path)
	}
}

// validatePolicy applies the §8.2 rules that headers.Compile deliberately
// leaves to the configuration layer, reporting each problem against the exact
// key that caused it, and then compiles the block as a dry run so that nothing
// headers.Compile rejects can reach the hot path.
func validatePolicy(v *collector, base string, p *HeaderPolicyConfig, dir headers.Direction) {
	before := len(v.errs)

	mode, modeOK := parseMode(p.Mode)
	if !modeOK {
		if p.Mode == "" {
			v.add(base+".mode", "is required: write \"denylist\" or \"allowlist\" explicitly, there is no default")
		} else {
			v.add(base+".mode", "%q is not a known mode (denylist, allowlist)", p.Mode)
		}
	}

	checkNameList(v, base+".remove", p.Remove)
	checkNameList(v, base+".pass", p.Pass)
	checkRules(v, base+".set", p.Set)
	checkRules(v, base+".add", p.Add)
	checkSetAddOverlap(v, base, p)

	if modeOK {
		switch mode {
		case headers.Allowlist:
			if len(p.Pass) == 0 && len(p.Set) == 0 && len(p.Add) == 0 {
				v.add(base+".pass", "allowlist mode with an empty pass, set and add would drop every header the implicit-pass set does not cover; list what should survive or use denylist mode")
			}
		case headers.Denylist:
			// §8.2: a warning, not an error — pass is simply inert here.
			if len(p.Pass) > 0 {
				warnf("%s.pass lists %d header(s) but %s.mode is \"denylist\": pass is inert in denylist mode and will have no effect", base, len(p.Pass), base)
			}
		}
	}

	if !modeOK || len(v.errs) != before {
		// The precise per-key errors above already describe the problem;
		// re-reporting the joined Compile error would only duplicate them.
		return
	}
	if _, err := headers.Compile(dir, headers.Spec{
		Mode:   mode,
		Remove: p.Remove,
		Pass:   p.Pass,
		Set:    p.Set,
		Add:    p.Add,
	}); err != nil {
		v.add(base, "%v", err)
	}
}

// checkNameList validates a remove/pass list entry by entry.
func checkNameList(v *collector, key string, names []string) {
	seen := make(map[string]int, len(names))
	for i, raw := range names {
		k := fmt.Sprintf("%s[%d]", key, i)
		if err := headers.ValidateName(raw); err != nil {
			v.add(k, "%v", err)
			continue
		}
		name := textproto.CanonicalMIMEHeaderKey(raw)
		if !checkReserved(v, k, name) {
			continue
		}
		if j, dup := seen[name]; dup {
			v.add(k, "%q duplicates entry [%d]", raw, j)
			continue
		}
		seen[name] = i
	}
}

// checkRules validates a set/add map name by name and value by value.
func checkRules(v *collector, key string, m map[string]string) {
	canon := make(map[string]string, len(m))
	for _, raw := range sortedKeys(m) {
		k := key + "." + raw
		if err := headers.ValidateName(raw); err != nil {
			v.add(k, "%v", err)
			continue
		}
		name := textproto.CanonicalMIMEHeaderKey(raw)
		if !checkReserved(v, k, name) {
			continue
		}
		if other, dup := canon[name]; dup {
			v.add(k, "%q and %q are the same header", raw, other)
			continue
		}
		canon[name] = raw
		if err := headers.ValidateValue(m[raw]); err != nil {
			v.add(k, "%v", err)
		}
	}
}

// checkReserved rejects the headers config may never name. It reports true
// when the name is usable.
func checkReserved(v *collector, key, canonical string) bool {
	switch {
	case canonical == "X-Request-Id":
		// Called out separately from the rest of the exempt set because the
		// mistake is a plausible one: the proxy generates or revalidates the
		// id itself in RequestID (§4.1) and sets it on both the outbound
		// request and the response, so a config entry would either be
		// overwritten or forge the id used for correlation.
		v.add(key, "X-Request-Id is reserved: the proxy sets it itself (§4.1); use ${request_id} in another header instead")
		return false
	case headers.IsExempt(canonical):
		v.add(key, "%q is exempt from the policy engine and may not be named in config (§5.3)", canonical)
		return false
	}
	return true
}

// checkSetAddOverlap rejects a name present in both set and add of one block:
// set replaces every value and add then appends to it, so the pair is never
// what the operator meant (§8.2).
func checkSetAddOverlap(v *collector, base string, p *HeaderPolicyConfig) {
	if len(p.Set) == 0 || len(p.Add) == 0 {
		return
	}
	inSet := make(map[string]string, len(p.Set))
	for _, raw := range sortedKeys(p.Set) {
		inSet[textproto.CanonicalMIMEHeaderKey(raw)] = raw
	}
	for _, raw := range sortedKeys(p.Add) {
		if other, both := inSet[textproto.CanonicalMIMEHeaderKey(raw)]; both {
			v.add(base+".add."+raw, "%q also appears in %s.set; a header may be set or added, not both", other, base)
		}
	}
}

// parseMode maps the configured mode string onto headers.Mode. The empty
// string is not a valid mode: §8.2 requires it to be written explicitly so
// that a block's filtering discipline is never implied by a default.
func parseMode(s string) (headers.Mode, bool) {
	switch s {
	case "denylist":
		return headers.Denylist, true
	case "allowlist":
		return headers.Allowlist, true
	}
	return headers.Denylist, false
}

// validateHostPort checks a listen address of the form [host]:port.
func validateHostPort(v *collector, key, addr string) {
	if addr == "" {
		v.add(key, "is required (for example \":8080\")")
		return
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		v.add(key, "%q is not a valid host:port address: %v", addr, err)
		return
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		v.add(key, "%q has an invalid port %q", addr, port)
		return
	}
	if host != "" {
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil && !hostnameRE.MatchString(strings.ToLower(host)) {
			v.add(key, "%q has an invalid host %q", addr, host)
		}
	}
}

// isEnvName reports whether s is a plausible environment variable name.
func isEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// normaliseHost lowercases a destination entry and strips a port and brackets
// so that comparisons against a target hostname are apples to apples.
func normaliseHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.Trim(s, "[]")
}
