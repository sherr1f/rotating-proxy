// Package config defines the on-disk configuration schema and its validation.
//
// The types in this file are the frozen contract from spec v3 §11.1: every
// other package binds to them. Decoding, env expansion and validation live in
// load.go and validate.go.
package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration so YAML can carry Go duration strings ("10s").
type Duration time.Duration

// UnmarshalYAML decodes a scalar via time.ParseDuration. A bare 0 is allowed.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return fmt.Errorf("duration must be a string like \"10s\": %w", err)
	}
	if s == "0" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Config is the root of the configuration file.
type Config struct {
	Server    ServerConfig               `yaml:"server"`
	Security  SecurityConfig             `yaml:"security"`
	Logging   LoggingConfig              `yaml:"logging"`
	Upstreams map[string]*UpstreamConfig `yaml:"upstreams"`
}

// ServerConfig configures the inbound listener. WriteTimeout and ReadTimeout
// default to 0 (unlimited) so that streaming responses are not truncated.
type ServerConfig struct {
	Listen            string   `yaml:"listen"`
	HealthListen      string   `yaml:"health_listen"`
	ReadHeaderTimeout Duration `yaml:"read_header_timeout"`
	ReadTimeout       Duration `yaml:"read_timeout"`
	WriteTimeout      Duration `yaml:"write_timeout"`
	IdleTimeout       Duration `yaml:"idle_timeout"`
	ShutdownGrace     Duration `yaml:"shutdown_grace"`
	MaxHeaderBytes    int      `yaml:"max_header_bytes"`
}

// SecurityConfig holds process-wide security controls. SharedSecret is
// resolved from the environment at Load time and is never serialised.
type SecurityConfig struct {
	SharedSecretEnv     string   `yaml:"shared_secret_env"`
	SharedSecret        []byte   `yaml:"-"`
	MaxRequestBodySize  int64    `yaml:"max_request_body_size"`
	AllowPrivateIPs     bool     `yaml:"allow_private_ips"`
	AllowedDestinations []string `yaml:"allowed_destinations"`
}

// DestinationAllowed reports whether host is permitted as a dial destination by
// allowed_destinations. It is the single matcher used both at startup
// (validateTarget) and on the request path (proxy.Upstream, for the dynamically
// resolved subdomain host), so the two can never diverge.
//
// Two entry forms:
//
//   - A bare host matches only an exactly equal host.
//   - A wildcard "*.<base>" matches any host strictly UNDER base: host must end
//     in "."+base with a non-empty prefix. It never matches base itself and
//     never a host that merely ends in base ("evilbase" vs "*.base").
//
// host is normalised (lower-cased, a single trailing dot dropped) before the
// comparison so that an upper-cased or fully-qualified resolved host still
// matches the lower-case entries validateSecurity has already shape-checked.
func (s *SecurityConfig) DestinationAllowed(host string) bool {
	if s == nil {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	for _, d := range s.AllowedDestinations {
		entry := strings.ToLower(strings.TrimSpace(d))
		if base, isWild := strings.CutPrefix(entry, "*."); isWild {
			// Strictly under base: a non-empty prefix then "."+base. len(h) >
			// len(base)+1 rejects h == base (empty prefix) while HasSuffix
			// rejects "evilbase" (no dot before base).
			if len(h) > len(base)+1 && strings.HasSuffix(h, "."+base) {
				return true
			}
			continue
		}
		if h == entry {
			return true
		}
	}
	return false
}

// LoggingConfig configures the structured logger.
type LoggingConfig struct {
	Level          string   `yaml:"level"`
	Format         string   `yaml:"format"`
	RedactHeaders  []string `yaml:"redact_headers"`
	LogRequestBody bool     `yaml:"log_request_body"`
}

// UpstreamConfig is one configured destination. Name is filled from the map key.
type UpstreamConfig struct {
	Name                  string             `yaml:"-"`
	LocalDomain           string             `yaml:"local_domain"`
	Target                string             `yaml:"target"`
	AllowInsecureUpstream bool               `yaml:"allow_insecure_upstream"`
	RewriteLocation       bool               `yaml:"rewrite_location"`
	Transport             TransportConfig    `yaml:"transport"`
	Cookies               CookieConfig       `yaml:"cookies"`
	RequestHeaders        HeaderPolicyConfig `yaml:"request_headers"`
	ResponseHeaders       HeaderPolicyConfig `yaml:"response_headers"`
	BodyRewrite           BodyRewriteConfig  `yaml:"body_rewrite"`
	Subdomains            SubdomainsConfig   `yaml:"subdomains"`
}

// SubdomainsConfig is the opt-in "whole-domain" mode: with it enabled, a single
// upstream owns an entire registrable domain, so EVERY subdomain under the
// local domain is proxied to the matching subdomain of the upstream suffix
// (e.g. askaj-api.aljazeera.colasloth.com -> askaj-api.aljazeera.net). This is
// what lets a browsing upstream reach CORS-guarded API subdomains that live on
// a sibling host of the page the client is actually viewing.
//
// It is OFF by default: an upstream with this block absent or Enabled=false
// behaves exactly as before (one static target host). Because the feature
// widens the set of hosts this process will dial, it is tied to a wildcard
// allowed_destinations entry (validateSubdomains enforces the coupling) and to
// the per-request destination check in proxy.Upstream.
type SubdomainsConfig struct {
	// Enabled turns the whole feature on. Everything else in this block is inert
	// while it is false (validateSubdomains does not even look at it).
	Enabled bool `yaml:"enabled"`
	// UpstreamSuffix is the registrable domain every local subdomain maps onto.
	// Empty means "derive it from the target host" (see SubdomainSuffix): the
	// target host with a leading "www." stripped, mirroring auto_host.
	UpstreamSuffix string `yaml:"upstream_suffix"`
	// Allow, when non-empty, restricts which subdomain PREFIXES may be proxied:
	// only a prefix listed here (lowercase LDH label sequence, e.g. "askaj-api")
	// is accepted, everything else is a 421. Empty means every syntactically
	// valid prefix is allowed.
	Allow []string `yaml:"allow"`
	// MaxDepth caps the number of labels in a subdomain prefix (0 means no cap
	// beyond the 253-byte host limit). It bounds how deep a client-supplied host
	// may nest before the mapper refuses it.
	MaxDepth int `yaml:"max_depth"`
}

// SubdomainSuffix returns the registrable domain this upstream's subdomains map
// onto: the explicit UpstreamSuffix when set, otherwise the target host with a
// single leading "www." stripped — the same rule expandAutoHost uses to derive
// the registrable parent. It is pure and mutates nothing; an unparsable target
// yields "", which validateSubdomains reports.
func (u *UpstreamConfig) SubdomainSuffix() string {
	if s := strings.ToLower(strings.TrimSpace(u.Subdomains.UpstreamSuffix)); s != "" {
		return s
	}
	t, err := url.Parse(u.Target)
	if err != nil {
		return ""
	}
	host := strings.ToLower(t.Hostname())
	return strings.TrimPrefix(host, "www.")
}

// BodyRewriteConfig turns on in-place text substitution of response bodies
// (spec §1.2 is explicit that this is out of the proxy's default scope; this
// block is the opt-in). It is OFF by default. When on, the response body of a
// textual content type is fully buffered, decompressed, every From->To pair is
// applied, and the body is re-emitted identity-encoded with a corrected
// Content-Length. Streaming and the bounded-memory guarantee (§7.1) do NOT
// hold for a rewritten response; a body whose declared or actual size exceeds
// MaxBytes is streamed through untouched instead.
type BodyRewriteConfig struct {
	Enabled bool `yaml:"enabled"`
	// AutoHost, when true (the default once Enabled), rewrites the upstream
	// target host to the local domain and the registrable parent (strip a
	// leading "www.") to the local domain, before any explicit Rules.
	AutoHost *bool `yaml:"auto_host"`
	// Hosts are additional hostname mappings, each expanded the way AutoHost
	// expands the target: the host as written AND its other www form. One
	// entry therefore covers both "instagram.com" and "www.instagram.com".
	// Use this for a domain this upstream does not itself target; use Rules
	// for any replacement that is not a hostname.
	Hosts []BodyRewriteHost `yaml:"hosts"`
	// Rules are additional literal replacements applied in order after the
	// auto-host and Hosts rules.
	Rules []BodyRewriteRule `yaml:"rules"`
	// ContentTypes selects which response bodies are eligible. Matching is on
	// the media type (the part before ';'). Empty means the built-in text set.
	ContentTypes []string `yaml:"content_types"`
	// MaxBytes caps the buffered body size. 0 means the built-in default.
	MaxBytes int64 `yaml:"max_bytes"`
	// RewriteHeaders names response headers whose values get the same From->To
	// replacer applied (e.g. Reporting-Endpoints, Report-To, which carry
	// absolute upstream URLs the browser beacons to directly). nil means the
	// built-in default set; an explicit empty list disables header rewriting.
	RewriteHeaders *[]string `yaml:"rewrite_headers"`
}

// BodyRewriteHost is one hostname mapping. Unlike a BodyRewriteRule it is not
// taken literally: From is expanded into both its bare and its "www." form, so
// {from: instagram.com, to: instagram.test} rewrites www.instagram.com as well.
// Both ends are plain hostnames -- no scheme, port or path.
type BodyRewriteHost struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

// BodyRewriteRule is one literal From->To substitution.
type BodyRewriteRule struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

// TransportConfig configures the per-upstream *http.Transport.
type TransportConfig struct {
	DialTimeout           Duration `yaml:"dial_timeout"`
	TLSHandshakeTimeout   Duration `yaml:"tls_handshake_timeout"`
	ResponseHeaderTimeout Duration `yaml:"response_header_timeout"`
	IdleConnTimeout       Duration `yaml:"idle_conn_timeout"`
	ExpectContinueTimeout Duration `yaml:"expect_continue_timeout"`
	MaxIdleConns          int      `yaml:"max_idle_conns"`
	MaxIdleConnsPerHost   int      `yaml:"max_idle_conns_per_host"`
	MaxConnsPerHost       int      `yaml:"max_conns_per_host"`
	ForceHTTP2            bool     `yaml:"force_http2"`
	CABundle              string   `yaml:"ca_bundle"`
}

// CookieConfig is the per-upstream cookie policy (spec §7.4).
type CookieConfig struct {
	ForwardRequestCookies bool `yaml:"forward_request_cookies"`
	PassSetCookie         bool `yaml:"pass_set_cookie"`
	RewriteDomain         bool `yaml:"rewrite_domain"`
	ForceSecure           bool `yaml:"force_secure"`
}

// HeaderPolicyConfig is the uncompiled form of a header policy (spec §5.1).
type HeaderPolicyConfig struct {
	Mode   string            `yaml:"mode"`
	Remove []string          `yaml:"remove"`
	Pass   []string          `yaml:"pass"`
	Set    map[string]string `yaml:"set"`
	Add    map[string]string `yaml:"add"`
}

// ValidationError identifies a single offending configuration key.
type ValidationError struct {
	Key string
	Msg string
}

func (e *ValidationError) Error() string { return "config: " + e.Key + ": " + e.Msg }
