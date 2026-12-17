// Package config defines the on-disk configuration schema and its validation.
//
// The types in this file are the frozen contract from spec v3 §11.1: every
// other package binds to them. Decoding, env expansion and validation live in
// load.go and validate.go.
package config

import (
	"fmt"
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
	// Rules are additional literal replacements applied in order after the
	// auto-host rules.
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
