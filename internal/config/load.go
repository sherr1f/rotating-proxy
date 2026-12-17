package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/local/go-proxy/internal/headers"
	"gopkg.in/yaml.v3"
)

// Documented defaults (spec §6, §8.1). They are applied before the YAML is
// decoded so that an omitted key takes the default and an explicitly written
// key always wins — including an explicit false or an explicit 0.
const (
	defaultListen             = ":8080"
	defaultHealthListen       = ":8081"
	defaultReadHeaderTimeout  = 10 * time.Second
	defaultIdleTimeout        = 120 * time.Second
	defaultShutdownGrace      = 30 * time.Second
	defaultMaxHeaderBytes     = 1 << 20  // 1 MiB
	defaultMaxRequestBodySize = 10 << 20 // 10 MiB
	defaultLogLevel           = "info"
	defaultLogFormat          = "json"

	// Per-upstream transport defaults (spec §6).
	defaultDialTimeout           = 10 * time.Second
	defaultTLSHandshakeTimeout   = 10 * time.Second
	defaultResponseHeaderTimeout = 30 * time.Second
	defaultIdleConnTimeout       = 90 * time.Second
	defaultExpectContinueTimeout = 1 * time.Second
	defaultMaxIdleConns          = 100
	defaultMaxIdleConnsPerHost   = 32
	// MaxConnsPerHost defaults to 0, which http.Transport reads as unlimited.
)

// Default returns the configuration the loader starts from: every documented
// default of spec §6 and §8.1 already applied. Decoding happens *into* this
// value, so a key absent from the file keeps its default while a key present in
// the file always wins — even when it is written as false or 0.
//
// Upstream entries cannot be pre-seeded this way: a map value is created fresh
// by the decoder for every key in the file. Their defaults are applied by
// applyUpstreamDefaults, which consults the parsed document to learn which keys
// were actually written rather than inspecting the Go zero value.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Listen:            defaultListen,
			HealthListen:      defaultHealthListen,
			ReadHeaderTimeout: Duration(defaultReadHeaderTimeout),
			// Streaming uploads and downloads must not be truncated, so both
			// body timeouts default to 0 = unlimited (spec §8.1).
			ReadTimeout:    0,
			WriteTimeout:   0,
			IdleTimeout:    Duration(defaultIdleTimeout),
			ShutdownGrace:  Duration(defaultShutdownGrace),
			MaxHeaderBytes: defaultMaxHeaderBytes,
		},
		Security: SecurityConfig{
			MaxRequestBodySize: defaultMaxRequestBodySize,
			AllowPrivateIPs:    false,
		},
		Logging: LoggingConfig{
			Level:          defaultLogLevel,
			Format:         defaultLogFormat,
			RedactHeaders:  []string{"Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Proxy-Auth"},
			LogRequestBody: false,
		},
		Upstreams: map[string]*UpstreamConfig{},
	}
}

// Load reads, decodes and validates the configuration file at path.
//
// lookupEnv is injected rather than taken from the process environment so that
// loading is hermetic and testable; cmd/proxy passes os.LookupEnv. A nil
// lookupEnv behaves like an empty environment, which turns every ${env:…}
// reference and the shared secret into a startup error instead of silently
// resolving against the real environment.
func Load(path string, lookupEnv func(string) (string, bool)) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: cannot open %s: %w", path, err)
	}
	defer f.Close()

	cfg, err := Parse(f, lookupEnv)
	if err != nil {
		return nil, fmt.Errorf("config: %s:\n%w", path, err)
	}
	return cfg, nil
}

// Parse runs the whole load pipeline against r:
//
//	Default() → YAML decode (KnownFields) → ${env:…} expansion →
//	UpstreamConfig.Name from the map key → Validate()
//
// Unknown keys are fatal: a typo such as "read_hedaer_timeout" would otherwise
// be silently ignored and leave the operator with a configuration that does not
// do what the file says.
func Parse(r io.Reader, lookupEnv func(string) (string, bool)) (*Config, error) {
	if r == nil {
		return nil, &ValidationError{Key: "", Msg: "no configuration source"}
	}
	if lookupEnv == nil {
		lookupEnv = func(string) (string, bool) { return "", false }
	}

	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("config: read: %w", err)
	}

	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		// io.EOF means an empty document; the defaults then fail Validate with
		// a list of the keys the operator actually has to supply.
		return nil, fmt.Errorf("config: %w", err)
	}
	// A second document would be silently ignored by the decoder above.
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, &ValidationError{Key: "", Msg: "file contains more than one YAML document"}
	}

	// The decoded structs cannot say whether a false or a 0 was written or
	// merely absent, so defaults are applied against the document itself.
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}

	var errs []error
	for _, name := range sortedUpstreamNames(cfg.Upstreams) {
		u := cfg.Upstreams[name]
		if u == nil {
			// "api:" with an empty body. Keep a value so validation reports
			// the missing keys instead of panicking.
			u = &UpstreamConfig{}
			cfg.Upstreams[name] = u
		}
		u.Name = name
		applyUpstreamDefaults(u, &doc, name)
		errs = append(errs, expandUpstreamEnv(u, lookupEnv)...)
	}

	// The shared secret is resolved here so that Validate can check its shape
	// and nothing downstream ever has to touch the environment again.
	if cfg.Security.SharedSecretEnv != "" {
		if v, ok := lookupEnv(cfg.Security.SharedSecretEnv); ok {
			cfg.Security.SharedSecret = []byte(v)
		}
	}

	if err := cfg.Validate(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cfg, nil
}

// sortedUpstreamNames returns the upstream keys in a deterministic order so
// that the joined error of a broken file reads the same on every run.
func sortedUpstreamNames(m map[string]*UpstreamConfig) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// applyUpstreamDefaults fills in the per-upstream defaults for every key the
// file did not write.
//
// This is the "explicit false" trap: rewrite_location, cookies.rewrite_domain
// and cookies.force_secure all default to true, so a plain
//
//	if !u.RewriteLocation { u.RewriteLocation = true }
//
// would silently resurrect a value the operator deliberately turned off. The
// decoded struct cannot distinguish "false" from "absent", so presence is read
// from the YAML document instead.
func applyUpstreamDefaults(u *UpstreamConfig, doc *yaml.Node, name string) {
	top := mappingKeys(doc, "upstreams", name)
	ck := mappingKeys(doc, "upstreams", name, "cookies")
	tr := mappingKeys(doc, "upstreams", name, "transport")

	if !top["rewrite_location"] {
		u.RewriteLocation = true
	}
	// allow_insecure_upstream defaults to false: an opt-in must be written.

	if !ck["rewrite_domain"] {
		u.Cookies.RewriteDomain = true
	}
	if !ck["force_secure"] {
		u.Cookies.ForceSecure = true
	}
	// forward_request_cookies and pass_set_cookie default to false (§7.4),
	// which is already the zero value.

	if !tr["dial_timeout"] {
		u.Transport.DialTimeout = Duration(defaultDialTimeout)
	}
	if !tr["tls_handshake_timeout"] {
		u.Transport.TLSHandshakeTimeout = Duration(defaultTLSHandshakeTimeout)
	}
	if !tr["response_header_timeout"] {
		u.Transport.ResponseHeaderTimeout = Duration(defaultResponseHeaderTimeout)
	}
	if !tr["idle_conn_timeout"] {
		u.Transport.IdleConnTimeout = Duration(defaultIdleConnTimeout)
	}
	if !tr["expect_continue_timeout"] {
		u.Transport.ExpectContinueTimeout = Duration(defaultExpectContinueTimeout)
	}
	if !tr["max_idle_conns"] {
		u.Transport.MaxIdleConns = defaultMaxIdleConns
	}
	if !tr["max_idle_conns_per_host"] {
		u.Transport.MaxIdleConnsPerHost = defaultMaxIdleConnsPerHost
	}
	if !tr["force_http2"] {
		u.Transport.ForceHTTP2 = true
	}
}

// mappingKeys returns the set of keys written in the mapping reached by
// following path from the document root. A missing or non-mapping node yields
// an empty set, which makes every key count as absent.
func mappingKeys(doc *yaml.Node, path ...string) map[string]bool {
	n := doc
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = n.Content[0]
	}
	for _, want := range path {
		n = mappingValue(n, want)
		if n == nil {
			return nil
		}
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	keys := make(map[string]bool, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		keys[n.Content[i].Value] = true
	}
	return keys
}

// mappingValue returns the value node for key in a mapping node, or nil.
func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// expandUpstreamEnv resolves ${env:…} in every set/add value of both header
// policies (spec §5.7), so that secrets are materialised once at load time and
// never survive into a compiled policy as a reference.
//
// Only set/add values may carry templates; nothing else in the file is
// expanded, which keeps targets and domains free of load-order surprises.
func expandUpstreamEnv(u *UpstreamConfig, lookupEnv func(string) (string, bool)) []error {
	var errs []error
	for _, p := range []struct {
		key string
		pol *HeaderPolicyConfig
	}{
		{"request_headers", &u.RequestHeaders},
		{"response_headers", &u.ResponseHeaders},
	} {
		for _, f := range []struct {
			key string
			m   map[string]string
		}{
			{"set", p.pol.Set},
			{"add", p.pol.Add},
		} {
			for _, name := range sortedKeys(f.m) {
				expanded, err := headers.ExpandEnv(f.m[name], lookupEnv)
				if err != nil {
					errs = append(errs, &ValidationError{
						Key: fmt.Sprintf("upstreams.%s.%s.%s.%s", u.Name, p.key, f.key, name),
						Msg: err.Error(),
					})
					// Neutralise the value that could not be expanded. The
					// error above is the specific one — it names the key and
					// the environment variable — and leaving the unexpanded
					// "${env:…}" in place would make the dry-run compile in
					// Validate report the same root cause a second time, in
					// vaguer terms, against the parent block. Only this one
					// value is blanked, so any unrelated problem elsewhere in
					// the block is still found. Parse never returns a config
					// when errs is non-empty, so the edit cannot escape.
					f.m[name] = ""
					continue
				}
				f.m[name] = expanded
			}
		}
	}
	return errs
}

// sortedKeys returns a map's keys in a deterministic order.
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
