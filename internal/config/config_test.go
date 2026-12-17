package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testSecret is a shared secret that satisfies §8.2: long enough and free of
// anything Caddy's tokeniser would choke on.
var testSecret = strings.Repeat("a", 40)

// testEnv is the environment every hermetic test resolves against. Nothing in
// this package ever reads the real process environment.
func testEnv(extra map[string]string) func(string) (string, bool) {
	env := map[string]string{
		"PROXY_SHARED_SECRET": testSecret,
		"API_TOKEN":           "t0ken-abc",
	}
	for k, v := range extra {
		env[k] = v
	}
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

// fullExample is the configuration of spec §8.1, with idle_conn_timeout added
// so that the 90s duration form is exercised too.
const fullExample = `
server:
  listen:              ":8080"
  health_listen:       ":8081"
  read_header_timeout: 10s
  read_timeout:        0s
  write_timeout:       0s
  idle_timeout:        120s
  max_header_bytes:    1048576
  shutdown_grace:      30s

security:
  shared_secret_env:     PROXY_SHARED_SECRET
  max_request_body_size: 10485760
  allow_private_ips:     false
  allowed_destinations:
    - "httpbin.org"
    - "api.example.com"

logging:
  level:            "info"
  format:           "json"
  redact_headers:   ["Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Proxy-Auth"]
  log_request_body: false

upstreams:
  httpbin:
    local_domain: "httpbin.test"
    target:       "https://httpbin.org"
    rewrite_location: true

    transport:
      dial_timeout:            10s
      idle_conn_timeout:       90s
      response_header_timeout: 30s
      max_idle_conns_per_host: 32
      force_http2:             true

    cookies:
      forward_request_cookies: false
      pass_set_cookie:         false
      rewrite_domain:          true
      force_secure:            true

    request_headers:
      mode: denylist
      remove: ["X-Debug", "X-Internal"]
      set:
        User-Agent: "CustomProxy/1.0"
        X-Proxy-Environment: "production"
      add:
        X-Trace: "${request_id}"

    response_headers:
      mode: denylist
      remove: ["X-Internal-Debug", "Server"]
      set:
        X-Proxy: "GoProxy"

  api:
    local_domain: "api.test"
    target:       "https://api.example.com"
    request_headers:
      mode: allowlist
      pass: ["Accept", "Accept-Language", "Content-Type", "Range"]
      set:
        Authorization: "Bearer ${env:API_TOKEN}"
    response_headers:
      mode: denylist
`

// writeTemp writes body to a file in the test's temp dir and returns its path.
func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// T-CFG-01
func TestLoad_ValidConfigFull(t *testing.T) {
	path := writeTemp(t, "config.yaml", fullExample)
	cfg, err := Load(path, testEnv(nil))
	if err != nil {
		t.Fatalf("Load: unexpected error:\n%v", err)
	}

	t.Run("server", func(t *testing.T) {
		got := cfg.Server
		if got.Listen != ":8080" || got.HealthListen != ":8081" {
			t.Errorf("listen=%q health=%q", got.Listen, got.HealthListen)
		}
		if got.ReadHeaderTimeout.D() != 10*time.Second {
			t.Errorf("read_header_timeout = %v, want 10s", got.ReadHeaderTimeout.D())
		}
		if got.ReadTimeout != 0 || got.WriteTimeout != 0 {
			t.Errorf("read/write timeout = %v/%v, want 0 (unlimited)", got.ReadTimeout.D(), got.WriteTimeout.D())
		}
		if got.IdleTimeout.D() != 120*time.Second {
			t.Errorf("idle_timeout = %v, want 120s", got.IdleTimeout.D())
		}
		if got.ShutdownGrace.D() != 30*time.Second {
			t.Errorf("shutdown_grace = %v, want 30s", got.ShutdownGrace.D())
		}
		if got.MaxHeaderBytes != 1048576 {
			t.Errorf("max_header_bytes = %d", got.MaxHeaderBytes)
		}
	})

	t.Run("security", func(t *testing.T) {
		s := cfg.Security
		if s.SharedSecretEnv != "PROXY_SHARED_SECRET" {
			t.Errorf("shared_secret_env = %q", s.SharedSecretEnv)
		}
		if string(s.SharedSecret) != testSecret {
			t.Errorf("SharedSecret was not resolved from the injected environment")
		}
		if s.MaxRequestBodySize != 10485760 {
			t.Errorf("max_request_body_size = %d", s.MaxRequestBodySize)
		}
		if s.AllowPrivateIPs {
			t.Errorf("allow_private_ips = true, want false")
		}
		if len(s.AllowedDestinations) != 2 || s.AllowedDestinations[0] != "httpbin.org" {
			t.Errorf("allowed_destinations = %v", s.AllowedDestinations)
		}
	})

	t.Run("logging", func(t *testing.T) {
		l := cfg.Logging
		if l.Level != "info" || l.Format != "json" || l.LogRequestBody {
			t.Errorf("logging = %+v", l)
		}
		if len(l.RedactHeaders) != 5 || l.RedactHeaders[0] != "Authorization" {
			t.Errorf("redact_headers = %v", l.RedactHeaders)
		}
	})

	t.Run("upstream_httpbin", func(t *testing.T) {
		u := cfg.Upstreams["httpbin"]
		if u == nil {
			t.Fatal("upstream httpbin missing")
		}
		if u.Name != "httpbin" {
			t.Errorf("Name = %q, want the map key", u.Name)
		}
		if u.LocalDomain != "httpbin.test" || u.Target != "https://httpbin.org" {
			t.Errorf("local_domain=%q target=%q", u.LocalDomain, u.Target)
		}
		if !u.RewriteLocation {
			t.Errorf("rewrite_location = false, want true")
		}
		if u.Transport.DialTimeout.D() != 10*time.Second {
			t.Errorf("dial_timeout = %v", u.Transport.DialTimeout.D())
		}
		if u.Transport.IdleConnTimeout.D() != 90*time.Second {
			t.Errorf("idle_conn_timeout = %v, want 90s", u.Transport.IdleConnTimeout.D())
		}
		if u.Transport.ResponseHeaderTimeout.D() != 30*time.Second {
			t.Errorf("response_header_timeout = %v", u.Transport.ResponseHeaderTimeout.D())
		}
		if u.Transport.MaxIdleConnsPerHost != 32 || !u.Transport.ForceHTTP2 {
			t.Errorf("transport = %+v", u.Transport)
		}
		if u.Cookies.ForwardRequestCookies || u.Cookies.PassSetCookie {
			t.Errorf("cookies = %+v, want both forwarding flags false", u.Cookies)
		}
		if !u.Cookies.RewriteDomain || !u.Cookies.ForceSecure {
			t.Errorf("cookies = %+v, want rewrite_domain and force_secure true", u.Cookies)
		}
		if u.RequestHeaders.Mode != "denylist" {
			t.Errorf("request mode = %q", u.RequestHeaders.Mode)
		}
		if got := u.RequestHeaders.Remove; len(got) != 2 || got[0] != "X-Debug" {
			t.Errorf("remove = %v", got)
		}
		if got := u.RequestHeaders.Set["User-Agent"]; got != "CustomProxy/1.0" {
			t.Errorf("set[User-Agent] = %q", got)
		}
		if got := u.RequestHeaders.Add["X-Trace"]; got != "${request_id}" {
			t.Errorf("add[X-Trace] = %q, want the runtime template untouched", got)
		}
		if got := u.ResponseHeaders.Set["X-Proxy"]; got != "GoProxy" {
			t.Errorf("response set[X-Proxy] = %q", got)
		}
	})

	t.Run("upstream_api", func(t *testing.T) {
		u := cfg.Upstreams["api"]
		if u == nil {
			t.Fatal("upstream api missing")
		}
		if u.RequestHeaders.Mode != "allowlist" || len(u.RequestHeaders.Pass) != 4 {
			t.Errorf("request_headers = %+v", u.RequestHeaders)
		}
		if got := u.RequestHeaders.Set["Authorization"]; got != "Bearer t0ken-abc" {
			t.Errorf("Authorization = %q, want the env reference resolved at load", got)
		}
	})

	t.Run("unknown_key_is_fatal", func(t *testing.T) {
		bad := strings.Replace(fullExample, "read_header_timeout:", "read_hedaer_timeout:", 1)
		if _, err := Parse(strings.NewReader(bad), testEnv(nil)); err == nil {
			t.Fatal("a typo'd key was accepted; KnownFields(true) is not in effect")
		} else if !strings.Contains(err.Error(), "read_hedaer_timeout") {
			t.Errorf("error does not name the offending key: %v", err)
		}
	})

	t.Run("missing_file", func(t *testing.T) {
		if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml"), testEnv(nil)); err == nil {
			t.Fatal("want an error for a missing file")
		}
	})
}

// minimalYAML omits every key that has a default, so the defaults are what is
// under test.
const minimalYAML = `
security:
  shared_secret_env: PROXY_SHARED_SECRET
  allowed_destinations: ["api.example.com"]
upstreams:
  api:
    local_domain: "api.test"
    target:       "https://api.example.com"
    request_headers:
      mode: denylist
    response_headers:
      mode: denylist
`

// T-CFG-12
func TestExpandEnv_Template(t *testing.T) {
	withSet := func(value string) string {
		return strings.Replace(minimalYAML,
			"    request_headers:\n      mode: denylist\n",
			"    request_headers:\n      mode: denylist\n      set:\n        X-Token: \""+value+"\"\n", 1)
	}

	tests := []struct {
		name    string
		value   string
		env     map[string]string
		want    string // expected stored value when wantErr is false
		wantErr bool
		wantKey string
	}{
		{
			name:  "env_reference_resolves",
			value: "Bearer ${env:API_TOKEN}",
			want:  "Bearer t0ken-abc",
		},
		{
			name:  "two_references",
			value: "${env:API_TOKEN}:${env:OTHER}",
			env:   map[string]string{"OTHER": "second"},
			want:  "t0ken-abc:second",
		},
		{
			name:    "missing_variable_fails",
			value:   "${env:NOPE}",
			wantErr: true,
			wantKey: "upstreams.api.request_headers.set.X-Token",
		},
		{
			name:    "empty_variable_fails",
			value:   "${env:EMPTY}",
			env:     map[string]string{"EMPTY": ""},
			wantErr: true,
			wantKey: "upstreams.api.request_headers.set.X-Token",
		},
		{
			name:  "literal_dollar_passes_through",
			value: "cost is $5 (not a template)",
			want:  "cost is $5 (not a template)",
		},
		{
			name:  "runtime_variable_untouched_at_config_stage",
			value: "id=${request_id} ip=${client_ip}",
			want:  "id=${request_id} ip=${client_ip}",
		},
		{
			name:    "unknown_runtime_variable_rejected",
			value:   "${nope}",
			wantErr: true,
			wantKey: "upstreams.api.request_headers",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(withSet(tc.value)), testEnv(tc.env))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want an error for %q", tc.value)
				}
				if !hasKey(collectKeys(err), tc.wantKey) {
					t.Errorf("keys = %v, want one naming %q", collectKeys(err), tc.wantKey)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := cfg.Upstreams["api"].RequestHeaders.Set["X-Token"]; got != tc.want {
				t.Errorf("X-Token = %q, want %q", got, tc.want)
			}
		})
	}

	// A failed expansion must be reported once, by the error that names the
	// key and the variable — not a second time, vaguely, by the dry-run
	// compile of the enclosing block.
	t.Run("missing_variable_is_reported_once", func(t *testing.T) {
		_, err := Parse(strings.NewReader(withSet("Bearer ${env:NOPE}")), testEnv(nil))
		if err == nil {
			t.Fatal("want an error")
		}
		leaves := collectErrors(err)
		if len(leaves) != 1 {
			t.Fatalf("got %d errors, want exactly one:\n%v", len(leaves), err)
		}
		var ve *ValidationError
		if !errors.As(leaves[0], &ve) {
			t.Fatalf("leaf %T is not a *ValidationError", leaves[0])
		}
		if ve.Key != "upstreams.api.request_headers.set.X-Token" {
			t.Errorf("Key = %q", ve.Key)
		}
		if !strings.Contains(ve.Msg, "NOPE") {
			t.Errorf("Msg does not name the variable: %q", ve.Msg)
		}
		if strings.Contains(err.Error(), "must be resolved at config load") {
			t.Errorf("the vaguer downstream error was not suppressed:\n%v", err)
		}
	})

	// Suppressing that duplicate must not suppress anything else: the dry-run
	// compile still runs, and unrelated keys are still reported.
	t.Run("unrelated_errors_in_the_same_block_still_surface", func(t *testing.T) {
		yaml := strings.Replace(minimalYAML,
			"    request_headers:\n      mode: denylist\n",
			`    request_headers:
      mode: denylist
      set:
        X-Token: "${env:NOPE}"
      add:
        X-Trace: "${nope}"
`, 1)
		_, err := Parse(strings.NewReader(yaml), testEnv(nil))
		if err == nil {
			t.Fatal("want an error")
		}
		keys := collectKeys(err)
		if !hasKey(keys, "upstreams.api.request_headers.set.X-Token") {
			t.Errorf("keys = %v, want the env failure", keys)
		}
		if !hasKey(keys, "upstreams.api.request_headers") {
			t.Errorf("keys = %v, want the unknown-variable failure from the dry-run compile", keys)
		}
		if n := len(collectErrors(err)); n != 2 {
			t.Errorf("got %d errors, want 2:\n%v", n, err)
		}
	})

	t.Run("env_failure_does_not_mask_a_per_key_error", func(t *testing.T) {
		yaml := strings.Replace(minimalYAML,
			"    request_headers:\n      mode: denylist\n",
			`    request_headers:
      mode: denylist
      remove: ["Host"]
      set:
        X-Token: "${env:NOPE}"
`, 1)
		_, err := Parse(strings.NewReader(yaml), testEnv(nil))
		if err == nil {
			t.Fatal("want an error")
		}
		keys := collectKeys(err)
		for _, want := range []string{
			"upstreams.api.request_headers.set.X-Token",
			"upstreams.api.request_headers.remove[0]",
		} {
			if !hasKey(keys, want) {
				t.Errorf("keys = %v, want one naming %q", keys, want)
			}
		}
	})
}

// T-CFG-13
func TestDefault_AppliedBeforeDecode(t *testing.T) {
	t.Run("Default_values", func(t *testing.T) {
		d := Default()
		if d.Server.Listen != ":8080" || d.Server.HealthListen != ":8081" {
			t.Errorf("listen defaults = %q/%q", d.Server.Listen, d.Server.HealthListen)
		}
		if d.Server.ReadHeaderTimeout.D() != 10*time.Second {
			t.Errorf("read_header_timeout default = %v", d.Server.ReadHeaderTimeout.D())
		}
		if d.Server.ReadTimeout != 0 || d.Server.WriteTimeout != 0 {
			t.Errorf("body timeouts must default to 0 (unlimited), got %v/%v", d.Server.ReadTimeout.D(), d.Server.WriteTimeout.D())
		}
		if d.Server.ShutdownGrace.D() != 30*time.Second || d.Server.IdleTimeout.D() != 120*time.Second {
			t.Errorf("server durations = %+v", d.Server)
		}
		if d.Server.MaxHeaderBytes != 1<<20 {
			t.Errorf("max_header_bytes default = %d", d.Server.MaxHeaderBytes)
		}
		if d.Security.MaxRequestBodySize != 10<<20 || d.Security.AllowPrivateIPs {
			t.Errorf("security defaults = %+v", d.Security)
		}
		if d.Logging.Level != "info" || d.Logging.Format != "json" {
			t.Errorf("logging defaults = %+v", d.Logging)
		}
		if len(d.Logging.RedactHeaders) == 0 {
			t.Error("redact_headers default must not be empty")
		}
	})

	t.Run("omitted_keys_take_defaults", func(t *testing.T) {
		cfg, err := Parse(strings.NewReader(minimalYAML), testEnv(nil))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Server.Listen != ":8080" || cfg.Server.ReadHeaderTimeout.D() != 10*time.Second {
			t.Errorf("server = %+v", cfg.Server)
		}
		u := cfg.Upstreams["api"]
		if !u.RewriteLocation {
			t.Error("rewrite_location must default to true")
		}
		if !u.Cookies.RewriteDomain || !u.Cookies.ForceSecure {
			t.Errorf("cookie defaults = %+v, want rewrite_domain and force_secure true", u.Cookies)
		}
		if u.Cookies.ForwardRequestCookies || u.Cookies.PassSetCookie {
			t.Errorf("cookie defaults = %+v, want both forwarding flags false", u.Cookies)
		}
		if u.Transport.DialTimeout.D() != 10*time.Second ||
			u.Transport.TLSHandshakeTimeout.D() != 10*time.Second ||
			u.Transport.ResponseHeaderTimeout.D() != 30*time.Second ||
			u.Transport.IdleConnTimeout.D() != 90*time.Second ||
			u.Transport.ExpectContinueTimeout.D() != time.Second {
			t.Errorf("transport duration defaults = %+v", u.Transport)
		}
		if u.Transport.MaxIdleConns != 100 || u.Transport.MaxIdleConnsPerHost != 32 || u.Transport.MaxConnsPerHost != 0 {
			t.Errorf("transport pool defaults = %+v", u.Transport)
		}
		if !u.Transport.ForceHTTP2 {
			t.Error("force_http2 must default to true")
		}
	})

	// The zero-value trap: an explicitly configured false must survive a true
	// default, and an explicit 0 must survive a non-zero default.
	t.Run("explicit_false_is_not_clobbered", func(t *testing.T) {
		explicit := strings.Replace(minimalYAML,
			"    target:       \"https://api.example.com\"\n",
			`    target:       "https://api.example.com"
    rewrite_location: false
    cookies:
      rewrite_domain: false
      force_secure:   false
    transport:
      force_http2:  false
      dial_timeout: 0s
      max_idle_conns: 0
`, 1)

		cfg, err := Parse(strings.NewReader(explicit), testEnv(nil))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		u := cfg.Upstreams["api"]
		if u.RewriteLocation {
			t.Error("rewrite_location: false was overwritten by the default")
		}
		if u.Cookies.RewriteDomain {
			t.Error("cookies.rewrite_domain: false was overwritten by the default")
		}
		if u.Cookies.ForceSecure {
			t.Error("cookies.force_secure: false was overwritten by the default")
		}
		if u.Transport.ForceHTTP2 {
			t.Error("transport.force_http2: false was overwritten by the default")
		}
		if u.Transport.DialTimeout != 0 {
			t.Errorf("dial_timeout: 0s was overwritten by the default (%v)", u.Transport.DialTimeout.D())
		}
		if u.Transport.MaxIdleConns != 0 {
			t.Errorf("max_idle_conns: 0 was overwritten by the default (%d)", u.Transport.MaxIdleConns)
		}
		// Keys that were not written still take their defaults.
		if u.Transport.IdleConnTimeout.D() != 90*time.Second {
			t.Errorf("idle_conn_timeout = %v, want the 90s default", u.Transport.IdleConnTimeout.D())
		}
	})

	t.Run("explicit_server_false_and_zero", func(t *testing.T) {
		yaml := strings.Replace(minimalYAML, "security:\n",
			"server:\n  read_timeout: 0s\n  idle_timeout: 5s\nsecurity:\n  allow_private_ips: false\n", 1)
		cfg, err := Parse(strings.NewReader(yaml), testEnv(nil))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Server.ReadTimeout != 0 || cfg.Server.IdleTimeout.D() != 5*time.Second {
			t.Errorf("server = %+v", cfg.Server)
		}
		if cfg.Server.Listen != ":8080" {
			t.Errorf("listen = %q, want the default to survive a partial server block", cfg.Server.Listen)
		}
	})

	t.Run("empty_document_fails_validation", func(t *testing.T) {
		_, err := Parse(strings.NewReader(""), testEnv(nil))
		if err == nil {
			t.Fatal("an empty document must not produce a usable config")
		}
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("want a *ValidationError, got %T: %v", err, err)
		}
	})
}
