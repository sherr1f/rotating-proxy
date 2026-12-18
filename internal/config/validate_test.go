package config

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// validConfig returns a configuration that passes Validate. Each case below
// breaks exactly one thing in it, so any reported key is attributable.
func validConfig() *Config {
	c := Default()
	c.Security.SharedSecretEnv = "PROXY_SHARED_SECRET"
	c.Security.SharedSecret = []byte(testSecret)
	c.Security.AllowedDestinations = []string{"api.example.com"}
	c.Upstreams = map[string]*UpstreamConfig{
		"api": {
			Name:            "api",
			LocalDomain:     "api.test",
			Target:          "https://api.example.com",
			RewriteLocation: true,
			RequestHeaders:  HeaderPolicyConfig{Mode: "denylist"},
			ResponseHeaders: HeaderPolicyConfig{Mode: "denylist"},
		},
	}
	return c
}

// up is a shorthand for the single upstream of validConfig.
func up(c *Config) *UpstreamConfig { return c.Upstreams["api"] }

// collectKeys flattens the errors.Join tree and returns the Key of every
// *ValidationError in it. A leaf that is not a *ValidationError is reported as
// a sentinel string so a test can fail on it.
func collectKeys(err error) []string {
	var out []string
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, sub := range j.Unwrap() {
				walk(sub)
			}
			return
		}
		var ve *ValidationError
		if errors.As(e, &ve) {
			out = append(out, ve.Key)
			return
		}
		out = append(out, "NOT-A-VALIDATION-ERROR: "+e.Error())
	}
	walk(err)
	return out
}

// collectErrors flattens the errors.Join tree into its leaves.
func collectErrors(err error) []error {
	var out []error
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, sub := range j.Unwrap() {
				walk(sub)
			}
			return
		}
		out = append(out, e)
	}
	walk(err)
	return out
}

func hasKey(keys []string, want string) bool {
	for _, k := range keys {
		if k == want {
			return true
		}
	}
	return false
}

// captureWarnings redirects warnf for the duration of one test.
func captureWarnings(t *testing.T) *[]string {
	t.Helper()
	var got []string
	prev := warnf
	warnf = func(format string, args ...any) {
		got = append(got, fmt.Sprintf(format, args...))
	}
	t.Cleanup(func() { warnf = prev })
	return &got
}

type validateCase struct {
	name     string
	mutate   func(*Config)
	wantKeys []string
	wantOK   bool
}

func runCases(t *testing.T, cases []validateCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			captureWarnings(t) // keep warnings out of the test output
			c := validConfig()
			tc.mutate(c)
			err := c.Validate()

			if tc.wantOK {
				if err != nil {
					t.Fatalf("want a valid config, got:\n%v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("want a validation error, got nil")
			}
			for _, leaf := range collectErrors(err) {
				var ve *ValidationError
				if !errors.As(leaf, &ve) {
					t.Errorf("leaf %T is not a *ValidationError: %v", leaf, leaf)
				}
			}
			got := collectKeys(err)
			for _, want := range tc.wantKeys {
				if !hasKey(got, want) {
					t.Errorf("keys = %v, want one naming %q\nfull error:\n%v", got, want, err)
				}
			}
		})
	}
}

// T-CFG-02
func TestValidate_ListenAndGrace(t *testing.T) {
	runCases(t, []validateCase{
		{
			name:     "listen_unparseable",
			mutate:   func(c *Config) { c.Server.Listen = "not-an-address" },
			wantKeys: []string{"server.listen"},
		},
		{
			name:     "listen_empty",
			mutate:   func(c *Config) { c.Server.Listen = "" },
			wantKeys: []string{"server.listen"},
		},
		{
			name:     "listen_bad_port",
			mutate:   func(c *Config) { c.Server.Listen = ":http" },
			wantKeys: []string{"server.listen"},
		},
		{
			name:     "listen_port_out_of_range",
			mutate:   func(c *Config) { c.Server.Listen = "127.0.0.1:70000" },
			wantKeys: []string{"server.listen"},
		},
		{
			name:     "health_listen_unparseable",
			mutate:   func(c *Config) { c.Server.HealthListen = "8081" },
			wantKeys: []string{"server.health_listen"},
		},
		{
			name:     "health_listen_equals_listen",
			mutate:   func(c *Config) { c.Server.HealthListen = c.Server.Listen },
			wantKeys: []string{"server.health_listen"},
		},
		{
			name:     "shutdown_grace_zero",
			mutate:   func(c *Config) { c.Server.ShutdownGrace = 0 },
			wantKeys: []string{"server.shutdown_grace"},
		},
		{
			name:     "shutdown_grace_negative",
			mutate:   func(c *Config) { c.Server.ShutdownGrace = Duration(-time.Second) },
			wantKeys: []string{"server.shutdown_grace"},
		},
		{
			name:     "read_header_timeout_zero",
			mutate:   func(c *Config) { c.Server.ReadHeaderTimeout = 0 },
			wantKeys: []string{"server.read_header_timeout"},
		},
		{
			name:     "negative_write_timeout",
			mutate:   func(c *Config) { c.Server.WriteTimeout = Duration(-time.Second) },
			wantKeys: []string{"server.write_timeout"},
		},
		{
			name:     "negative_max_header_bytes",
			mutate:   func(c *Config) { c.Server.MaxHeaderBytes = -1 },
			wantKeys: []string{"server.max_header_bytes"},
		},
		{
			name:   "zero_body_timeouts_are_legal",
			mutate: func(c *Config) { c.Server.ReadTimeout, c.Server.WriteTimeout = 0, 0 },
			wantOK: true,
		},
	})
}

// T-CFG-03
func TestValidate_LocalDomain(t *testing.T) {
	addSecond := func(c *Config, domain string) {
		c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "other.example.com")
		c.Upstreams["other"] = &UpstreamConfig{
			Name:            "other",
			LocalDomain:     domain,
			Target:          "https://other.example.com",
			RewriteLocation: true,
			RequestHeaders:  HeaderPolicyConfig{Mode: "denylist"},
			ResponseHeaders: HeaderPolicyConfig{Mode: "denylist"},
		}
	}

	runCases(t, []validateCase{
		{
			name:     "duplicate_across_upstreams",
			mutate:   func(c *Config) { addSecond(c, "api.test") },
			wantKeys: []string{"upstreams.other.local_domain"},
		},
		{
			name:   "distinct_domains_are_fine",
			mutate: func(c *Config) { addSecond(c, "other.test") },
			wantOK: true,
		},
		{
			name:     "uppercase",
			mutate:   func(c *Config) { up(c).LocalDomain = "API.test" },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "empty",
			mutate:   func(c *Config) { up(c).LocalDomain = "" },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "with_port",
			mutate:   func(c *Config) { up(c).LocalDomain = "api.test:8080" },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "leading_dash",
			mutate:   func(c *Config) { up(c).LocalDomain = "-api.test" },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "trailing_dot",
			mutate:   func(c *Config) { up(c).LocalDomain = "api.test." },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "underscore",
			mutate:   func(c *Config) { up(c).LocalDomain = "api_v2.test" },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "scheme_included",
			mutate:   func(c *Config) { up(c).LocalDomain = "https://api.test" },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "label_too_long",
			mutate:   func(c *Config) { up(c).LocalDomain = strings.Repeat("a", 64) + ".test" },
			wantKeys: []string{"upstreams.api.local_domain"},
		},
		{
			name:     "no_upstreams_at_all",
			mutate:   func(c *Config) { c.Upstreams = nil },
			wantKeys: []string{"upstreams"},
		},
	})
}

// T-CFG-04
func TestValidate_Target(t *testing.T) {
	allow := func(c *Config, host string) {
		c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, host)
	}

	runCases(t, []validateCase{
		{
			name:     "unparseable",
			mutate:   func(c *Config) { up(c).Target = "https://api.example.com\x7f\x00/" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "empty",
			mutate:   func(c *Config) { up(c).Target = "" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "no_scheme",
			mutate:   func(c *Config) { up(c).Target = "api.example.com" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "unsupported_scheme",
			mutate:   func(c *Config) { up(c).Target = "ftp://api.example.com" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "http_without_optin",
			mutate:   func(c *Config) { up(c).Target = "http://api.example.com" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name: "http_with_optin_passes",
			mutate: func(c *Config) {
				up(c).Target = "http://api.example.com"
				up(c).AllowInsecureUpstream = true
			},
			wantOK: true,
		},
		{
			name:     "trailing_slash",
			mutate:   func(c *Config) { up(c).Target = "https://api.example.com/" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "with_path",
			mutate:   func(c *Config) { up(c).Target = "https://api.example.com/v1" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "with_escaped_path",
			mutate:   func(c *Config) { up(c).Target = "https://api.example.com/a%2Fb" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "with_query",
			mutate:   func(c *Config) { up(c).Target = "https://api.example.com?x=1" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "with_fragment",
			mutate:   func(c *Config) { up(c).Target = "https://api.example.com#frag" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "with_userinfo",
			mutate:   func(c *Config) { up(c).Target = "https://user:pass@api.example.com" },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name: "explicit_port_is_fine",
			mutate: func(c *Config) {
				up(c).Target = "https://api.example.com:8443"
			},
			wantOK: true,
		},
		{
			name: "private_ip_literal_rejected",
			mutate: func(c *Config) {
				up(c).Target = "https://127.0.0.1"
				allow(c, "127.0.0.1")
			},
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name: "private_ip_literal_allowed_with_optin",
			mutate: func(c *Config) {
				up(c).Target = "https://127.0.0.1"
				allow(c, "127.0.0.1")
				c.Security.AllowPrivateIPs = true
			},
			wantOK: true,
		},
		{
			name: "public_ip_literal_is_fine",
			mutate: func(c *Config) {
				up(c).Target = "https://8.8.8.8"
				allow(c, "8.8.8.8")
			},
			wantOK: true,
		},
		{
			name:     "negative_transport_timeout",
			mutate:   func(c *Config) { up(c).Transport.DialTimeout = Duration(-time.Second) },
			wantKeys: []string{"upstreams.api.transport.dial_timeout"},
		},
		{
			name:     "negative_pool_size",
			mutate:   func(c *Config) { up(c).Transport.MaxIdleConns = -1 },
			wantKeys: []string{"upstreams.api.transport.max_idle_conns"},
		},
		{
			name:     "empty_upstream_block",
			mutate:   func(c *Config) { c.Upstreams["empty"] = nil },
			wantKeys: []string{"upstreams.empty"},
		},
	})

	// transport.ca_bundle, if set, must be readable and hold a certificate.
	dir := t.TempDir()
	good := filepath.Join(dir, "good.pem")
	empty := filepath.Join(dir, "empty.pem")
	corrupt := filepath.Join(dir, "corrupt.pem")
	writeTestCert(t, good)
	if err := os.WriteFile(empty, []byte("not a pem file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corrupt, []byte("-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runCases(t, []validateCase{
		{
			name:   "ca_bundle_valid",
			mutate: func(c *Config) { up(c).Transport.CABundle = good },
			wantOK: true,
		},
		{
			name:     "ca_bundle_missing_file",
			mutate:   func(c *Config) { up(c).Transport.CABundle = filepath.Join(dir, "nope.pem") },
			wantKeys: []string{"upstreams.api.transport.ca_bundle"},
		},
		{
			name:     "ca_bundle_without_certificate",
			mutate:   func(c *Config) { up(c).Transport.CABundle = empty },
			wantKeys: []string{"upstreams.api.transport.ca_bundle"},
		},
		{
			name:     "ca_bundle_corrupt_certificate",
			mutate:   func(c *Config) { up(c).Transport.CABundle = corrupt },
			wantKeys: []string{"upstreams.api.transport.ca_bundle"},
		},
	})
}

// writeTestCert writes a minimal self-signed certificate to path.
func writeTestCert(t *testing.T, path string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "go-proxy test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// T-CFG-05
func TestValidate_AllowedDestinations(t *testing.T) {
	runCases(t, []validateCase{
		{
			name:     "host_absent",
			mutate:   func(c *Config) { c.Security.AllowedDestinations = []string{"other.example.com"} },
			wantKeys: []string{"upstreams.api.target"},
		},
		{
			name:     "list_empty",
			mutate:   func(c *Config) { c.Security.AllowedDestinations = nil },
			wantKeys: []string{"security.allowed_destinations", "upstreams.api.target"},
		},
		{
			name: "entry_with_port_is_rejected",
			mutate: func(c *Config) {
				c.Security.AllowedDestinations = []string{"api.example.com:443"}
			},
			wantKeys: []string{"security.allowed_destinations[0]"},
		},
		{
			name: "entry_empty",
			mutate: func(c *Config) {
				c.Security.AllowedDestinations = []string{"api.example.com", "  "}
			},
			wantKeys: []string{"security.allowed_destinations[1]"},
		},
		{
			name: "duplicate_entry",
			mutate: func(c *Config) {
				c.Security.AllowedDestinations = []string{"api.example.com", "api.example.com"}
			},
			wantKeys: []string{"security.allowed_destinations[1]"},
		},
		{
			name: "match_is_case_insensitive",
			mutate: func(c *Config) {
				up(c).Target = "https://API.example.com"
			},
			wantOK: true,
		},
		{
			name: "port_on_target_does_not_defeat_the_allowlist",
			mutate: func(c *Config) {
				up(c).Target = "https://api.example.com:8443"
			},
			wantOK: true,
		},
	})
}

// exemptNames is the §5.3 set, restated here so the test does not depend on
// package headers' internals.
var exemptHeaderNames = []string{
	"Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive",
	"Upgrade", "TE", "Trailer", "Proxy-Authenticate", "Proxy-Authorization",
	"Proxy-Connection", "Expect", "Content-Encoding",
	"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Via",
	"Cookie", "Set-Cookie", "X-Request-Id", "X-Proxy-Auth",
	"Sec-WebSocket-Key", "Sec-WebSocket-Accept", "Sec-WebSocket-Version",
	"Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
}

// policyOf returns the named direction's policy block.
func policyOf(u *UpstreamConfig, dir string) *HeaderPolicyConfig {
	if dir == "request_headers" {
		return &u.RequestHeaders
	}
	return &u.ResponseHeaders
}

// placeHeader writes name into the given field of the given direction.
func placeHeader(c *Config, dir, field, name string) {
	p := policyOf(up(c), dir)
	switch field {
	case "remove":
		p.Remove = []string{name}
	case "pass":
		p.Pass = []string{name}
	case "set":
		p.Set = map[string]string{name: "v"}
	case "add":
		p.Add = map[string]string{name: "v"}
	}
}

// headerKey is the key Validate must report for a header in field of dir.
func headerKey(dir, field, name string) string {
	base := "upstreams.api." + dir + "." + field
	if field == "set" || field == "add" {
		return base + "." + name
	}
	return base + "[0]"
}

// T-CFG-06
func TestValidate_ExemptHeaderInConfig(t *testing.T) {
	var cases []validateCase
	for _, dir := range []string{"request_headers", "response_headers"} {
		for _, field := range []string{"remove", "set", "add"} {
			for _, name := range exemptHeaderNames {
				dir, field, name := dir, field, name
				cases = append(cases, validateCase{
					name:     dir + "_" + field + "_" + name,
					mutate:   func(c *Config) { placeHeader(c, dir, field, name) },
					wantKeys: []string{headerKey(dir, field, name)},
				})
			}
		}
	}
	// Lowercase spellings must be caught too: matching is canonical.
	cases = append(cases, validateCase{
		name:     "lowercase_spelling_still_exempt",
		mutate:   func(c *Config) { placeHeader(c, "request_headers", "set", "content-length") },
		wantKeys: []string{"upstreams.api.request_headers.set.content-length"},
	})
	cases = append(cases, validateCase{
		name:     "exempt_in_pass_is_rejected",
		mutate:   func(c *Config) { placeHeader(c, "request_headers", "pass", "Host") },
		wantKeys: []string{"upstreams.api.request_headers.pass[0]"},
	})
	runCases(t, cases)
}

// T-CFG-07
func TestValidate_HeaderInjection(t *testing.T) {
	runCases(t, []validateCase{
		{
			name: "carriage_return_in_value",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Set = map[string]string{"X-Evil": "a\rInjected: 1"}
			},
			wantKeys: []string{"upstreams.api.request_headers.set.X-Evil"},
		},
		{
			name: "line_feed_in_value",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Add = map[string]string{"X-Evil": "a\nInjected: 1"}
			},
			wantKeys: []string{"upstreams.api.request_headers.add.X-Evil"},
		},
		{
			name: "nul_in_value",
			mutate: func(c *Config) {
				up(c).ResponseHeaders.Set = map[string]string{"X-Evil": "a\x00b"}
			},
			wantKeys: []string{"upstreams.api.response_headers.set.X-Evil"},
		},
		{
			name: "crlf_in_response_value",
			mutate: func(c *Config) {
				up(c).ResponseHeaders.Add = map[string]string{"X-Evil": "a\r\nSet-Cookie: x=1"}
			},
			wantKeys: []string{"upstreams.api.response_headers.add.X-Evil"},
		},
		{
			name: "non_token_name_with_space",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Set = map[string]string{"X Bad": "v"}
			},
			wantKeys: []string{"upstreams.api.request_headers.set.X Bad"},
		},
		{
			name: "non_token_name_with_colon",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Remove = []string{"X-Bad: v"}
			},
			wantKeys: []string{"upstreams.api.request_headers.remove[0]"},
		},
		{
			name: "wildcard_name_is_not_a_glob",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Remove = []string{"X-*"}
			},
			wantKeys: []string{"upstreams.api.request_headers.remove[0]"},
		},
		{
			name: "empty_name_in_set",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Set = map[string]string{"": "v"}
			},
			wantKeys: []string{"upstreams.api.request_headers.set."},
		},
		{
			name: "empty_name_in_remove",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Remove = []string{""}
			},
			wantKeys: []string{"upstreams.api.request_headers.remove[0]"},
		},
		{
			name: "same_name_in_set_and_add",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Set = map[string]string{"X-Dup": "a"}
				up(c).RequestHeaders.Add = map[string]string{"x-dup": "b"}
			},
			wantKeys: []string{"upstreams.api.request_headers.add.x-dup"},
		},
		{
			name: "duplicate_remove_entries",
			mutate: func(c *Config) {
				up(c).RequestHeaders.Remove = []string{"X-Dup", "x-dup"}
			},
			wantKeys: []string{"upstreams.api.request_headers.remove[1]"},
		},
		{
			name: "injection_in_redact_headers",
			mutate: func(c *Config) {
				c.Logging.RedactHeaders = []string{"Authorization", "Bad Header"}
			},
			wantKeys: []string{"logging.redact_headers[1]"},
		},
	})
}

// T-CFG-08
func TestValidate_Mode(t *testing.T) {
	runCases(t, []validateCase{
		{
			name:     "missing_request_mode",
			mutate:   func(c *Config) { up(c).RequestHeaders.Mode = "" },
			wantKeys: []string{"upstreams.api.request_headers.mode"},
		},
		{
			name:     "missing_response_mode",
			mutate:   func(c *Config) { up(c).ResponseHeaders.Mode = "" },
			wantKeys: []string{"upstreams.api.response_headers.mode"},
		},
		{
			name:     "unknown_mode",
			mutate:   func(c *Config) { up(c).RequestHeaders.Mode = "deny" },
			wantKeys: []string{"upstreams.api.request_headers.mode"},
		},
		{
			name:     "mode_is_case_sensitive",
			mutate:   func(c *Config) { up(c).RequestHeaders.Mode = "Denylist" },
			wantKeys: []string{"upstreams.api.request_headers.mode"},
		},
		{
			name: "allowlist_with_nothing_to_pass",
			mutate: func(c *Config) {
				up(c).RequestHeaders = HeaderPolicyConfig{Mode: "allowlist"}
			},
			wantKeys: []string{"upstreams.api.request_headers.pass"},
		},
		{
			name: "allowlist_with_only_remove_is_still_empty",
			mutate: func(c *Config) {
				up(c).RequestHeaders = HeaderPolicyConfig{Mode: "allowlist", Remove: []string{"X-Debug"}}
			},
			wantKeys: []string{"upstreams.api.request_headers.pass"},
		},
		{
			name: "allowlist_with_pass_is_fine",
			mutate: func(c *Config) {
				up(c).RequestHeaders = HeaderPolicyConfig{Mode: "allowlist", Pass: []string{"Accept"}}
			},
			wantOK: true,
		},
		{
			name: "allowlist_with_only_set_is_fine",
			mutate: func(c *Config) {
				up(c).RequestHeaders = HeaderPolicyConfig{Mode: "allowlist", Set: map[string]string{"X-Proxy": "1"}}
			},
			wantOK: true,
		},
		{
			name: "allowlist_with_only_add_is_fine",
			mutate: func(c *Config) {
				up(c).RequestHeaders = HeaderPolicyConfig{Mode: "allowlist", Add: map[string]string{"X-Proxy": "1"}}
			},
			wantOK: true,
		},
	})

	// §8.2: a denylist with a non-empty pass is a warning, not an error.
	t.Run("denylist_with_pass_warns_but_is_not_fatal", func(t *testing.T) {
		warnings := captureWarnings(t)
		c := validConfig()
		up(c).RequestHeaders.Pass = []string{"Accept"}
		if err := c.Validate(); err != nil {
			t.Fatalf("a denylist with pass must be a warning, not an error:\n%v", err)
		}
		if len(*warnings) == 0 {
			t.Fatal("no warning was emitted")
		}
		if !strings.Contains((*warnings)[0], "upstreams.api.request_headers.pass") {
			t.Errorf("warning does not name the key: %q", (*warnings)[0])
		}
	})
}

// T-CFG-09
func TestValidate_XRequestIdReserved(t *testing.T) {
	var cases []validateCase
	for _, dir := range []string{"request_headers", "response_headers"} {
		for _, field := range []string{"remove", "pass", "set", "add"} {
			for _, spelling := range []string{"X-Request-Id", "x-request-id", "X-REQUEST-ID"} {
				dir, field, spelling := dir, field, spelling
				cases = append(cases, validateCase{
					name:     dir + "_" + field + "_" + spelling,
					mutate:   func(c *Config) { placeHeader(c, dir, field, spelling) },
					wantKeys: []string{headerKey(dir, field, spelling)},
				})
			}
		}
	}
	runCases(t, cases)

	t.Run("message_explains_the_reservation", func(t *testing.T) {
		captureWarnings(t)
		c := validConfig()
		up(c).RequestHeaders.Set = map[string]string{"X-Request-Id": "forged"}
		err := c.Validate()
		if err == nil {
			t.Fatal("want an error")
		}
		if !strings.Contains(err.Error(), "X-Request-Id is reserved") {
			t.Errorf("message does not explain the reservation: %v", err)
		}
	})
}

// T-CFG-10
func TestValidate_SharedSecret(t *testing.T) {
	runCases(t, []validateCase{
		{
			name:     "env_name_missing",
			mutate:   func(c *Config) { c.Security.SharedSecretEnv = "" },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "env_name_invalid",
			mutate:   func(c *Config) { c.Security.SharedSecretEnv = "not a name" },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "env_var_unset",
			mutate:   func(c *Config) { c.Security.SharedSecret = nil },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "env_var_empty",
			mutate:   func(c *Config) { c.Security.SharedSecret = []byte("") },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "too_short",
			mutate:   func(c *Config) { c.Security.SharedSecret = []byte(strings.Repeat("a", minSharedSecretLen-1)) },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "exactly_minimum_is_fine",
			mutate:   func(c *Config) { c.Security.SharedSecret = []byte(strings.Repeat("a", minSharedSecretLen)) },
			wantOK:   true,
			wantKeys: nil,
		},
		{
			name: "contains_space",
			mutate: func(c *Config) {
				c.Security.SharedSecret = []byte(strings.Repeat("a", 20) + " " + strings.Repeat("b", 20))
			},
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name: "contains_tab",
			mutate: func(c *Config) {
				c.Security.SharedSecret = []byte(strings.Repeat("a", 20) + "\t" + strings.Repeat("b", 20))
			},
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "contains_newline",
			mutate:   func(c *Config) { c.Security.SharedSecret = []byte(strings.Repeat("a", 40) + "\n") },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "contains_quote",
			mutate:   func(c *Config) { c.Security.SharedSecret = []byte(strings.Repeat("a", 40) + `"`) },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "contains_brace",
			mutate:   func(c *Config) { c.Security.SharedSecret = []byte(strings.Repeat("a", 40) + "{x}") },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "contains_backslash",
			mutate:   func(c *Config) { c.Security.SharedSecret = []byte(strings.Repeat("a", 40) + `\`) },
			wantKeys: []string{"security.shared_secret_env"},
		},
		{
			name:     "max_request_body_size_zero",
			mutate:   func(c *Config) { c.Security.MaxRequestBodySize = 0 },
			wantKeys: []string{"security.max_request_body_size"},
		},
	})

	t.Run("resolved_through_injected_lookupEnv", func(t *testing.T) {
		captureWarnings(t)
		cfg, err := Parse(strings.NewReader(minimalYAML), testEnv(nil))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(cfg.Security.SharedSecret) != testSecret {
			t.Errorf("SharedSecret = %q", cfg.Security.SharedSecret)
		}
	})

	t.Run("nil_lookupEnv_is_an_empty_environment", func(t *testing.T) {
		captureWarnings(t)
		if _, err := Parse(strings.NewReader(minimalYAML), nil); err == nil {
			t.Fatal("want an error: a nil lookupEnv must not fall back to the process environment")
		} else if !hasKey(collectKeys(err), "security.shared_secret_env") {
			t.Errorf("keys = %v", collectKeys(err))
		}
	})

	t.Run("allow_private_ips_warns_loudly", func(t *testing.T) {
		warnings := captureWarnings(t)
		c := validConfig()
		c.Security.AllowPrivateIPs = true
		if err := c.Validate(); err != nil {
			t.Fatalf("allow_private_ips is a warning, not an error:\n%v", err)
		}
		if len(*warnings) == 0 {
			t.Fatal("no warning was emitted for allow_private_ips")
		}
		w := strings.Join(*warnings, "\n")
		if !strings.Contains(w, "allow_private_ips") || !strings.Contains(w, "SSRF") {
			t.Errorf("warning must name the key and the SSRF risk, got: %q", w)
		}
	})

	t.Run("logging_level_and_format", func(t *testing.T) {
		captureWarnings(t)
		c := validConfig()
		c.Logging.Level = "verbose"
		c.Logging.Format = "xml"
		err := c.Validate()
		if err == nil {
			t.Fatal("want an error")
		}
		keys := collectKeys(err)
		if !hasKey(keys, "logging.level") || !hasKey(keys, "logging.format") {
			t.Errorf("keys = %v", keys)
		}
	})
}

// T-CFG-11
func TestValidate_ErrorShape(t *testing.T) {
	captureWarnings(t)

	c := validConfig()
	c.Server.Listen = "bogus"                                           // server.listen
	c.Server.ShutdownGrace = 0                                          // server.shutdown_grace
	c.Security.SharedSecret = []byte("short")                           // security.shared_secret_env
	up(c).LocalDomain = "API.test"                                      // local_domain
	up(c).Target = "https://elsewhere.example.com/v1"                   // target (path + not allowed)
	up(c).RequestHeaders.Set = map[string]string{"Host": "evil"}        // exempt
	up(c).ResponseHeaders.Add = map[string]string{"X-Bad": "a\r\nb: c"} // injection
	up(c).ResponseHeaders.Mode = "nonsense"                             // mode

	err := c.Validate()
	if err == nil {
		t.Fatal("want a validation error")
	}

	t.Run("every_leaf_is_a_ValidationError", func(t *testing.T) {
		leaves := collectErrors(err)
		if len(leaves) < 8 {
			t.Fatalf("got %d errors, want all of them reported at once:\n%v", len(leaves), err)
		}
		for _, leaf := range leaves {
			var ve *ValidationError
			if !errors.As(leaf, &ve) {
				t.Fatalf("leaf %T is not a *ValidationError: %v", leaf, leaf)
			}
			if ve.Key == "" {
				t.Errorf("error with an empty Key: %v", ve)
			}
			if ve.Msg == "" {
				t.Errorf("error with an empty Msg: %v", ve)
			}
			want := "config: " + ve.Key + ": " + ve.Msg
			if ve.Error() != want {
				t.Errorf("Error() = %q, want %q", ve.Error(), want)
			}
		}
	})

	t.Run("all_failures_reported_not_just_the_first", func(t *testing.T) {
		keys := collectKeys(err)
		for _, want := range []string{
			"server.listen",
			"server.shutdown_grace",
			"security.shared_secret_env",
			"upstreams.api.local_domain",
			"upstreams.api.target",
			"upstreams.api.request_headers.set.Host",
			"upstreams.api.response_headers.add.X-Bad",
			"upstreams.api.response_headers.mode",
		} {
			if !hasKey(keys, want) {
				t.Errorf("keys = %v, want one naming %q", keys, want)
			}
		}
	})

	t.Run("joined_error_is_unwrappable", func(t *testing.T) {
		j, ok := err.(interface{ Unwrap() []error })
		if !ok {
			t.Fatalf("Validate must return an errors.Join tree, got %T", err)
		}
		if len(j.Unwrap()) < 2 {
			t.Fatalf("join holds %d errors", len(j.Unwrap()))
		}
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Error("errors.As must find a *ValidationError in the joined error")
		}
	})

	t.Run("message_lists_every_key", func(t *testing.T) {
		msg := err.Error()
		if strings.Count(msg, "config: ") < 8 {
			t.Errorf("joined message does not carry every error:\n%s", msg)
		}
	})

	t.Run("load_errors_keep_the_shape", func(t *testing.T) {
		path := writeTemp(t, "broken.yaml", strings.Replace(minimalYAML, "api.test", "API.test", 1))
		_, err := Load(path, testEnv(nil))
		if err == nil {
			t.Fatal("want an error")
		}
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("Load must preserve *ValidationError through its wrapping, got %T", err)
		}
		if !strings.Contains(err.Error(), "local_domain") {
			t.Errorf("error does not name the key: %v", err)
		}
	})

	t.Run("valid_config_returns_nil", func(t *testing.T) {
		if err := validConfig().Validate(); err != nil {
			t.Fatalf("the baseline config must be valid:\n%v", err)
		}
	})

	t.Run("nil_config", func(t *testing.T) {
		var c *Config
		if err := c.Validate(); err == nil {
			t.Error("a nil config must not validate")
		}
	})
}

// TestValidate_BodyRewriteHosts covers the user-configurable host mappings.
// Each malformed entry has to come back with its own dotted key so the
// operator fixes the whole file in one restart (§8.2).
func TestValidate_BodyRewriteHosts(t *testing.T) {
	withHosts := func(hosts ...BodyRewriteHost) func(*Config) {
		return func(c *Config) {
			up(c).BodyRewrite = BodyRewriteConfig{Enabled: true, Hosts: hosts}
		}
	}

	runCases(t, []validateCase{
		{
			name:   "valid_mapping",
			mutate: withHosts(BodyRewriteHost{From: "instagram.com", To: "instagram.test"}),
			wantOK: true,
		},
		{
			name:   "www_form_is_valid_too",
			mutate: withHosts(BodyRewriteHost{From: "www.instagram.com", To: "instagram.test"}),
			wantOK: true,
		},
		{
			name:     "empty_from",
			mutate:   withHosts(BodyRewriteHost{To: "instagram.test"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0].from"},
		},
		{
			name:     "empty_to",
			mutate:   withHosts(BodyRewriteHost{From: "instagram.com"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0].to"},
		},
		{
			name:     "from_with_scheme",
			mutate:   withHosts(BodyRewriteHost{From: "https://instagram.com", To: "instagram.test"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0].from"},
		},
		{
			name:     "from_with_path",
			mutate:   withHosts(BodyRewriteHost{From: "instagram.com/p", To: "instagram.test"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0].from"},
		},
		{
			name:     "to_with_scheme",
			mutate:   withHosts(BodyRewriteHost{From: "instagram.com", To: "https://instagram.test"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0].to"},
		},
		{
			name:     "from_equals_to",
			mutate:   withHosts(BodyRewriteHost{From: "instagram.test", To: "instagram.test"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0]"},
		},
		{
			name: "every_bad_entry_is_reported_at_once",
			mutate: withHosts(
				BodyRewriteHost{From: "instagram.com", To: "instagram.test"},
				BodyRewriteHost{From: "", To: "threads.test"},
				BodyRewriteHost{From: "threads.net", To: ""},
			),
			wantKeys: []string{
				"upstreams.api.body_rewrite.hosts[1].from",
				"upstreams.api.body_rewrite.hosts[2].to",
			},
		},
		{
			name: "disabled_block_is_not_checked",
			mutate: func(c *Config) {
				up(c).BodyRewrite = BodyRewriteConfig{
					Enabled: false,
					Hosts:   []BodyRewriteHost{{From: "https://nonsense", To: ""}},
				}
			},
			wantOK: true,
		},
		{
			name: "literal_rule_from_equals_to",
			mutate: func(c *Config) {
				up(c).BodyRewrite = BodyRewriteConfig{
					Enabled: true,
					Rules:   []BodyRewriteRule{{From: "x", To: "x"}},
				}
			},
			wantKeys: []string{"upstreams.api.body_rewrite.rules[0]"},
		},
		{
			name: "negative_max_bytes",
			mutate: func(c *Config) {
				up(c).BodyRewrite = BodyRewriteConfig{Enabled: true, MaxBytes: -1}
			},
			wantKeys: []string{"upstreams.api.body_rewrite.max_bytes"},
		},
		{
			name: "cr_in_rule_to_rejected",
			mutate: func(c *Config) {
				up(c).BodyRewrite = BodyRewriteConfig{
					Enabled: true,
					Rules:   []BodyRewriteRule{{From: "old.cdn", To: "new.cdn\r\nSet-Cookie: x=1"}},
				}
			},
			wantKeys: []string{"upstreams.api.body_rewrite.rules[0].to"},
		},
		{
			name: "lf_in_rule_from_rejected",
			mutate: func(c *Config) {
				up(c).BodyRewrite = BodyRewriteConfig{
					Enabled: true,
					Rules:   []BodyRewriteRule{{From: "a\nb", To: "c"}},
				}
			},
			wantKeys: []string{"upstreams.api.body_rewrite.rules[0].from"},
		},
		{
			name: "nul_in_rule_to_rejected",
			mutate: func(c *Config) {
				up(c).BodyRewrite = BodyRewriteConfig{
					Enabled: true,
					Rules:   []BodyRewriteRule{{From: "x", To: "y\x00z"}},
				}
			},
			wantKeys: []string{"upstreams.api.body_rewrite.rules[0].to"},
		},
		{
			name:     "lf_in_host_from_rejected",
			mutate:   withHosts(BodyRewriteHost{From: "insta\ngram.com", To: "instagram.test"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0].from"},
		},
		{
			name:     "cr_in_host_to_rejected",
			mutate:   withHosts(BodyRewriteHost{From: "instagram.com", To: "instagram.test\r"}),
			wantKeys: []string{"upstreams.api.body_rewrite.hosts[0].to"},
		},
		{
			name: "valid_rule_with_empty_to_is_a_deletion",
			mutate: func(c *Config) {
				up(c).BodyRewrite = BodyRewriteConfig{
					Enabled: true,
					Rules:   []BodyRewriteRule{{From: "drop-me", To: ""}},
				}
			},
			wantOK: true,
		},
	})
}

// TestValidate_BodyRewriteHeaders covers the rewrite_headers list: a header
// the compiler silently drops must produce a startup WARNING (never a fatal
// error) so the operator is not misled, while a rewritable header and the nil
// default both load cleanly.
func TestValidate_BodyRewriteHeaders(t *testing.T) {
	withHeaders := func(names ...string) func(*Config) {
		return func(c *Config) {
			ns := append([]string(nil), names...)
			up(c).BodyRewrite = BodyRewriteConfig{Enabled: true, RewriteHeaders: &ns}
		}
	}

	t.Run("excluded_header_warns_but_does_not_fail", func(t *testing.T) {
		for _, name := range []string{"Set-Cookie", "set-cookie", "Location", "Connection", "Transfer-Encoding"} {
			t.Run(name, func(t *testing.T) {
				warnings := captureWarnings(t)
				c := validConfig()
				withHeaders(name)(c)
				if err := c.Validate(); err != nil {
					t.Fatalf("an excluded rewrite_headers entry must warn, not fail:\n%v", err)
				}
				if len(*warnings) == 0 {
					t.Fatalf("no warning emitted for excluded header %q", name)
				}
				w := strings.Join(*warnings, "\n")
				if !strings.Contains(w, "rewrite_headers[0]") {
					t.Errorf("warning does not name the key: %q", w)
				}
				canon := textproto.CanonicalMIMEHeaderKey(name)
				if !strings.Contains(w, canon) {
					t.Errorf("warning does not name the header %q: %q", canon, w)
				}
			})
		}
	})

	t.Run("mix_keeps_the_valid_entry_and_warns_on_the_excluded_one", func(t *testing.T) {
		warnings := captureWarnings(t)
		c := validConfig()
		withHeaders("Reporting-Endpoints", "Set-Cookie")(c)
		if err := c.Validate(); err != nil {
			t.Fatalf("a mixed rewrite_headers list must still load:\n%v", err)
		}
		w := strings.Join(*warnings, "\n")
		if !strings.Contains(w, "rewrite_headers[1]") || !strings.Contains(w, "Set-Cookie") {
			t.Errorf("want a warning naming the excluded entry at index 1, got: %q", w)
		}
		if strings.Contains(w, "Reporting-Endpoints") {
			t.Errorf("the rewritable header must not warn: %q", w)
		}
	})

	t.Run("normal_header_entry_is_silent_and_valid", func(t *testing.T) {
		warnings := captureWarnings(t)
		c := validConfig()
		withHeaders("Reporting-Endpoints", "Report-To")(c)
		if err := c.Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(*warnings) != 0 {
			t.Errorf("rewritable headers must not warn, got: %v", *warnings)
		}
	})

	t.Run("nil_and_empty_lists_do_not_warn", func(t *testing.T) {
		warnings := captureWarnings(t)
		// nil pointer: the default set, nothing to warn about.
		c := validConfig()
		up(c).BodyRewrite = BodyRewriteConfig{Enabled: true, Rules: []BodyRewriteRule{{From: "a", To: "b"}}}
		if err := c.Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// explicit empty slice: header rewriting off.
		c = validConfig()
		withHeaders()(c)
		if err := c.Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(*warnings) != 0 {
			t.Errorf("want no warnings, got: %v", *warnings)
		}
	})
}
