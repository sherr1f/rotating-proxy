package config

import (
	"strings"
	"testing"
)

func TestDestinationAllowed(t *testing.T) {
	t.Parallel()

	both := &SecurityConfig{AllowedDestinations: []string{"aljazeera.net", "*.aljazeera.net"}}
	wildOnly := &SecurityConfig{AllowedDestinations: []string{"*.aljazeera.net"}}

	tests := []struct {
		name string
		sec  *SecurityConfig
		host string
		want bool
	}{
		{name: "exact_apex", sec: both, host: "aljazeera.net", want: true},
		{name: "wildcard_single_label", sec: both, host: "www.aljazeera.net", want: true},
		{name: "wildcard_two_labels", sec: both, host: "a.b.aljazeera.net", want: true},
		{name: "not_a_boundary_prefix", sec: both, host: "xaljazeera.net", want: false},
		{name: "foreign", sec: both, host: "example.com", want: false},
		{name: "uppercase_is_normalised", sec: both, host: "WWW.ALJAZEERA.NET", want: true},
		{name: "trailing_dot_is_dropped", sec: both, host: "www.aljazeera.net.", want: true},
		{name: "empty", sec: both, host: "", want: false},
		{name: "wildcard_only_rejects_apex", sec: wildOnly, host: "aljazeera.net", want: false},
		{name: "wildcard_only_accepts_sub", sec: wildOnly, host: "api.aljazeera.net", want: true},
		{name: "nil_security", sec: nil, host: "aljazeera.net", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.sec.DestinationAllowed(tc.host); got != tc.want {
				t.Fatalf("DestinationAllowed(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestValidate_WildcardDestinations(t *testing.T) {
	runCases(t, []validateCase{
		{
			name: "wildcard_entry_is_accepted",
			mutate: func(c *Config) {
				c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "*.example.com")
			},
			wantOK: true,
		},
		{
			name:     "single_label_base_rejected",
			mutate:   func(c *Config) { c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "*.net") },
			wantKeys: []string{"security.allowed_destinations[1]"},
		},
		{
			name:     "com_base_rejected",
			mutate:   func(c *Config) { c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "*.com") },
			wantKeys: []string{"security.allowed_destinations[1]"},
		},
		{
			name:     "ip_base_rejected",
			mutate:   func(c *Config) { c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "*.1.2.3.4") },
			wantKeys: []string{"security.allowed_destinations[1]"},
		},
		{
			name: "star_in_the_wildcard_base_rejected",
			mutate: func(c *Config) {
				c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "*.*.example.com")
			},
			wantKeys: []string{"security.allowed_destinations[1]"},
		},
		{
			name: "duplicate_wildcard_rejected",
			mutate: func(c *Config) {
				c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "*.example.com", "*.example.com")
			},
			wantKeys: []string{"security.allowed_destinations[2]"},
		},
		{
			name: "wildcard_covers_a_static_target",
			mutate: func(c *Config) {
				// Only the wildcard is listed; the static target api.example.com
				// must be allowed through it rather than needing its own entry.
				c.Security.AllowedDestinations = []string{"*.example.com"}
			},
			wantOK: true,
		},
	})
}

func TestValidate_WildcardEmitsWarning(t *testing.T) {
	got := captureWarnings(t)
	c := validConfig()
	c.Security.AllowedDestinations = append(c.Security.AllowedDestinations, "*.example.com")
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	joined := strings.Join(*got, "\n")
	if !strings.Contains(joined, "*.example.com") {
		t.Fatalf("no warning announced the enlarged destination surface: %v", *got)
	}
}

// subValidConfig is validConfig with the single upstream switched to a valid
// whole-domain subdomain upstream. Each case below breaks exactly one thing.
func subValidConfig() *Config {
	c := validConfig()
	c.Security.AllowedDestinations = []string{"www.aljazeera.net", "*.aljazeera.net"}
	c.Upstreams = map[string]*UpstreamConfig{
		"aj": {
			Name:            "aj",
			LocalDomain:     "aljazeera.colasloth.com",
			Target:          "https://www.aljazeera.net",
			RewriteLocation: true,
			RequestHeaders:  HeaderPolicyConfig{Mode: "denylist"},
			ResponseHeaders: HeaderPolicyConfig{Mode: "denylist"},
			Subdomains:      SubdomainsConfig{Enabled: true},
		},
	}
	return c
}

func TestValidate_Subdomains(t *testing.T) {
	type subCase struct {
		name     string
		mutate   func(*Config)
		wantKeys []string
		wantOK   bool
	}
	cases := []subCase{
		{
			name:   "valid",
			mutate: func(*Config) {},
			wantOK: true,
		},
		{
			name: "disabled_block_is_unchecked",
			mutate: func(c *Config) {
				u := c.Upstreams["aj"]
				u.Subdomains = SubdomainsConfig{Enabled: false, UpstreamSuffix: "GARBAGE", Allow: []string{"BAD_"}, MaxDepth: 99}
			},
			wantOK: true,
		},
		{
			name:     "missing_wildcard_destination",
			mutate:   func(c *Config) { c.Security.AllowedDestinations = []string{"www.aljazeera.net"} },
			wantKeys: []string{"upstreams.aj.subdomains"},
		},
		{
			name:     "single_label_explicit_suffix",
			mutate:   func(c *Config) { c.Upstreams["aj"].Subdomains.UpstreamSuffix = "net" },
			wantKeys: []string{"upstreams.aj.subdomains.upstream_suffix"},
		},
		{
			name: "target_not_under_suffix",
			mutate: func(c *Config) {
				c.Security.AllowedDestinations = []string{"www.aljazeera.net", "*.other.net"}
				c.Upstreams["aj"].Subdomains.UpstreamSuffix = "other.net"
			},
			wantKeys: []string{"upstreams.aj.subdomains"},
		},
		{
			name:     "bad_allow_entry",
			mutate:   func(c *Config) { c.Upstreams["aj"].Subdomains.Allow = []string{"Bad_Prefix"} },
			wantKeys: []string{"upstreams.aj.subdomains.allow[0]"},
		},
		{
			name:     "duplicate_allow_entry",
			mutate:   func(c *Config) { c.Upstreams["aj"].Subdomains.Allow = []string{"api", "api"} },
			wantKeys: []string{"upstreams.aj.subdomains.allow[1]"},
		},
		{
			name:     "max_depth_too_large",
			mutate:   func(c *Config) { c.Upstreams["aj"].Subdomains.MaxDepth = 6 },
			wantKeys: []string{"upstreams.aj.subdomains.max_depth"},
		},
		{
			name:     "max_depth_negative",
			mutate:   func(c *Config) { c.Upstreams["aj"].Subdomains.MaxDepth = -1 },
			wantKeys: []string{"upstreams.aj.subdomains.max_depth"},
		},
		{
			name:   "allow_private_ips_only_warns",
			mutate: func(c *Config) { c.Security.AllowPrivateIPs = true },
			wantOK: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			captureWarnings(t)
			c := subValidConfig()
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
			got := collectKeys(err)
			for _, want := range tc.wantKeys {
				if !hasKey(got, want) {
					t.Errorf("keys = %v, want one naming %q\nfull error:\n%v", got, want, err)
				}
			}
		})
	}
}

func TestParse_SubdomainsBlock(t *testing.T) {
	const yaml = `
security:
  shared_secret_env: PROXY_SHARED_SECRET
  allowed_destinations: ["www.aljazeera.net", "*.aljazeera.net"]
upstreams:
  aj:
    local_domain: "aljazeera.colasloth.com"
    target:       "https://www.aljazeera.net"
    request_headers:
      mode: denylist
    response_headers:
      mode: denylist
    subdomains:
      enabled: true
      upstream_suffix: "aljazeera.net"
      allow: ["askaj-api", "api"]
      max_depth: 3
`
	t.Run("decodes_the_block", func(t *testing.T) {
		captureWarnings(t)
		cfg, err := Parse(strings.NewReader(yaml), testEnv(nil))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		s := cfg.Upstreams["aj"].Subdomains
		if !s.Enabled || s.UpstreamSuffix != "aljazeera.net" || s.MaxDepth != 3 {
			t.Fatalf("subdomains = %+v", s)
		}
		if len(s.Allow) != 2 || s.Allow[0] != "askaj-api" {
			t.Fatalf("allow = %v", s.Allow)
		}
	})

	t.Run("unknown_key_under_subdomains_is_fatal", func(t *testing.T) {
		bad := strings.Replace(yaml, "max_depth: 3", "max_dpeth: 3", 1)
		if _, err := Parse(strings.NewReader(bad), testEnv(nil)); err == nil {
			t.Fatal("a typo'd subdomains key was accepted; KnownFields(true) is not in effect")
		} else if !strings.Contains(err.Error(), "max_dpeth") {
			t.Errorf("error does not name the offending key: %v", err)
		}
	})
}
