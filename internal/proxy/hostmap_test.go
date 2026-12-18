package proxy

import (
	"strings"
	"testing"

	"github.com/local/go-proxy/internal/config"
)

// testHostMap is the aljazeera-shaped mapper the tables below exercise:
// local aljazeera.colasloth.com, suffix aljazeera.net, static target
// www.aljazeera.net. allow is empty (any valid prefix) and maxDepth is 0 (no
// label cap) unless a case builds its own.
func testHostMap() *hostMap {
	return &hostMap{
		localDomain:    "aljazeera.colasloth.com",
		upstreamSuffix: "aljazeera.net",
		targetHost:     "www.aljazeera.net",
		allow:          map[string]struct{}{},
		maxDepth:       0,
	}
}

func TestHostMap_ToUpstream(t *testing.T) {
	t.Parallel()
	hm := testHostMap()

	tests := []struct {
		name   string
		host   string
		want   string
		wantOK bool
		why    string
	}{
		{name: "apex_maps_to_target", host: "aljazeera.colasloth.com", want: "www.aljazeera.net", wantOK: true, why: "the apex dials the static target host, not the bare suffix"},
		{name: "apex_trailing_dot", host: "aljazeera.colasloth.com.", want: "www.aljazeera.net", wantOK: true},
		{name: "single_label_prefix", host: "askaj-api.aljazeera.colasloth.com", want: "askaj-api.aljazeera.net", wantOK: true},
		{name: "uppercase_is_lowercased", host: "ASKAJ-API.Aljazeera.Colasloth.Com", want: "askaj-api.aljazeera.net", wantOK: true},
		{name: "two_label_prefix", host: "a.b.aljazeera.colasloth.com", want: "a.b.aljazeera.net", wantOK: true},
		{
			name: "dotted_prefix_that_looks_like_a_domain_is_still_under_suffix", host: "evil.com.aljazeera.colasloth.com",
			want: "evil.com.aljazeera.net", wantOK: true,
			why: "the result is suffix-anchored by construction, so a crafted prefix cannot redirect the dial off aljazeera.net",
		},
		{name: "empty_label_double_dot", host: "a..b.aljazeera.colasloth.com", wantOK: false},
		{name: "leading_dot_prefix", host: ".x.aljazeera.colasloth.com", wantOK: false},
		{name: "leading_hyphen_label", host: "-a.aljazeera.colasloth.com", wantOK: false},
		{name: "trailing_hyphen_label", host: "a-.aljazeera.colasloth.com", wantOK: false},
		{name: "underscore_rejected", host: "a_b.aljazeera.colasloth.com", wantOK: false},
		{name: "label_over_63_bytes", host: strings.Repeat("a", 64) + ".aljazeera.colasloth.com", wantOK: false},
		{name: "foreign_host", host: "example.com", wantOK: false},
		{name: "local_domain_as_suffix_of_other", host: "aljazeera.colasloth.com.evil.test", wantOK: false},
		{name: "empty", host: "", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := hm.toUpstream(tc.host)
			if ok != tc.wantOK {
				t.Fatalf("toUpstream(%q) ok = %v, want %v (got %q) %s", tc.host, ok, tc.wantOK, got, tc.why)
			}
			if ok && got != tc.want {
				t.Fatalf("toUpstream(%q) = %q, want %q", tc.host, got, tc.want)
			}
			if !ok && got != "" {
				t.Fatalf("toUpstream(%q) returned %q alongside ok=false; want empty", tc.host, got)
			}
		})
	}
}

func TestHostMap_MaxDepthAndAllow(t *testing.T) {
	t.Parallel()

	t.Run("max_depth_caps_labels", func(t *testing.T) {
		hm := testHostMap()
		hm.maxDepth = 2
		if _, ok := hm.toUpstream("a.b.aljazeera.colasloth.com"); !ok {
			t.Fatal("two-label prefix should be within maxDepth 2")
		}
		if _, ok := hm.toUpstream("a.b.c.aljazeera.colasloth.com"); ok {
			t.Fatal("three-label prefix should exceed maxDepth 2")
		}
	})

	t.Run("allow_restricts_prefixes", func(t *testing.T) {
		hm := testHostMap()
		hm.allow = map[string]struct{}{"askaj-api": {}}
		if _, ok := hm.toUpstream("askaj-api.aljazeera.colasloth.com"); !ok {
			t.Fatal("an allowed prefix must route")
		}
		if _, ok := hm.toUpstream("other.aljazeera.colasloth.com"); ok {
			t.Fatal("a prefix absent from a non-empty allow set must be rejected")
		}
		// The apex is not a prefix and is unaffected by allow.
		if _, ok := hm.toUpstream("aljazeera.colasloth.com"); !ok {
			t.Fatal("the apex must still map regardless of allow")
		}
	})
}

func TestHostMap_ToLocal(t *testing.T) {
	t.Parallel()
	hm := testHostMap()

	tests := []struct {
		name   string
		host   string
		want   string
		wantOK bool
	}{
		{name: "target_host_maps_to_local", host: "www.aljazeera.net", want: "aljazeera.colasloth.com", wantOK: true},
		{name: "bare_suffix_maps_to_local", host: "aljazeera.net", want: "aljazeera.colasloth.com", wantOK: true},
		{name: "sibling_subdomain", host: "askaj-api.aljazeera.net", want: "askaj-api.aljazeera.colasloth.com", wantOK: true},
		{name: "uppercase", host: "ASKAJ-API.ALJAZEERA.NET", want: "askaj-api.aljazeera.colasloth.com", wantOK: true},
		{name: "trailing_dot", host: "askaj-api.aljazeera.net.", want: "askaj-api.aljazeera.colasloth.com", wantOK: true},
		{name: "foreign_host", host: "example.com", wantOK: false},
		{name: "suffix_as_substring_not_boundary", host: "notaljazeera.net", wantOK: false},
		{name: "empty", host: "", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := hm.toLocal(tc.host)
			if ok != tc.wantOK {
				t.Fatalf("toLocal(%q) ok = %v, want %v (got %q)", tc.host, ok, tc.wantOK, got)
			}
			if ok && got != tc.want {
				t.Fatalf("toLocal(%q) = %q, want %q", tc.host, got, tc.want)
			}
		})
	}
}

// TestHostMap_RoundTrip pins that toLocal inverts toUpstream for every host the
// mapper accepts.
func TestHostMap_RoundTrip(t *testing.T) {
	t.Parallel()
	hm := testHostMap()
	for _, host := range []string{
		"aljazeera.colasloth.com",
		"askaj-api.aljazeera.colasloth.com",
		"a.b.aljazeera.colasloth.com",
		"evil.com.aljazeera.colasloth.com",
	} {
		up, ok := hm.toUpstream(host)
		if !ok {
			t.Fatalf("toUpstream(%q) unexpectedly failed", host)
		}
		back, ok := hm.toLocal(up)
		if !ok {
			t.Fatalf("toLocal(%q) failed; no inverse for %q", up, host)
		}
		if back != strings.TrimSuffix(strings.ToLower(host), ".") {
			t.Fatalf("round trip %q -> %q -> %q did not return the original", host, up, back)
		}
	}
}

// TestHostMap_Property is the invariant every ok toUpstream result must hold:
// it is either the target host or anchored to "."+suffix, so nothing a client
// sends can push the dialled host off the registrable domain.
func TestHostMap_Property(t *testing.T) {
	t.Parallel()
	hm := testHostMap()
	suffix := "." + hm.upstreamSuffix
	for _, host := range []string{
		"aljazeera.colasloth.com",
		"x.aljazeera.colasloth.com",
		"a.b.c.aljazeera.colasloth.com",
		"evil.com.aljazeera.colasloth.com",
		"xn--1-aljazeera.colasloth.com",
	} {
		got, ok := hm.toUpstream(host)
		if !ok {
			continue
		}
		if got != hm.targetHost && !strings.HasSuffix(got, suffix) {
			t.Fatalf("toUpstream(%q) = %q escaped the suffix %q", host, got, hm.upstreamSuffix)
		}
	}
}

func TestNewHostMap(t *testing.T) {
	t.Parallel()

	t.Run("disabled_is_nil", func(t *testing.T) {
		cfg := baseUpstreamConfig("off", "off.test", "https://off.example.com")
		hm, err := newHostMap(cfg, "off.test", mustURL(t, cfg.Target))
		if err != nil {
			t.Fatalf("newHostMap error = %v", err)
		}
		if hm != nil {
			t.Fatalf("newHostMap on a disabled upstream = %v, want nil", hm)
		}
	})

	t.Run("enabled_derives_suffix_from_target", func(t *testing.T) {
		cfg := baseUpstreamConfig("aj", "aljazeera.colasloth.com", "https://www.aljazeera.net")
		cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
		hm, err := newHostMap(cfg, "aljazeera.colasloth.com", mustURL(t, cfg.Target))
		if err != nil {
			t.Fatalf("newHostMap error = %v", err)
		}
		if hm == nil {
			t.Fatal("newHostMap returned nil for an enabled upstream")
		}
		if hm.upstreamSuffix != "aljazeera.net" || hm.targetHost != "www.aljazeera.net" {
			t.Fatalf("hostMap = %+v, want suffix aljazeera.net / target www.aljazeera.net", hm)
		}
	})

	t.Run("explicit_suffix_wins", func(t *testing.T) {
		cfg := baseUpstreamConfig("aj", "aljazeera.colasloth.com", "https://api.aljazeera.net")
		cfg.Subdomains = config.SubdomainsConfig{Enabled: true, UpstreamSuffix: "aljazeera.net"}
		hm, err := newHostMap(cfg, "aljazeera.colasloth.com", mustURL(t, cfg.Target))
		if err != nil {
			t.Fatalf("newHostMap error = %v", err)
		}
		if hm.upstreamSuffix != "aljazeera.net" || hm.targetHost != "api.aljazeera.net" {
			t.Fatalf("hostMap = %+v", hm)
		}
	})

	t.Run("single_label_suffix_is_an_error", func(t *testing.T) {
		cfg := baseUpstreamConfig("bad", "bad.test", "https://localhost")
		cfg.Subdomains = config.SubdomainsConfig{Enabled: true, UpstreamSuffix: "localhost"}
		if _, err := newHostMap(cfg, "bad.test", mustURL(t, cfg.Target)); err == nil {
			t.Fatal("newHostMap accepted a single-label suffix; want an error")
		}
	})
}
