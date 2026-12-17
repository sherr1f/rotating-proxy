package headers

import (
	"net/http"
	"slices"
	"testing"
)

const (
	upHost = "upstream.example.com"
	local  = "app.local.test"
)

// parseCookie parses a Set-Cookie value that the test expects to be valid.
func parseCookie(t *testing.T, v string) *http.Cookie {
	t.Helper()
	c, err := http.ParseSetCookie(v)
	if err != nil {
		t.Fatalf("ParseSetCookie(%q) = error %v, want nil", v, err)
	}
	return c
}

// T-HDR-12
func TestRewriteSetCookies_DomainAndSecure(t *testing.T) {
	tests := []struct {
		name          string
		in            string
		upstreamHost  string
		rewriteDomain bool
		forceSecure   bool
		clientHTTPS   bool
		wantDomain    string
		wantSecure    bool
	}{
		{
			name:          "domain_rewritten_upstream_to_local",
			in:            "sid=1; Path=/; Domain=" + upHost + "; HttpOnly",
			upstreamHost:  upHost,
			rewriteDomain: true,
			wantDomain:    local,
		},
		{
			name:          "domain_rewritten_when_upstream_has_a_port",
			in:            "sid=1; Domain=" + upHost,
			upstreamHost:  upHost + ":8443",
			rewriteDomain: true,
			wantDomain:    local,
		},
		{
			name:          "leading_dot_domain_rewritten",
			in:            "sid=1; Domain=." + upHost,
			upstreamHost:  upHost,
			rewriteDomain: true,
			wantDomain:    local,
		},
		{
			name:          "domain_match_is_case_insensitive",
			in:            "sid=1; Domain=UPSTREAM.Example.COM",
			upstreamHost:  upHost,
			rewriteDomain: true,
			wantDomain:    local,
		},
		{
			name:          "foreign_domain_untouched",
			in:            "sid=1; Domain=other.example.net",
			upstreamHost:  upHost,
			rewriteDomain: true,
			wantDomain:    "other.example.net",
		},
		{
			name:          "subdomain_of_upstream_is_not_an_exact_match",
			in:            "sid=1; Domain=api." + upHost,
			upstreamHost:  upHost,
			rewriteDomain: true,
			wantDomain:    "api." + upHost,
		},
		{
			name:          "host_only_cookie_gains_no_domain",
			in:            "sid=1; Path=/",
			upstreamHost:  upHost,
			rewriteDomain: true,
			wantDomain:    "",
		},
		{
			name:         "rewrite_domain_disabled",
			in:           "sid=1; Domain=" + upHost,
			upstreamHost: upHost,
			wantDomain:   upHost,
		},
		{
			name:         "force_secure_adds_secure_when_client_is_https",
			in:           "sid=1; Path=/",
			upstreamHost: upHost,
			forceSecure:  true,
			clientHTTPS:  true,
			wantSecure:   true,
		},
		{
			name:         "force_secure_does_nothing_when_client_is_http",
			in:           "sid=1; Path=/",
			upstreamHost: upHost,
			forceSecure:  true,
			clientHTTPS:  false,
			wantSecure:   false,
		},
		{
			name:         "secure_not_added_when_force_secure_is_off",
			in:           "sid=1; Path=/",
			upstreamHost: upHost,
			clientHTTPS:  true,
			wantSecure:   false,
		},
		{
			name:         "already_secure_stays_secure",
			in:           "sid=1; Secure",
			upstreamHost: upHost,
			forceSecure:  true,
			clientHTTPS:  true,
			wantSecure:   true,
		},
		{
			name:          "domain_and_secure_together",
			in:            "sid=1; Domain=" + upHost + "; Path=/x",
			upstreamHost:  upHost,
			rewriteDomain: true,
			forceSecure:   true,
			clientHTTPS:   true,
			wantDomain:    local,
			wantSecure:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{"Set-Cookie": []string{tc.in}}
			RewriteSetCookies(h, tc.upstreamHost, local, tc.rewriteDomain, tc.forceSecure, tc.clientHTTPS)

			got := h["Set-Cookie"]
			if len(got) != 1 {
				t.Fatalf("Set-Cookie = %q, want exactly one value", got)
			}
			c := parseCookie(t, got[0])
			if c.Domain != tc.wantDomain {
				t.Errorf("Domain = %q, want %q (value %q)", c.Domain, tc.wantDomain, got[0])
			}
			if c.Secure != tc.wantSecure {
				t.Errorf("Secure = %v, want %v (value %q)", c.Secure, tc.wantSecure, got[0])
			}
			// The cookie identity must never change.
			orig := parseCookie(t, tc.in)
			if c.Name != orig.Name || c.Value != orig.Value {
				t.Errorf("cookie identity changed: %s=%s, want %s=%s", c.Name, c.Value, orig.Name, orig.Value)
			}
		})
	}

	t.Run("other_attributes_are_preserved_across_a_rewrite", func(t *testing.T) {
		in := "sid=abc; Path=/deep/path; Domain=" + upHost +
			"; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Max-Age=3600; HttpOnly; SameSite=Lax"
		h := http.Header{"Set-Cookie": []string{in}}
		RewriteSetCookies(h, upHost, local, true, true, true)

		got := parseCookie(t, h["Set-Cookie"][0])
		orig := parseCookie(t, in)
		if got.Domain != local {
			t.Errorf("Domain = %q, want %q", got.Domain, local)
		}
		if !got.Secure {
			t.Error("Secure = false, want true")
		}
		if got.Path != orig.Path {
			t.Errorf("Path = %q, want %q", got.Path, orig.Path)
		}
		if !got.Expires.Equal(orig.Expires) {
			t.Errorf("Expires = %v, want %v", got.Expires, orig.Expires)
		}
		if got.MaxAge != orig.MaxAge {
			t.Errorf("Max-Age = %d, want %d", got.MaxAge, orig.MaxAge)
		}
		if got.HttpOnly != orig.HttpOnly {
			t.Errorf("HttpOnly = %v, want %v", got.HttpOnly, orig.HttpOnly)
		}
		if got.SameSite != orig.SameSite {
			t.Errorf("SameSite = %v, want %v", got.SameSite, orig.SameSite)
		}
	})

	t.Run("no_set_cookie_header_is_a_no_op", func(t *testing.T) {
		h := http.Header{"Content-Type": []string{"text/plain"}}
		RewriteSetCookies(h, upHost, local, true, true, true)
		wantHeader(t, h, hdr("Content-Type", "text/plain"))
	})

	t.Run("nil_header_does_not_panic", func(t *testing.T) {
		RewriteSetCookies(nil, upHost, local, true, true, true)
	})

	t.Run("empty_upstream_host_disables_domain_rewriting", func(t *testing.T) {
		in := "sid=1; Domain=" + upHost
		h := http.Header{"Set-Cookie": []string{in}}
		RewriteSetCookies(h, "", local, true, false, false)
		if h["Set-Cookie"][0] != in {
			t.Errorf("Set-Cookie = %q, want %q unchanged", h["Set-Cookie"][0], in)
		}
	})

	t.Run("empty_local_domain_disables_domain_rewriting", func(t *testing.T) {
		in := "sid=1; Domain=" + upHost
		h := http.Header{"Set-Cookie": []string{in}}
		RewriteSetCookies(h, upHost, "", true, false, false)
		if h["Set-Cookie"][0] != in {
			t.Errorf("Set-Cookie = %q, want %q unchanged", h["Set-Cookie"][0], in)
		}
	})
}

// T-HDR-13
func TestRewriteSetCookies_UnmodifiedAreByteIdentical(t *testing.T) {
	// Each of these must survive byte for byte: lower-case attribute spelling,
	// unusual attribute order, and attributes Go's Cookie type does not model
	// (Priority, and anything new) would all be lost by a String() round trip.
	tests := []struct {
		name          string
		in            string
		rewriteDomain bool
		forceSecure   bool
		clientHTTPS   bool
	}{
		{
			name:          "lowercase_attribute_spelling_with_foreign_domain",
			in:            "sid=1; path=/; domain=other.example.net; httponly; samesite=lax",
			rewriteDomain: true,
		},
		{
			name:          "unusual_attribute_order",
			in:            "sid=1; SameSite=Strict; HttpOnly; Path=/; Max-Age=60",
			rewriteDomain: true,
		},
		{
			name:          "attribute_go_does_not_model",
			in:            "sid=1; Path=/; Priority=High; Secure",
			rewriteDomain: true,
			forceSecure:   true,
			clientHTTPS:   true,
		},
		{
			name:        "already_secure_needs_no_change",
			in:          "sid=1; Secure; Path=/",
			forceSecure: true,
			clientHTTPS: true,
		},
		{
			name:        "force_secure_over_plain_http_changes_nothing",
			in:          "sid=1; Path=/",
			forceSecure: true,
			clientHTTPS: false,
		},
		{
			name:          "host_only_cookie_with_domain_rewriting_on",
			in:            "theme=dark",
			rewriteDomain: true,
		},
		{
			name: "both_switches_off",
			in:   "sid=1; Domain=" + upHost + "; path=/",
		},
		{
			name:          "extra_whitespace_preserved",
			in:            "sid=1;  Path=/;   HttpOnly",
			rewriteDomain: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := []string{tc.in}
			h := http.Header{"Set-Cookie": slices.Clone(orig)}
			RewriteSetCookies(h, upHost, local, tc.rewriteDomain, tc.forceSecure, tc.clientHTTPS)
			if got := h["Set-Cookie"]; !slices.Equal(got, orig) {
				t.Errorf("Set-Cookie = %q, want byte-identical %q", got, orig)
			}
		})
	}

	t.Run("unmodified_neighbours_stay_byte_identical", func(t *testing.T) {
		untouched1 := "a=1; path=/; priority=high"
		untouched2 := "b=2; Domain=other.example.net; HttpOnly"
		modified := "c=3; Domain=" + upHost
		h := http.Header{"Set-Cookie": []string{untouched1, modified, untouched2}}

		RewriteSetCookies(h, upHost, local, true, false, false)

		got := h["Set-Cookie"]
		if len(got) != 3 {
			t.Fatalf("Set-Cookie has %d values, want 3: %q", len(got), got)
		}
		if got[0] != untouched1 {
			t.Errorf("value 0 = %q, want %q", got[0], untouched1)
		}
		if got[2] != untouched2 {
			t.Errorf("value 2 = %q, want %q", got[2], untouched2)
		}
		if got[1] == modified {
			t.Errorf("value 1 = %q, want the Domain rewritten", got[1])
		}
		if c := parseCookie(t, got[1]); c.Domain != local {
			t.Errorf("value 1 Domain = %q, want %q", c.Domain, local)
		}
	})
}

// T-HDR-14
func TestRewriteSetCookies_MultipleAndMalformed(t *testing.T) {
	malformed := []string{
		"garbage",
		"",
		"=novalue",
		"; Path=/",
	}

	t.Run("malformed_values_pass_through_untouched", func(t *testing.T) {
		for _, bad := range malformed {
			t.Run("value_"+bad, func(t *testing.T) {
				if _, err := http.ParseSetCookie(bad); err == nil {
					t.Fatalf("ParseSetCookie(%q) succeeded; the case no longer tests a malformed cookie", bad)
				}
				h := http.Header{"Set-Cookie": []string{bad}}
				RewriteSetCookies(h, upHost, local, true, true, true)
				got := h["Set-Cookie"]
				if len(got) != 1 {
					t.Fatalf("Set-Cookie = %q, want the malformed value kept, not dropped", got)
				}
				if got[0] != bad {
					t.Errorf("Set-Cookie[0] = %q, want %q unchanged", got[0], bad)
				}
			})
		}
	})

	t.Run("several_cookies_keep_their_order_and_count", func(t *testing.T) {
		in := []string{
			"a=1; Domain=" + upHost + "; Path=/a",
			"garbage",
			"b=2; Domain=other.example.net",
			"c=3",
			"",
		}
		h := http.Header{"Set-Cookie": slices.Clone(in)}

		RewriteSetCookies(h, upHost, local, true, true, true)

		got := h["Set-Cookie"]
		if len(got) != len(in) {
			t.Fatalf("Set-Cookie has %d values, want %d: %q", len(got), len(in), got)
		}
		// 0: domain rewritten and Secure added.
		c0 := parseCookie(t, got[0])
		if c0.Name != "a" || c0.Value != "1" || c0.Domain != local || !c0.Secure || c0.Path != "/a" {
			t.Errorf("value 0 = %q, want a=1 with Domain=%s, Secure and Path=/a", got[0], local)
		}
		// 1 and 4: unparseable, verbatim.
		if got[1] != in[1] {
			t.Errorf("value 1 = %q, want %q", got[1], in[1])
		}
		if got[4] != in[4] {
			t.Errorf("value 4 = %q, want %q", got[4], in[4])
		}
		// 2: foreign domain kept, Secure added.
		c2 := parseCookie(t, got[2])
		if c2.Domain != "other.example.net" || !c2.Secure {
			t.Errorf("value 2 = %q, want the foreign Domain kept and Secure added", got[2])
		}
		// 3: host-only cookie, Secure added.
		c3 := parseCookie(t, got[3])
		if c3.Name != "c" || c3.Value != "3" || c3.Domain != "" || !c3.Secure {
			t.Errorf("value 3 = %q, want c=3 host-only with Secure", got[3])
		}
	})

	t.Run("malformed_values_survive_alongside_rewritten_ones", func(t *testing.T) {
		in := []string{"garbage", "a=1; Domain=" + upHost}
		h := http.Header{"Set-Cookie": slices.Clone(in)}
		RewriteSetCookies(h, upHost, local, true, false, false)
		got := h["Set-Cookie"]
		if len(got) != 2 || got[0] != "garbage" {
			t.Fatalf("Set-Cookie = %q, want the malformed value kept first", got)
		}
		if c := parseCookie(t, got[1]); c.Domain != local {
			t.Errorf("value 1 Domain = %q, want %q", c.Domain, local)
		}
	})

	t.Run("set_cookie_is_matched_case_insensitively_by_header_canonicalisation", func(t *testing.T) {
		h := http.Header{}
		h.Add("set-cookie", "a=1; Domain="+upHost)
		RewriteSetCookies(h, upHost, local, true, false, false)
		if c := parseCookie(t, h.Get("Set-Cookie")); c.Domain != local {
			t.Errorf("Domain = %q, want %q", c.Domain, local)
		}
	})
}
