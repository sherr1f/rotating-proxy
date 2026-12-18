package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/local/go-proxy/internal/config"
)

// hostRequest builds the minimum a routing-key decision needs: a Host and a
// header map. It deliberately does not go through httptest.NewRequest, which
// would synthesise a Host of its own and make the "both absent" case
// unreachable.
func hostRequest(host string, headerPairs ...string) *http.Request {
	r := &http.Request{Host: host, Header: http.Header{}}
	for i := 0; i+1 < len(headerPairs); i += 2 {
		r.Header.Add(headerPairs[i], headerPairs[i+1])
	}
	return r
}

// T-PRX-01
func TestRoutingKey_Normalisation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		req     *http.Request
		want    string
		wantOK  bool
		comment string
	}{
		{
			name:    "x_forwarded_host_preferred_over_host",
			req:     hostRequest("fallback.test", "X-Forwarded-Host", "app.test"),
			want:    "app.test",
			wantOK:  true,
			comment: "Caddy sets X-Forwarded-Host to the original client Host; it is the primary key",
		},
		{
			name:   "host_used_when_x_forwarded_host_absent",
			req:    hostRequest("fallback.test"),
			want:   "fallback.test",
			wantOK: true,
		},
		{
			name:   "host_used_when_x_forwarded_host_empty",
			req:    hostRequest("fallback.test", "X-Forwarded-Host", "   "),
			want:   "fallback.test",
			wantOK: true,
		},
		{
			name:   "port_stripped_from_x_forwarded_host",
			req:    hostRequest("", "X-Forwarded-Host", "app.test:8443"),
			want:   "app.test",
			wantOK: true,
		},
		{
			name:   "port_stripped_from_host",
			req:    hostRequest("app.test:80"),
			want:   "app.test",
			wantOK: true,
		},
		{
			name:   "lowercased",
			req:    hostRequest("", "X-Forwarded-Host", "APP.Test"),
			want:   "app.test",
			wantOK: true,
		},
		{
			name:   "surrounding_space_trimmed",
			req:    hostRequest("", "X-Forwarded-Host", "  app.test  "),
			want:   "app.test",
			wantOK: true,
		},
		{
			// The §3.2 grammar is [a-z0-9.-]+, which has no colons or
			// brackets, so an IPv6 literal can never be a routing key. The
			// port is still stripped correctly first: the rejection is a
			// decision about the host, not a parse accident.
			name:   "ipv6_literal_with_port_rejected",
			req:    hostRequest("[2001:db8::1]:8443"),
			wantOK: false,
		},
		{
			name:   "ipv6_literal_without_port_rejected",
			req:    hostRequest("[2001:db8::1]"),
			wantOK: false,
		},
		{
			name:   "invalid_char_space",
			req:    hostRequest("app test"),
			wantOK: false,
		},
		{
			name:   "invalid_char_underscore",
			req:    hostRequest("app_name.test"),
			wantOK: false,
		},
		{
			name:    "invalid_char_comma_is_not_split",
			req:     hostRequest("", "X-Forwarded-Host", "app.test,evil.test"),
			wantOK:  false,
			comment: "a second host smuggled into the header must not become a routing key",
		},
		{
			name:   "invalid_char_slash",
			req:    hostRequest("app.test/../other.test"),
			wantOK: false,
		},
		{
			name:   "both_absent",
			req:    hostRequest(""),
			wantOK: false,
		},
		{
			name:   "over_length_rejected",
			req:    hostRequest(strings.Repeat("a", 254) + ".test"),
			wantOK: false,
		},
		{
			name:   "nil_request",
			req:    nil,
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := RoutingKey(tc.req)
			if ok != tc.wantOK {
				t.Fatalf("RoutingKey() ok = %v, want %v (got key %q) %s", ok, tc.wantOK, got, tc.comment)
			}
			if ok && got != tc.want {
				t.Fatalf("RoutingKey() = %q, want %q", got, tc.want)
			}
			if !ok && got != "" {
				t.Fatalf("RoutingKey() returned key %q alongside ok=false; want empty", got)
			}
		})
	}
}

// T-PRX-02
func TestRouter_LookupAndDuplicate(t *testing.T) {
	t.Parallel()

	a := mustUpstream(t, baseUpstreamConfig("a", "a.test", "https://a.example.com"))
	b := mustUpstream(t, baseUpstreamConfig("b", "b.test", "https://b.example.com"))

	t.Run("hit_and_miss", func(t *testing.T) {
		rt, err := NewRouter([]*Upstream{a, b})
		if err != nil {
			t.Fatalf("NewRouter() error = %v", err)
		}
		got, ok := rt.Lookup("a.test")
		if !ok || got != a {
			t.Fatalf("Lookup(a.test) = %v, %v; want the a upstream", got.Name(), ok)
		}
		got, ok = rt.Lookup("b.test")
		if !ok || got != b {
			t.Fatalf("Lookup(b.test) = %v, %v; want the b upstream", got.Name(), ok)
		}
		if got, ok := rt.Lookup("nope.test"); ok || got != nil {
			t.Fatalf("Lookup(nope.test) = %v, %v; want nil, false", got, ok)
		}
		// Lookup takes an already-normalised key and does not normalise again.
		if _, ok := rt.Lookup("A.TEST"); ok {
			t.Fatalf("Lookup(A.TEST) succeeded; Lookup must not re-normalise")
		}
	})

	t.Run("duplicate_local_domain_is_an_error", func(t *testing.T) {
		dup := mustUpstream(t, baseUpstreamConfig("a2", "a.test", "https://other.example.com"))
		rt, err := NewRouter([]*Upstream{a, dup})
		if err == nil {
			t.Fatalf("NewRouter() with a duplicate local_domain succeeded; want an error")
		}
		if rt != nil {
			t.Fatalf("NewRouter() returned a non-nil router alongside an error")
		}
		if !strings.Contains(err.Error(), "a.test") {
			t.Fatalf("NewRouter() error = %q; want it to name the duplicate domain", err)
		}
	})

	t.Run("duplicate_differing_only_in_case", func(t *testing.T) {
		// NewUpstream lower-cases local_domain, so a config with mixed case
		// still collides rather than building an unreachable route.
		dup := mustUpstream(t, baseUpstreamConfig("a3", "A.Test", "https://other.example.com"))
		if _, err := NewRouter([]*Upstream{a, dup}); err == nil {
			t.Fatalf("NewRouter() with A.Test vs a.test succeeded; want a duplicate error")
		}
	})

	t.Run("nil_upstream_is_an_error", func(t *testing.T) {
		if _, err := NewRouter([]*Upstream{a, nil}); err == nil {
			t.Fatalf("NewRouter() with a nil upstream succeeded; want an error")
		}
	})

	t.Run("empty_router_lookup", func(t *testing.T) {
		rt, err := NewRouter(nil)
		if err != nil {
			t.Fatalf("NewRouter(nil) error = %v", err)
		}
		if _, ok := rt.Lookup("a.test"); ok {
			t.Fatalf("Lookup on an empty router returned a hit")
		}
	})
}

// T-PRX-03
func TestRouter_ServeHTTP_421OnMiss(t *testing.T) {
	t.Parallel()

	a := mustUpstream(t, baseUpstreamConfig("a", "a.test", "https://a.example.com"))
	rt, err := NewRouter([]*Upstream{a})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	tests := []struct {
		name string
		host string
	}{
		{name: "unknown_host", host: "unknown.test"},
		{name: "invalid_host_is_also_421", host: "not a host"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/some/path", nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			rt.ServeHTTP(rec, req)

			res := rec.Result()
			defer res.Body.Close()

			if res.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("status = %d, want 421", res.StatusCode)
			}
			if ct := res.Header.Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q, want application/json", ct)
			}
			if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", cc)
			}

			var body map[string]string
			if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
				t.Fatalf("decoding body: %v", err)
			}
			if body["error"] != "no_route" {
				t.Fatalf("error = %q, want no_route", body["error"])
			}
			if _, ok := body["request_id"]; !ok {
				t.Fatalf("body %v is missing request_id", body)
			}
			if len(body) != 2 {
				t.Fatalf("body %v has extra fields; the shape is {error, request_id}", body)
			}
		})
	}

	t.Run("subdomain_of_a_non_wildcard_upstream_is_421", func(t *testing.T) {
		// httpbin regression: a plain upstream never owns the subdomains under
		// its local domain.
		plain := mustUpstream(t, baseUpstreamConfig("httpbin", "httpbin.local", "https://httpbin.org"))
		rtr, err := NewRouter([]*Upstream{plain})
		if err != nil {
			t.Fatalf("NewRouter() error = %v", err)
		}
		if _, ok := rtr.Lookup("foo.httpbin.local"); ok {
			t.Fatal("a subdomain of a non-wildcard upstream must not route")
		}
	})
}

// wildcardUpstream builds a subdomains-enabled upstream whose target host is
// www.<suffix>; the allowlist is irrelevant to Lookup (which only maps) so the
// permissive testSecurity default is replaced with the matching wildcard.
func wildcardUpstream(t *testing.T, name, localDomain, target string) *Upstream {
	t.Helper()
	cfg := baseUpstreamConfig(name, localDomain, target)
	cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
	return mustUpstreamSec(t, cfg, subdomainSec("*."+cfg.SubdomainSuffix()))
}

// TestRouter_WildcardLookup covers the subdomain-wildcard routing of P3.
func TestRouter_WildcardLookup(t *testing.T) {
	t.Parallel()

	wild := wildcardUpstream(t, "site", "site.local", "https://www.site.net")
	explicit := mustUpstream(t, baseUpstreamConfig("api", "api.site.local", "https://api.example.com"))

	t.Run("exact_beats_wildcard", func(t *testing.T) {
		rt, err := NewRouter([]*Upstream{wild, explicit})
		if err != nil {
			t.Fatalf("NewRouter() error = %v", err)
		}
		if got, ok := rt.Lookup("api.site.local"); !ok || got != explicit {
			t.Fatalf("Lookup(api.site.local) = %v,%v; want the explicit upstream", nameOf(got), ok)
		}
		if got, ok := rt.Lookup("foo.site.local"); !ok || got != wild {
			t.Fatalf("Lookup(foo.site.local) = %v,%v; want the wildcard upstream", nameOf(got), ok)
		}
	})

	t.Run("one_and_two_label_prefixes_route", func(t *testing.T) {
		rt, _ := NewRouter([]*Upstream{wild})
		for _, host := range []string{"foo.site.local", "a.b.site.local"} {
			if got, ok := rt.Lookup(host); !ok || got != wild {
				t.Fatalf("Lookup(%q) = %v,%v; want the wildcard upstream", host, nameOf(got), ok)
			}
		}
	})

	t.Run("invalid_prefix_is_a_miss", func(t *testing.T) {
		rt, _ := NewRouter([]*Upstream{wild})
		for _, host := range []string{"-bad.site.local", "a..b.site.local", "site.local.evil.test"} {
			if _, ok := rt.Lookup(host); ok {
				t.Fatalf("Lookup(%q) routed; an invalid prefix must miss", host)
			}
		}
	})

	t.Run("nested_bases_pick_longest", func(t *testing.T) {
		inner := wildcardUpstream(t, "inner", "inner.site.local", "https://www.inner.site.net")
		rt, err := NewRouter([]*Upstream{wild, inner})
		if err != nil {
			t.Fatalf("NewRouter() error = %v", err)
		}
		if got, ok := rt.Lookup("x.inner.site.local"); !ok || got != inner {
			t.Fatalf("Lookup(x.inner.site.local) = %v,%v; want the longer (inner) base", nameOf(got), ok)
		}
		if got, ok := rt.Lookup("x.site.local"); !ok || got != wild {
			t.Fatalf("Lookup(x.site.local) = %v,%v; want the site base", nameOf(got), ok)
		}
	})

	t.Run("invalid_prefix_serves_421", func(t *testing.T) {
		rt, _ := NewRouter([]*Upstream{wild})
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "-bad.site.local"
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)

		res := rec.Result()
		defer res.Body.Close()
		if res.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("status = %d, want 421", res.StatusCode)
		}
		var body map[string]string
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			t.Fatalf("decoding body: %v", err)
		}
		if body["error"] != "no_route" {
			t.Fatalf("error = %q, want no_route (no new code for a wildcard miss)", body["error"])
		}
	})
}

func nameOf(u *Upstream) string {
	if u == nil {
		return "<nil>"
	}
	return u.name
}

func TestRouter_ServeHTTP_421OnMiss_hit(t *testing.T) {
	t.Parallel()

	t.Run("hit_reaches_the_upstream_not_the_421", func(t *testing.T) {
		backend, received := captureBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		})
		routed := mustUpstream(t, baseUpstreamConfig("routed", "routed.test", backend.URL))
		rtr, err := NewRouter([]*Upstream{routed})
		if err != nil {
			t.Fatalf("NewRouter() error = %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "ROUTED.test:8443"
		rec := httptest.NewRecorder()
		rtr.ServeHTTP(rec, req)

		if rec.Code != http.StatusTeapot {
			t.Fatalf("status = %d, want 418 from the backend", rec.Code)
		}
		if got := (<-received).Path; got != "/x" {
			t.Fatalf("backend path = %q, want /x", got)
		}
	})
}
