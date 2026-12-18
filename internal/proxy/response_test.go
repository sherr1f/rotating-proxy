package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/reqctx"
)

// aljazeeraSubUpstream is the aljazeera-shaped subdomain upstream the P5 tables
// use: local aljazeera.colasloth.com, target www.aljazeera.net, suffix
// aljazeera.net, the whole suffix allowed. mod tweaks the config before build.
func aljazeeraSubUpstream(t *testing.T, mod func(*config.UpstreamConfig)) *Upstream {
	t.Helper()
	cfg := baseUpstreamConfig("aj", "aljazeera.colasloth.com", "https://www.aljazeera.net")
	cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
	if mod != nil {
		mod(cfg)
	}
	return mustUpstreamSec(t, cfg, subdomainSec("*.aljazeera.net"))
}

// subInfo is a resolved request for askaj-api.aljazeera.colasloth.com: the
// client host, the dialled upstream host and the client scheme the response
// rewrites read.
func subInfo() *reqctx.Info {
	return &reqctx.Info{
		RequestID:    "rid-sub",
		ClientHost:   "askaj-api.aljazeera.colasloth.com",
		ClientProto:  "https",
		UpstreamHost: "askaj-api.aljazeera.net",
	}
}

func TestModifyResponse_SubdomainLocation(t *testing.T) {
	t.Parallel()
	u := aljazeeraSubUpstream(t, nil)

	tests := []struct {
		name     string
		location string
		want     string
		why      string
	}{
		{name: "self_redirect_same_resolved_host", location: "https://askaj-api.aljazeera.net/next", want: "https://askaj-api.aljazeera.colasloth.com/next", why: "the resolved subdomain host maps back to the client host"},
		{name: "sibling_www_target", location: "https://www.aljazeera.net/home", want: "https://aljazeera.colasloth.com/home", why: "the static target host maps to the apex local domain"},
		{name: "bare_suffix", location: "https://aljazeera.net/x", want: "https://aljazeera.colasloth.com/x"},
		{name: "other_sibling_subdomain", location: "https://other.aljazeera.net/p?q=1", want: "https://other.aljazeera.colasloth.com/p?q=1"},
		{name: "foreign_untouched", location: "https://example.com/x", want: "https://example.com/x"},
		{name: "relative_untouched", location: "/dashboard", want: "/dashboard"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{"Location": []string{tc.location}}
			u.rewriteLocationHeader(context.Background(), h, subInfo())
			if got := h.Get("Location"); got != tc.want {
				t.Fatalf("Location = %q, want %q (%s)", got, tc.want, tc.why)
			}
		})
	}

	t.Run("rewrite_location_false_relays_untouched", func(t *testing.T) {
		off := aljazeeraSubUpstream(t, func(c *config.UpstreamConfig) { c.RewriteLocation = false })
		h := http.Header{"Location": []string{"https://www.aljazeera.net/home"}}
		off.rewriteLocationHeader(context.Background(), h, subInfo())
		if got := h.Get("Location"); got != "https://www.aljazeera.net/home" {
			t.Fatalf("Location = %q, want it untouched when rewrite_location is false", got)
		}
	})
}

func TestModifyResponse_SubdomainCookieDomain(t *testing.T) {
	t.Parallel()
	u := aljazeeraSubUpstream(t, func(c *config.UpstreamConfig) {
		c.Cookies = config.CookieConfig{PassSetCookie: true, RewriteDomain: true}
	})

	h := http.Header{}
	h.Add("Set-Cookie", "s=1; Domain=.aljazeera.net; Path=/")
	h.Add("Set-Cookie", "t=2; Domain=x.aljazeera.net; Path=/")
	h.Add("Set-Cookie", "u=3; Domain=example.com; Path=/")
	res := newResponse(http.StatusOK, subInfo(), h)
	if err := u.modifyResponse(res); err != nil {
		t.Fatalf("modifyResponse error = %v", err)
	}

	got := res.Header["Set-Cookie"]
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "Domain=aljazeera.colasloth.com") {
		t.Errorf("cookie 's' Domain not mapped to apex: %v", got)
	}
	if !strings.Contains(joined, "Domain=x.aljazeera.colasloth.com") {
		t.Errorf("cookie 't' Domain not mapped to sibling: %v", got)
	}
	if !strings.Contains(joined, "Domain=example.com") {
		t.Errorf("foreign cookie 'u' Domain should be left alone: %v", got)
	}
}

func TestModifyResponse_CORSAllowOrigin(t *testing.T) {
	t.Parallel()
	u := aljazeeraSubUpstream(t, nil)

	tests := []struct {
		name  string
		acao  string
		want  string
		touch bool
	}{
		{name: "target_origin_mapped_back", acao: "https://www.aljazeera.net", want: "https://aljazeera.colasloth.com", touch: true},
		{name: "sibling_origin_mapped_back", acao: "https://askaj-api.aljazeera.net", want: "https://askaj-api.aljazeera.colasloth.com", touch: true},
		{name: "wildcard_untouched", acao: "*", want: "*", touch: false},
		{name: "foreign_untouched", acao: "https://example.com", want: "https://example.com", touch: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{"Access-Control-Allow-Origin": []string{tc.acao}}
			u.rewriteCORS(h, subInfo())
			if got := h.Get("Access-Control-Allow-Origin"); got != tc.want {
				t.Fatalf("ACAO = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("vary_and_credentials_untouched", func(t *testing.T) {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", "https://askaj-api.aljazeera.net")
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Vary", "Origin")
		u.rewriteCORS(h, subInfo())
		if h.Get("Access-Control-Allow-Credentials") != "true" {
			t.Errorf("Access-Control-Allow-Credentials was altered")
		}
		if h.Get("Vary") != "Origin" {
			t.Errorf("Vary was altered")
		}
	})

	t.Run("204_preflight_acao_still_mapped", func(t *testing.T) {
		h := http.Header{"Access-Control-Allow-Origin": []string{"https://askaj-api.aljazeera.net"}}
		res := newResponse(http.StatusNoContent, subInfo(), h)
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse error = %v", err)
		}
		if got := res.Header.Get("Access-Control-Allow-Origin"); got != "https://askaj-api.aljazeera.colasloth.com" {
			t.Fatalf("ACAO on a 204 = %q, want the mapped origin (header rewrite is status-independent)", got)
		}
	})
}

// newResponse builds the shape ModifyResponse receives: a response whose
// Request is the outbound clone, whose context chains back to the inbound one
// and therefore carries the reqctx Info.
func newResponse(status int, info *reqctx.Info, header http.Header) *http.Response {
	req := httptest.NewRequest(http.MethodGet, "/some/path", nil)
	req = req.WithContext(reqctx.With(req.Context(), info))
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{
		StatusCode: status,
		Header:     header,
		Body:       http.NoBody,
		Request:    req,
	}
}

func httpsInfo() *reqctx.Info {
	return &reqctx.Info{
		RequestID:   "rid-42",
		ClientHost:  "api.test",
		ClientIP:    "203.0.113.9",
		ClientProto: "https",
	}
}

// T-PRX-12
func TestModifyResponse_LocationRewrite(t *testing.T) {
	t.Parallel()

	const target = "https://api.example.com"

	tests := []struct {
		name            string
		rewriteLocation bool
		clientProto     string
		location        string
		want            string
		why             string
	}{
		{
			name:            "upstream_host_rewritten_to_local_domain",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "https://api.example.com/next?a=1#frag",
			want:            "https://api.test/next?a=1#frag",
			why:             "the client must come back through the proxy, not go to the upstream directly",
		},
		{
			name:            "explicit_default_port_still_matches",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "https://api.example.com:443/next",
			want:            "https://api.test/next",
			why:             "both authorities are normalised by lower-casing and dropping the scheme's default port",
		},
		{
			name:            "host_case_is_ignored",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "https://API.Example.COM/next",
			want:            "https://api.test/next",
		},
		{
			name:            "client_proto_http_is_honoured",
			rewriteLocation: true,
			clientProto:     "http",
			location:        "https://api.example.com/next",
			want:            "http://api.test/next",
			why:             "the rewritten Location must use the scheme the client actually reached the edge with",
		},
		{
			name:            "foreign_host_untouched",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "https://accounts.google.com/o/oauth2/auth?x=1",
			want:            "https://accounts.google.com/o/oauth2/auth?x=1",
			why:             "rewriting a third-party redirect would break every OAuth flow",
		},
		{
			name:            "sibling_subdomain_untouched",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "https://cdn.api.example.com/asset.js",
			want:            "https://cdn.api.example.com/asset.js",
		},
		{
			name:            "relative_location_untouched",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "/next?a=1",
			want:            "/next?a=1",
			why:             "a relative Location already resolves against the host the client used",
		},
		{
			name:            "protocol_relative_foreign_untouched",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "//other.example.org/x",
			want:            "//other.example.org/x",
		},
		{
			name:            "unparsable_location_relayed_verbatim",
			rewriteLocation: true,
			clientProto:     "https",
			location:        "ht%tp://%zz/bad",
			want:            "ht%tp://%zz/bad",
			why:             "ModifyResponse never fails a request over a cosmetic header problem",
		},
		{
			name:            "rewrite_location_false_disables_everything",
			rewriteLocation: false,
			clientProto:     "https",
			location:        "https://api.example.com/next",
			want:            "https://api.example.com/next",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := baseUpstreamConfig("api", "api.test", target)
			cfg.RewriteLocation = tc.rewriteLocation
			u := mustUpstream(t, cfg)

			info := httpsInfo()
			info.ClientProto = tc.clientProto
			res := newResponse(http.StatusFound, info, http.Header{"Location": {tc.location}})

			if err := u.modifyResponse(res); err != nil {
				t.Fatalf("modifyResponse() error = %v; it must never fail a request", err)
			}
			if got := res.Header.Get("Location"); got != tc.want {
				t.Fatalf("Location = %q, want %q (%s)", got, tc.want, tc.why)
			}
			if res.StatusCode != http.StatusFound {
				t.Fatalf("status changed to %d; ModifyResponse must not touch it", res.StatusCode)
			}
		})
	}

	t.Run("no_location_header_is_a_no_op", func(t *testing.T) {
		t.Parallel()
		u := mustUpstream(t, baseUpstreamConfig("api", "api.test", target))
		res := newResponse(http.StatusOK, httpsInfo(), http.Header{})
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
		if _, ok := res.Header["Location"]; ok {
			t.Fatalf("a Location header was invented")
		}
	})

	t.Run("request_id_replaces_any_upstream_value", func(t *testing.T) {
		t.Parallel()
		u := mustUpstream(t, baseUpstreamConfig("api", "api.test", target))
		res := newResponse(http.StatusOK, httpsInfo(), http.Header{
			"X-Request-Id": {"upstream-made-this-up", "and-this"},
		})
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
		got := res.Header.Values("X-Request-Id")
		if len(got) != 1 || got[0] != "rid-42" {
			t.Fatalf("X-Request-Id = %v, want exactly [rid-42]", got)
		}
	})

	t.Run("exactly_one_request_id_reaches_the_client", func(t *testing.T) {
		t.Parallel()
		// D-3. ReverseProxy merges the upstream response into the client's
		// header map with copyHeader, which ADDS rather than replaces. So any
		// X-Request-Id an earlier middleware already stamped on rw.Header()
		// survives alongside the one modifyResponse set, and the client gets
		// two. On the 101 upgrade path there is no later WriteHeader to
		// dedupe it, so ServeHTTP must clear the slot before forwarding.
		backend, _ := captureBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Request-Id", "upstream-echo")
			w.WriteHeader(http.StatusOK)
		})
		u := mustUpstream(t, baseUpstreamConfig("rid", "rid.test", backend.URL))

		info := &reqctx.Info{RequestID: "rid-42", ClientHost: "rid.test", ClientProto: "https"}
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req = req.WithContext(reqctx.With(req.Context(), info))
		rec := httptest.NewRecorder()
		// What the RequestID middleware does before the proxy ever runs.
		rec.Header().Set("X-Request-Id", "middleware-stamp")

		u.ServeHTTP(rec, req)

		got := rec.Result().Header.Values("X-Request-Id")
		if len(got) != 1 {
			t.Fatalf("X-Request-Id = %v (%d values), want exactly one per §4.1", got, len(got))
		}
		if got[0] != "rid-42" {
			t.Fatalf("X-Request-Id = %q, want the proxy's own id rid-42", got[0])
		}
	})

	t.Run("passthrough_headers_are_not_touched", func(t *testing.T) {
		t.Parallel()
		// §7.1: the body is relayed unmodified, so the headers describing it
		// must be relayed unmodified too.
		u := mustUpstream(t, baseUpstreamConfig("api", "api.test", target))
		in := http.Header{
			"Content-Length":   {"1234"},
			"Content-Encoding": {"gzip"},
			"Etag":             {`W/"abc"`},
			"Last-Modified":    {"Wed, 21 Oct 2015 07:28:00 GMT"},
			"Cache-Control":    {"max-age=60"},
			"Vary":             {"Accept-Encoding"},
		}
		res := newResponse(http.StatusOK, httpsInfo(), in.Clone())
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
		for name, want := range in {
			if got := res.Header[name]; !slices.Equal(got, want) {
				t.Errorf("%s = %v, want %v", name, got, want)
			}
		}
	})

	t.Run("nil_request_does_not_panic", func(t *testing.T) {
		t.Parallel()
		u := mustUpstream(t, baseUpstreamConfig("api", "api.test", target))
		res := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
	})
}

// T-PRX-13
func TestModifyResponse_CookiePolicy(t *testing.T) {
	t.Parallel()

	const target = "https://api.example.com"

	t.Run("pass_set_cookie_false_strips_every_cookie", func(t *testing.T) {
		t.Parallel()
		cfg := baseUpstreamConfig("api", "api.test", target)
		cfg.Cookies = config.CookieConfig{PassSetCookie: false, RewriteDomain: true, ForceSecure: true}
		u := mustUpstream(t, cfg)

		res := newResponse(http.StatusOK, httpsInfo(), http.Header{
			"Set-Cookie": {"a=1; Path=/", "b=2; Domain=api.example.com"},
		})
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
		if got := res.Header.Values("Set-Cookie"); len(got) != 0 {
			t.Fatalf("Set-Cookie = %v, want all of them stripped", got)
		}
	})

	t.Run("pass_set_cookie_true_relays_and_applies_7_4", func(t *testing.T) {
		t.Parallel()
		cfg := baseUpstreamConfig("api", "api.test", target)
		cfg.Cookies = config.CookieConfig{PassSetCookie: true, RewriteDomain: true, ForceSecure: true}
		u := mustUpstream(t, cfg)

		res := newResponse(http.StatusOK, httpsInfo(), http.Header{
			"Set-Cookie": {
				"session=abc; Domain=api.example.com; Path=/; HttpOnly",
				"tracker=xyz; Domain=.api.example.com; Path=/",
				"other=1; Domain=elsewhere.example.net; Path=/",
			},
		})
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}

		got := res.Header.Values("Set-Cookie")
		if len(got) != 3 {
			t.Fatalf("Set-Cookie count = %d, want 3; no cookie may be dropped", len(got))
		}
		for _, v := range got[:2] {
			if !containsAttr(v, "Domain=api.test") {
				t.Errorf("cookie %q: Domain was not rewritten to the local domain", v)
			}
			if !containsAttr(v, "Secure") {
				t.Errorf("cookie %q: Secure was not added for an HTTPS client", v)
			}
		}
		if !containsAttr(got[0], "HttpOnly") {
			t.Errorf("cookie %q lost HttpOnly", got[0])
		}
		// A cookie scoped to someone else's domain is not ours to rewrite,
		// but force_secure still applies to it.
		if containsAttr(got[2], "Domain=api.test") {
			t.Errorf("cookie %q: a foreign Domain must not be rewritten", got[2])
		}
	})

	t.Run("force_secure_only_applies_to_https_clients", func(t *testing.T) {
		t.Parallel()
		cfg := baseUpstreamConfig("api", "api.test", target)
		cfg.Cookies = config.CookieConfig{PassSetCookie: true, RewriteDomain: false, ForceSecure: true}
		u := mustUpstream(t, cfg)

		info := httpsInfo()
		info.ClientProto = "http"
		res := newResponse(http.StatusOK, info, http.Header{"Set-Cookie": {"a=1; Path=/"}})
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
		if got := res.Header.Get("Set-Cookie"); got != "a=1; Path=/" {
			t.Fatalf("Set-Cookie = %q; a plaintext client must not get a Secure cookie it can never send back", got)
		}
	})

	t.Run("untouched_cookie_is_byte_identical", func(t *testing.T) {
		t.Parallel()
		cfg := baseUpstreamConfig("api", "api.test", target)
		cfg.Cookies = config.CookieConfig{PassSetCookie: true, RewriteDomain: true, ForceSecure: false}
		u := mustUpstream(t, cfg)

		// Priority is an attribute Go does not model, so re-serialising would
		// silently drop it.
		const original = "a=1; Path=/; Priority=High; SameSite=Lax"
		res := newResponse(http.StatusOK, httpsInfo(), http.Header{"Set-Cookie": {original}})
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
		if got := res.Header.Get("Set-Cookie"); got != original {
			t.Fatalf("Set-Cookie = %q, want the original bytes %q", got, original)
		}
	})

	t.Run("response_policy_cannot_touch_set_cookie", func(t *testing.T) {
		t.Parallel()
		// Set-Cookie is exempt (§5.8), so even an allowlist naming nothing
		// leaves the cookie alone: only the cookies block governs it.
		cfg := baseUpstreamConfig("api", "api.test", target)
		cfg.Cookies = config.CookieConfig{PassSetCookie: true}
		cfg.ResponseHeaders = config.HeaderPolicyConfig{Mode: "allowlist", Pass: []string{"X-Keep"}}
		u := mustUpstream(t, cfg)

		res := newResponse(http.StatusOK, httpsInfo(), http.Header{
			"Set-Cookie": {"a=1; Path=/"},
			"X-Keep":     {"kept"},
			"X-Drop":     {"dropped"},
		})
		if err := u.modifyResponse(res); err != nil {
			t.Fatalf("modifyResponse() error = %v", err)
		}
		if got := res.Header.Get("Set-Cookie"); got != "a=1; Path=/" {
			t.Fatalf("Set-Cookie = %q, want it to survive the allowlist", got)
		}
		if res.Header.Get("X-Keep") != "kept" {
			t.Fatalf("X-Keep was dropped by an allowlist that names it")
		}
		if res.Header.Get("X-Drop") != "" {
			t.Fatalf("X-Drop survived an allowlist that does not name it")
		}
	})

	t.Run("end_to_end_through_the_reverse_proxy", func(t *testing.T) {
		t.Parallel()
		backend, _ := captureBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Set-Cookie", "session=abc; Path=/")
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusFound)
		})
		cfg := baseUpstreamConfig("e2e", "e2e.test", backend.URL)
		cfg.Cookies = config.CookieConfig{PassSetCookie: false}
		u := mustUpstream(t, cfg)

		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "e2e.test"
		rec := httptest.NewRecorder()
		u.ServeHTTP(rec, req)

		res := rec.Result()
		defer res.Body.Close()
		if res.StatusCode != http.StatusFound {
			t.Fatalf("status = %d, want 302", res.StatusCode)
		}
		if got := res.Header.Values("Set-Cookie"); len(got) != 0 {
			t.Fatalf("Set-Cookie = %v, want it stripped before reaching the client", got)
		}
		if got := res.Header.Get("Location"); got != "/elsewhere" {
			t.Fatalf("Location = %q, want the relative value untouched", got)
		}
	})
}

// containsAttr reports whether a Set-Cookie value carries the given attribute
// as a whole "; "-separated element, so that "Secure" does not match inside
// "SecureFlag" and "Domain=api.test" does not match "Domain=api.test.evil".
func containsAttr(setCookie, attr string) bool {
	for _, part := range strings.Split(setCookie, ";") {
		if strings.TrimSpace(part) == attr {
			return true
		}
	}
	return false
}
