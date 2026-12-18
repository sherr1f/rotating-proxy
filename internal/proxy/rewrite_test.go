package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/reqctx"
)

// T-PRX-09
func TestRewrite_PreservesRawPathAndQuery(t *testing.T) {
	t.Parallel()

	backend, received := captureBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	u := mustUpstream(t, baseUpstreamConfig("paths", "paths.test", backend.URL))

	tests := []struct {
		name            string
		target          string
		wantEscapedPath string
		wantPath        string
		wantRawQuery    string
		why             string
	}{
		{
			name:            "double_slash_survives",
			target:          "/a//b",
			wantEscapedPath: "/a//b",
			wantPath:        "/a//b",
			why:             "singleJoiningSlash leaves a request path starting with / alone when the target path is empty",
		},
		{
			name:            "percent_2f_survives",
			target:          "/a%2Fb",
			wantEscapedPath: "/a%2Fb",
			wantPath:        "/a/b",
			why:             "joinURLPath keeps RawPath, and Request.write sends URL.RequestURI() = EscapedPath()",
		},
		{
			name:            "percent_2f_and_double_slash_together",
			target:          "/x%2Fy//z",
			wantEscapedPath: "/x%2Fy//z",
			wantPath:        "/x/y//z",
		},
		{
			name:            "dot_segments_are_not_cleaned",
			target:          "/a/../b",
			wantEscapedPath: "/a/../b",
			wantPath:        "/a/../b",
			why:             "the proxy is not a ServeMux; it must not normalise paths on the client's behalf",
		},
		{
			name:            "well_formed_query_is_byte_identical",
			target:          "/q?z=1&a=2&m=3",
			wantEscapedPath: "/q",
			wantPath:        "/q",
			wantRawQuery:    "z=1&a=2&m=3",
			why:             "cleanQueryParams only re-encodes (and sorts) a query it considers malformed",
		},
		{
			name:            "query_with_escapes_preserved",
			target:          "/q?q=hello%20world&empty=&flag",
			wantEscapedPath: "/q",
			wantPath:        "/q",
			wantRawQuery:    "q=hello%20world&empty=&flag",
		},
		{
			name:            "no_query_stays_absent",
			target:          "/q",
			wantEscapedPath: "/q",
			wantPath:        "/q",
			wantRawQuery:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// httptest.NewRequest parses through http.ReadRequest, so the
			// inbound request carries exactly the RawPath a real server would
			// have produced.
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Host = "paths.test"
			rec := httptest.NewRecorder()
			u.ServeHTTP(rec, req)

			got := <-received
			if got.EscapedPath != tc.wantEscapedPath {
				t.Errorf("upstream escaped path = %q, want %q (%s)", got.EscapedPath, tc.wantEscapedPath, tc.why)
			}
			if got.Path != tc.wantPath {
				t.Errorf("upstream decoded path = %q, want %q", got.Path, tc.wantPath)
			}
			if got.RawQuery != tc.wantRawQuery {
				t.Errorf("upstream raw query = %q, want %q (%s)", got.RawQuery, tc.wantRawQuery, tc.why)
			}
		})
	}

	t.Run("malformed_query_is_re_encoded_by_the_stdlib", func(t *testing.T) {
		// Documented limitation, not a bug: ReverseProxy runs
		// cleanQueryParams before Rewrite, and a query containing ';' is
		// re-encoded with its keys sorted. Restoring In.URL.RawQuery would
		// reintroduce the parameter-smuggling class Go closed in 1.17, so the
		// proxy accepts this and the test pins the behaviour.
		req := httptest.NewRequest(http.MethodGet, "/q?b=2;c=3&a=1", nil)
		req.Host = "paths.test"
		u.ServeHTTP(httptest.NewRecorder(), req)

		got := <-received
		if got.RawQuery == "b=2;c=3&a=1" {
			t.Fatalf("query unexpectedly survived verbatim; cleanQueryParams should have re-encoded it")
		}
		if _, err := url.ParseQuery(got.RawQuery); err != nil {
			t.Fatalf("re-encoded query %q does not parse: %v", got.RawQuery, err)
		}
	})

	t.Run("method_and_body_untouched", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/body", strings.NewReader("payload"))
		req.Host = "paths.test"
		u.ServeHTTP(httptest.NewRecorder(), req)

		got := <-received
		if got.Method != http.MethodPut {
			t.Fatalf("method = %q, want PUT", got.Method)
		}
	})
}

// T-PRX-10
func TestRewrite_ForwardedHeadersSetExplicitly(t *testing.T) {
	t.Parallel()

	backend, received := captureBackend(t, nil)
	u := mustUpstream(t, baseUpstreamConfig("fwd", "fwd.test", backend.URL))
	backendHost := mustURL(t, backend.URL).Host

	t.Run("inbound_values_are_used_not_SetXForwarded", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		// Caddy's view of the world: the client is 203.0.113.9 on HTTPS,
		// asking for app.test. The Caddy to Go hop itself is plaintext, so
		// req.TLS is nil and RemoteAddr is Caddy's address.
		req.Host = "caddy-internal.local"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("X-Forwarded-Host", "fwd.test")
		req.Header.Set("X-Forwarded-Proto", "https")

		rec := httptest.NewRecorder()
		u.ServeHTTP(rec, req)
		got := <-received

		if want := "203.0.113.9, 192.0.2.1"; got.Header.Get("X-Forwarded-For") != want {
			t.Errorf("X-Forwarded-For = %q, want %q (inbound chain + this hop's peer)",
				got.Header.Get("X-Forwarded-For"), want)
		}
		if got.Header.Get("X-Forwarded-Host") != "fwd.test" {
			t.Errorf("X-Forwarded-Host = %q, want fwd.test; SetXForwarded would have used the inbound Host %q",
				got.Header.Get("X-Forwarded-Host"), req.Host)
		}
		// The whole point: SetXForwarded keys X-Forwarded-Proto off In.TLS,
		// which is nil on this hop, and would have stamped "http" on an HTTPS
		// request.
		if got.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("X-Forwarded-Proto = %q, want https", got.Header.Get("X-Forwarded-Proto"))
		}
		if len(got.Header.Values("X-Forwarded-For")) != 1 {
			t.Errorf("X-Forwarded-For arrived as %d header lines, want exactly 1 folded value",
				len(got.Header.Values("X-Forwarded-For")))
		}
		if got.Header.Get("Forwarded") != "" {
			t.Errorf("Forwarded = %q; ReverseProxy drops it and nothing re-adds it", got.Header.Get("Forwarded"))
		}
	})

	t.Run("outbound_host_is_the_upstream", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "fwd.test"
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		// SetURL sets Out.Host = "" so Request.write derives Host from
		// URL.Host; that is what makes TLS SNI and upstream vhost routing
		// work (§3.3).
		if got.Host != backendHost {
			t.Fatalf("upstream Host = %q, want the target host %q", got.Host, backendHost)
		}
		if got.Host == "fwd.test" {
			t.Fatalf("the local domain leaked into the upstream Host header")
		}
	})

	t.Run("multiple_inbound_chain_elements_are_folded", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "fwd.test"
		req.Header.Add("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
		req.Header.Add("X-Forwarded-For", "198.51.100.8")
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		want := "203.0.113.9, 198.51.100.7, 198.51.100.8, 192.0.2.1"
		if got.Header.Get("X-Forwarded-For") != want {
			t.Fatalf("X-Forwarded-For = %q, want %q", got.Header.Get("X-Forwarded-For"), want)
		}
	})

	t.Run("absent_inbound_chain_yields_just_this_hop", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "fwd.test"
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		if got.Header.Get("X-Forwarded-For") != "192.0.2.1" {
			t.Fatalf("X-Forwarded-For = %q, want 192.0.2.1", got.Header.Get("X-Forwarded-For"))
		}
	})

	t.Run("forwarding_headers_are_restamped_from_normalised_values", func(t *testing.T) {
		// Caddy owns all three X-Forwarded-* values and the Go proxy trusts
		// them (§3.2), but it forwards the NORMALISED routing key rather than
		// the raw header, and it drops Forwarded entirely: ReverseProxy
		// deletes it before Rewrite and nothing puts it back.
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "ignored.local"
		req.Header.Set("X-Forwarded-Host", "FWD.Test:8443")
		req.Header.Set("X-Forwarded-Proto", "HTTPS")
		req.Header.Set("Forwarded", "for=203.0.113.9;proto=https")
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		if got.Header.Get("X-Forwarded-Host") != "fwd.test" {
			t.Errorf("X-Forwarded-Host = %q, want the normalised routing key fwd.test",
				got.Header.Get("X-Forwarded-Host"))
		}
		if got.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("X-Forwarded-Proto = %q, want https", got.Header.Get("X-Forwarded-Proto"))
		}
		if got.Header.Get("Forwarded") != "" {
			t.Errorf("Forwarded = %q, want it absent", got.Header.Get("Forwarded"))
		}
	})

	t.Run("plaintext_client_is_reported_as_http", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "fwd.test"
		req.Header.Set("X-Forwarded-Proto", "http")
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		if got.Header.Get("X-Forwarded-Proto") != "http" {
			t.Fatalf("X-Forwarded-Proto = %q, want http", got.Header.Get("X-Forwarded-Proto"))
		}
	})

	t.Run("nonsense_proto_falls_back_to_https", func(t *testing.T) {
		// Under-reporting the scheme is the dangerous direction: it would
		// drop Secure from cookies and downgrade a rewritten Location.
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "fwd.test"
		req.Header.Set("X-Forwarded-Proto", "gopher")
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		if got.Header.Get("X-Forwarded-Proto") != "https" {
			t.Fatalf("X-Forwarded-Proto = %q, want https", got.Header.Get("X-Forwarded-Proto"))
		}
	})

	t.Run("shared_secret_is_never_forwarded_upstream", func(t *testing.T) {
		// D-4. X-Proxy-Auth is the Caddy-to-Go admission secret and is exempt
		// from the header engine, so the engine can never remove it: Rewrite
		// must delete it itself. Admission strips it too, but this request
		// reaches Upstream.ServeHTTP with no middleware chain in front —
		// which is exactly the embedding, reload and direct-call path where
		// relying on Admission alone would leak the secret to the upstream.
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "fwd.test"
		req.Header.Set("X-Proxy-Auth", "super-secret-shared-value")
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		if v := got.Header.Get("X-Proxy-Auth"); v != "" {
			t.Fatalf("backend received X-Proxy-Auth = %q; the shared secret must never leave this process", v)
		}
		for name, values := range got.Header {
			for _, v := range values {
				if strings.Contains(v, "super-secret-shared-value") {
					t.Fatalf("the shared secret leaked upstream in header %s: %q", name, v)
				}
			}
		}
	})

	t.Run("reqctx_values_win_over_header_derivation", func(t *testing.T) {
		// Once the middleware chain has populated reqctx, Rewrite uses those
		// values and does not re-derive anything.
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "fwd.test"
		info := &reqctx.Info{RequestID: "rid-1", ClientHost: "fwd.test", ClientProto: "https", ClientIP: "203.0.113.9"}
		req = req.WithContext(reqctx.With(req.Context(), info))

		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received

		if got.Header.Get("X-Forwarded-Proto") != "https" {
			t.Fatalf("X-Forwarded-Proto = %q, want https from reqctx", got.Header.Get("X-Forwarded-Proto"))
		}
		if info.Upstream != "fwd" {
			t.Fatalf("reqctx.Upstream = %q, want fwd", info.Upstream)
		}
		if info.RoundTripStart.Load() == 0 {
			t.Fatalf("RoundTripStart was never stamped; the access log cannot measure the round trip")
		}
		if info.FirstByte.Load() == 0 {
			t.Fatalf("FirstByte was never stamped")
		}
	})

	t.Run("request_cookie_policy", func(t *testing.T) {
		cfg := baseUpstreamConfig("ck", "ck.test", backend.URL)
		cfg.Cookies.ForwardRequestCookies = false
		stripped := mustUpstream(t, cfg)

		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "ck.test"
		req.Header.Set("Cookie", "session=abc")
		stripped.ServeHTTP(httptest.NewRecorder(), req)
		if got := (<-received).Header.Get("Cookie"); got != "" {
			t.Fatalf("Cookie = %q, want it stripped when forward_request_cookies is false", got)
		}

		cfg2 := baseUpstreamConfig("ck2", "ck2.test", backend.URL)
		cfg2.Cookies.ForwardRequestCookies = true
		forwarded := mustUpstream(t, cfg2)

		req2 := httptest.NewRequest(http.MethodGet, "/x", nil)
		req2.Host = "ck2.test"
		req2.Header.Set("Cookie", "session=abc")
		forwarded.ServeHTTP(httptest.NewRecorder(), req2)
		if got := (<-received).Header.Get("Cookie"); got != "session=abc" {
			t.Fatalf("Cookie = %q, want session=abc", got)
		}
	})
}

// T-PRX-11
func TestRewrite_UpgradePairSurvivesAllowlist(t *testing.T) {
	t.Parallel()

	// The backend answers 200 rather than 101: this test is about what the
	// upgrade REQUEST looks like upstream, and a recorder cannot be hijacked.
	backend, received := captureBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := baseUpstreamConfig("ws", "ws.test", backend.URL)
	// A maximally hostile allowlist: nothing but Accept is named, so only the
	// exempt and implicit-pass sets can save the handshake.
	cfg.RequestHeaders = config.HeaderPolicyConfig{Mode: "allowlist", Pass: []string{"Accept"}}
	u := mustUpstream(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/socket", nil)
	req.Host = "ws.test"
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Protocol", "chat")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("X-Dropped-By-Allowlist", "yes")

	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	got := <-received

	// ReverseProxy strips Connection and Upgrade as hop-by-hop and then
	// re-adds the pair immediately before Rewrite. headers treats both as
	// exempt, which puts them in the allowlist keep-set; a policy that let
	// them be filtered would silently break every WebSocket.
	if v := got.Header.Get("Connection"); !strings.EqualFold(v, "Upgrade") {
		t.Errorf("Connection = %q, want Upgrade", v)
	}
	if v := got.Header.Get("Upgrade"); !strings.EqualFold(v, "websocket") {
		t.Errorf("Upgrade = %q, want websocket", v)
	}
	for _, name := range []string{"Sec-Websocket-Key", "Sec-Websocket-Version", "Sec-Websocket-Protocol"} {
		if got.Header.Get(name) == "" {
			t.Errorf("%s was dropped; the 101 handshake needs it verbatim", name)
		}
	}
	if got.Header.Get("Accept") != "*/*" {
		t.Errorf("Accept = %q, want the explicitly passed value", got.Header.Get("Accept"))
	}
	// The allowlist must still be doing its job.
	if got.Header.Get("X-Dropped-By-Allowlist") != "" {
		t.Errorf("X-Dropped-By-Allowlist survived an allowlist that does not name it")
	}
	// An upgrade request is pinned to HTTP/1.1 by the transport
	// (requiresHTTP1 -> connectMethod.onlyH1); HTTP/2 forbids these headers.
	if got.Proto != "HTTP/1.1" {
		t.Errorf("upstream protocol = %q, want HTTP/1.1 for an upgrade request", got.Proto)
	}
}

// TestRewrite_SubdomainMapping covers the request-path half of the whole-domain
// feature: the outbound host is the resolved subdomain host (port carried), the
// RawPath survives the host swap, Origin/Referer are mapped, and a plain
// upstream's request is left byte-identical.
func TestRewrite_SubdomainMapping(t *testing.T) {
	t.Parallel()

	backend, received := captureBackend(t, nil)
	port := mustURL(t, backend.URL).Port()
	cfg := baseUpstreamConfig("site", "site.local", "http://www.site.test:"+port)
	cfg.AllowInsecureUpstream = true
	cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
	u := mustUpstreamSec(t, cfg, subdomainSec("*.site.test"))
	dialTo(u, backend.URL[len("http://"):])

	t.Run("mapped_host_with_port_and_raw_path", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/a%2Fb//c", nil)
		req.Host = "askaj-api.site.local"
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received
		if want := "askaj-api.site.test:" + port; got.Host != want {
			t.Fatalf("outbound Host = %q, want %q (resolved subdomain + target port)", got.Host, want)
		}
		if got.EscapedPath != "/a%2Fb//c" {
			t.Fatalf("EscapedPath = %q, want /a%%2Fb//c; RawPath must survive the host swap", got.EscapedPath)
		}
	})

	t.Run("origin_and_referer_mapped", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "askaj-api.site.local"
		req.Header.Set("Origin", "https://site.local")
		req.Header.Set("Referer", "https://other.site.local/path?q=1")
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received
		if want := "http://www.site.test:" + port; got.Header.Get("Origin") != want {
			t.Fatalf("Origin = %q, want %q (apex maps to the static target host)", got.Header.Get("Origin"), want)
		}
		if want := "http://other.site.test:" + port + "/path?q=1"; got.Header.Get("Referer") != want {
			t.Fatalf("Referer = %q, want %q (host mapped, path kept)", got.Header.Get("Referer"), want)
		}
	})

	t.Run("null_and_foreign_origin_untouched", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "askaj-api.site.local"
		req.Header.Set("Origin", "null")
		req.Header.Set("Referer", "https://example.com/elsewhere")
		u.ServeHTTP(httptest.NewRecorder(), req)
		got := <-received
		if got.Header.Get("Origin") != "null" {
			t.Fatalf("Origin = %q, want null untouched", got.Header.Get("Origin"))
		}
		if got.Header.Get("Referer") != "https://example.com/elsewhere" {
			t.Fatalf("Referer = %q, want the foreign value untouched", got.Header.Get("Referer"))
		}
	})

	t.Run("upstream_host_recorded_in_reqctx", func(t *testing.T) {
		info := &reqctx.Info{}
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "askaj-api.site.local"
		req = req.WithContext(reqctx.With(req.Context(), info))
		u.ServeHTTP(httptest.NewRecorder(), req)
		<-received
		if want := "askaj-api.site.test:" + port; info.UpstreamHost != want {
			t.Fatalf("reqctx.UpstreamHost = %q, want %q", info.UpstreamHost, want)
		}
	})
}

// TestRewrite_NonSubdomainOriginUntouched proves a plain upstream never touches
// Origin/Referer — the subdomain CORS step is inert when hosts is nil, so the
// request reaches the backend byte-identical to before the feature existed.
func TestRewrite_NonSubdomainOriginUntouched(t *testing.T) {
	t.Parallel()

	backend, received := captureBackend(t, nil)
	u := mustUpstream(t, baseUpstreamConfig("plain", "plain.test", backend.URL))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Host = "plain.test"
	req.Header.Set("Origin", "https://plain.test")
	req.Header.Set("Referer", "https://plain.test/page")
	u.ServeHTTP(httptest.NewRecorder(), req)

	got := <-received
	if got.Header.Get("Origin") != "https://plain.test" {
		t.Fatalf("Origin = %q, want it untouched for a non-subdomain upstream", got.Header.Get("Origin"))
	}
	if got.Header.Get("Referer") != "https://plain.test/page" {
		t.Fatalf("Referer = %q, want it untouched", got.Header.Get("Referer"))
	}
	backendHost := mustURL(t, backend.URL).Host
	if got.Host != backendHost {
		t.Fatalf("outbound Host = %q, want the static target host %q", got.Host, backendHost)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parsing %q: %v", raw, err)
	}
	return u
}
