package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/local/go-proxy/internal/config"
)

// ---------------------------------------------------------------------------
// shared subdomain helpers
// ---------------------------------------------------------------------------

// subdomainSec builds a SecurityConfig that permits loopback (every backend in
// these tests is an httptest server on 127.0.0.1) plus the given destinations.
func subdomainSec(dests ...string) *config.SecurityConfig {
	return &config.SecurityConfig{AllowPrivateIPs: true, AllowedDestinations: dests}
}

// mustUpstreamSec builds an upstream with an explicit SecurityConfig, which the
// subdomain path needs (its destination check is keyed off allowed_destinations
// rather than the permissive testSecurity() default).
func mustUpstreamSec(t *testing.T, cfg *config.UpstreamConfig, sec *config.SecurityConfig) *Upstream {
	t.Helper()
	u, err := NewUpstream(cfg, sec, discardLogger())
	if err != nil {
		t.Fatalf("NewUpstream(%q) error = %v", cfg.Name, err)
	}
	return u
}

// dialTo pins an upstream's transport to a fixed address regardless of the host
// it is asked to dial. Subdomain hosts like api.site.test have no DNS, so the
// test cannot rely on resolution; this routes every dial to the httptest
// listener while leaving the request's Host, SNI and URL intact.
func dialTo(u *Upstream, addr string) {
	u.transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
}

// subdomainBackendUpstream wires a subdomain-enabled upstream (body rewrite on)
// to backend, with the whole site.test wildcard allowed. The target is
// http://www.site.test:<backend port> so the dialled authority carries a port.
func subdomainBackendUpstream(t *testing.T, backend *httptest.Server) *Upstream {
	t.Helper()
	port := mustURL(t, backend.URL).Port()
	cfg := baseUpstreamConfig("site", "site.local", "http://www.site.test:"+port)
	cfg.AllowInsecureUpstream = true
	cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
	cfg.BodyRewrite = config.BodyRewriteConfig{Enabled: true} // auto_host default on
	u := mustUpstreamSec(t, cfg, subdomainSec("*.site.test"))
	dialTo(u, backend.URL[len("http://"):])
	return u
}

// ---------------------------------------------------------------------------
// end-to-end
// ---------------------------------------------------------------------------

func TestSubdomain_EndToEnd(t *testing.T) {
	t.Parallel()

	var backendPort string
	backend, received := captureBackend(t, func(w http.ResponseWriter, r *http.Request) {
		// Echo the (already mapped) Origin back as the ACAO, like a CORS API
		// that reflects a specific allowed origin.
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
		}
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "http://www.site.test:"+backendPort+"/next")
			w.WriteHeader(http.StatusFound)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a href="https://askaj.site.test/x">api</a>`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	backendPort = mustURL(t, backend.URL).Port()

	u := subdomainBackendUpstream(t, backend)
	rt, err := NewRouter([]*Upstream{u})
	if err != nil {
		t.Fatalf("NewRouter error = %v", err)
	}

	t.Run("request_reaches_backend_with_mapped_host", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/get", nil)
		req.Host = "api.site.local"
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		got := <-received
		if want := "api.site.test:" + backendPort; got.Host != want {
			t.Fatalf("backend Host = %q, want %q", got.Host, want)
		}
	})

	t.Run("origin_mapped_out_and_acao_mapped_back", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/get", nil)
		req.Host = "api.site.local"
		req.Header.Set("Origin", "https://other.site.local")
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)

		got := <-received
		if want := "http://other.site.test:" + backendPort; got.Header.Get("Origin") != want {
			t.Fatalf("backend Origin = %q, want %q (mapped to the upstream sibling)", got.Header.Get("Origin"), want)
		}
		if acao := rec.Result().Header.Get("Access-Control-Allow-Origin"); acao != "https://other.site.local" {
			t.Fatalf("client ACAO = %q, want https://other.site.local (mapped back)", acao)
		}
	})

	t.Run("sibling_location_rewritten", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/redirect", nil)
		req.Host = "api.site.local"
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		<-received
		if loc := rec.Result().Header.Get("Location"); loc != "https://site.local/next" {
			t.Fatalf("Location = %q, want https://site.local/next", loc)
		}
	})

	t.Run("body_rewritten", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/page", nil)
		req.Host = "api.site.local"
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		<-received
		body := rec.Body.String()
		if !strings.Contains(body, "https://askaj.site.local/x") {
			t.Fatalf("body = %q, want the upstream subdomain folded to .site.local", body)
		}
		if strings.Contains(body, "site.test") {
			t.Fatalf("body still contains an upstream host: %q", body)
		}
	})

	t.Run("invalid_prefix_is_421_with_no_backend_hit", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/get", nil)
		req.Host = "-bad.site.local"
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Fatalf("status = %d, want 421", rec.Code)
		}
		select {
		case got := <-received:
			t.Fatalf("backend was hit for an invalid prefix: %+v", got)
		default:
		}
	})
}

// TestSubdomain_DestinationNotAllowed pins that a resolved host the allowlist
// does not cover is a 421 decided before any dial, even though the mapper
// accepts the prefix.
func TestSubdomain_DestinationNotAllowed(t *testing.T) {
	t.Parallel()

	backend, received := captureBackend(t, nil)
	port := mustURL(t, backend.URL).Port()
	cfg := baseUpstreamConfig("site", "site.local", "http://www.site.test:"+port)
	cfg.AllowInsecureUpstream = true
	cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
	// The allowlist covers only the apex host, NOT the wildcard, so a mapped
	// sibling host is refused by the per-request destination check.
	u := mustUpstreamSec(t, cfg, subdomainSec("www.site.test"))
	dialTo(u, backend.URL[len("http://"):])

	req := httptest.NewRequest(http.MethodGet, "/get", nil)
	req.Host = "api.site.local"
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)

	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want 421 for an un-allowlisted destination", rec.Code)
	}
	select {
	case got := <-received:
		t.Fatalf("backend was hit despite the destination being disallowed: %+v", got)
	default:
	}
}

// TestSubdomain_TLSServerName checks the outbound SNI carries the resolved
// subdomain host, so an upstream vhost/TLS stack sees api.site.test, not the
// static target host.
func TestSubdomain_TLSServerName(t *testing.T) {
	t.Parallel()

	sni := make(chan string, 4)
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := ""
		if r.TLS != nil {
			name = r.TLS.ServerName
		}
		select {
		case sni <- name:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(backend.Close)

	port := mustURL(t, backend.URL).Port()
	cfg := baseUpstreamConfig("site", "site.local", "https://www.site.test:"+port)
	cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
	u := mustUpstreamSec(t, cfg, subdomainSec("*.site.test"))
	dialTo(u, backend.URL[len("https://"):])
	// The httptest cert is for 127.0.0.1, not api.site.test; skip verification
	// so the handshake completes while SNI is still sent from the request host.
	u.transport.TLSClientConfig.InsecureSkipVerify = true

	req := httptest.NewRequest(http.MethodGet, "/get", nil)
	req.Host = "api.site.local"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := <-sni; got != "api.site.test" {
		t.Fatalf("TLS ServerName = %q, want api.site.test", got)
	}
}

// TestSubdomain_Concurrent drives many distinct subdomains through one upstream
// at once; run under -race it proves the shared *hostMap and *Upstream carry no
// per-request mutable state.
func TestSubdomain_Concurrent(t *testing.T) {
	t.Parallel()

	// A plain server (not captureBackend) because 24 undrained channel sends
	// would deadlock the handler; each goroutine checks the echoed Host instead.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(backend.Close)
	port := mustURL(t, backend.URL).Port()
	cfg := baseUpstreamConfig("site", "site.local", "http://www.site.test:"+port)
	cfg.AllowInsecureUpstream = true
	cfg.Subdomains = config.SubdomainsConfig{Enabled: true}
	u := mustUpstreamSec(t, cfg, subdomainSec("*.site.test"))
	dialTo(u, backend.URL[len("http://"):])

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			prefix := "svc" + strconv.Itoa(n)
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Host = prefix + ".site.local"
			rec := httptest.NewRecorder()
			u.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("%s: status = %d, want 200", prefix, rec.Code)
				return
			}
			want := prefix + ".site.test:" + port
			if got := rec.Result().Header.Get("X-Seen-Host"); got != want {
				t.Errorf("%s: backend Host = %q, want %q", prefix, got, want)
			}
		}(i)
	}
	wg.Wait()
}
