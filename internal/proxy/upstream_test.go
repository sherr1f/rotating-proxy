package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/netguard"
)

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

// testSecurity allows private addresses because every upstream in these tests
// is an httptest server on 127.0.0.1, which netguard would otherwise block.
// Production configuration leaves AllowPrivateIPs false; T-PRX-07 asserts the
// guard is still wired in.
func testSecurity() *config.SecurityConfig {
	return &config.SecurityConfig{AllowPrivateIPs: true}
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// baseUpstreamConfig is a minimal, valid upstream. Tests copy it and change
// the one thing they are about. config.Load is deliberately not used: its
// decoding is another agent's concern and these tests must not depend on it.
func baseUpstreamConfig(name, localDomain, target string) *config.UpstreamConfig {
	return &config.UpstreamConfig{
		Name:                  name,
		LocalDomain:           localDomain,
		Target:                target,
		AllowInsecureUpstream: strings.HasPrefix(target, "http://"),
		RewriteLocation:       true,
		Transport: config.TransportConfig{
			DialTimeout:           config.Duration(5 * time.Second),
			TLSHandshakeTimeout:   config.Duration(5 * time.Second),
			ResponseHeaderTimeout: config.Duration(5 * time.Second),
			IdleConnTimeout:       config.Duration(30 * time.Second),
			ExpectContinueTimeout: config.Duration(time.Second),
			MaxIdleConns:          10,
			MaxIdleConnsPerHost:   4,
		},
		RequestHeaders:  config.HeaderPolicyConfig{Mode: "denylist"},
		ResponseHeaders: config.HeaderPolicyConfig{Mode: "denylist"},
	}
}

func mustUpstream(t *testing.T, cfg *config.UpstreamConfig) *Upstream {
	t.Helper()
	u, err := NewUpstream(cfg, testSecurity(), discardLogger())
	if err != nil {
		t.Fatalf("NewUpstream(%q) error = %v", cfg.Name, err)
	}
	return u
}

// captured is a snapshot of what the backend actually received. It is a value
// copy sent over a channel rather than a shared pointer, so the test goroutine
// and the backend goroutine have a real happens-before edge and the race
// detector has nothing to complain about.
type captured struct {
	Method      string
	Host        string
	Header      http.Header
	Path        string
	EscapedPath string
	RawQuery    string
	RequestURI  string
	Proto       string
}

// captureBackend starts an httptest server that records every request it
// receives and then runs h. The channel is buffered so the handler never
// blocks on a test that does not drain it.
func captureBackend(t *testing.T, h http.HandlerFunc) (*httptest.Server, <-chan captured) {
	t.Helper()
	ch := make(chan captured, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch <- captured{
			Method:      r.Method,
			Host:        r.Host,
			Header:      r.Header.Clone(),
			Path:        r.URL.Path,
			EscapedPath: r.URL.EscapedPath(),
			RawQuery:    r.URL.RawQuery,
			RequestURI:  r.RequestURI,
			Proto:       r.Proto,
		}
		if h != nil {
			h(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, ch
}

// ---------------------------------------------------------------------------
// T-PRX-07
// ---------------------------------------------------------------------------

func TestNewUpstream_TransportWiring(t *testing.T) {
	t.Parallel()

	cfg := baseUpstreamConfig("wired", "wired.test", "https://wired.example.com")
	cfg.Transport = config.TransportConfig{
		DialTimeout:           config.Duration(7 * time.Second),
		TLSHandshakeTimeout:   config.Duration(11 * time.Second),
		ResponseHeaderTimeout: config.Duration(13 * time.Second),
		IdleConnTimeout:       config.Duration(17 * time.Second),
		ExpectContinueTimeout: config.Duration(19 * time.Second),
		MaxIdleConns:          55,
		MaxIdleConnsPerHost:   23,
		MaxConnsPerHost:       3,
		ForceHTTP2:            true,
	}

	u, err := NewUpstream(cfg, &config.SecurityConfig{}, discardLogger())
	if err != nil {
		t.Fatalf("NewUpstream() error = %v", err)
	}
	tr := u.transport

	t.Run("one_transport_and_one_reverseproxy_per_upstream", func(t *testing.T) {
		other, err := NewUpstream(baseUpstreamConfig("other", "other.test", "https://other.example.com"),
			&config.SecurityConfig{}, discardLogger())
		if err != nil {
			t.Fatalf("NewUpstream() error = %v", err)
		}
		if other.transport == tr {
			t.Fatalf("two upstreams share one *http.Transport; §6 requires one per upstream")
		}
		if other.proxy == u.proxy {
			t.Fatalf("two upstreams share one *httputil.ReverseProxy")
		}
		if u.proxy.Transport != tr {
			t.Fatalf("ReverseProxy.Transport is not the upstream's own transport")
		}
		if u.proxy.FlushInterval != -1 {
			t.Fatalf("FlushInterval = %v, want -1 for unconditional streaming flushes", u.proxy.FlushInterval)
		}
		if u.proxy.BufferPool == nil {
			t.Fatalf("BufferPool is nil; §7 requires a 32 KiB pool")
		}
		if got := len(u.proxy.BufferPool.Get()); got != bufferSize {
			t.Fatalf("BufferPool.Get() returned %d bytes, want %d", got, bufferSize)
		}
		if u.proxy.Rewrite == nil || u.proxy.ModifyResponse == nil || u.proxy.ErrorHandler == nil {
			t.Fatalf("Rewrite/ModifyResponse/ErrorHandler must all be set")
		}
		if u.proxy.Director != nil {
			t.Fatalf("Director must be nil: ReverseProxy rejects having both")
		}
	})

	t.Run("compression_disabled", func(t *testing.T) {
		// With DisableCompression false the transport appends
		// Accept-Encoding: gzip to any request that lacks one — exactly what
		// an allowlist policy produces — and then transparently decompresses,
		// destroying byte-identical passthrough.
		if !tr.DisableCompression {
			t.Fatalf("DisableCompression = false; §7.1 requires true")
		}
	})

	t.Run("tls_is_never_weakened", func(t *testing.T) {
		if tr.TLSClientConfig == nil {
			t.Fatalf("TLSClientConfig is nil")
		}
		if tr.TLSClientConfig.InsecureSkipVerify {
			t.Fatalf("InsecureSkipVerify = true; no config key may enable it")
		}
		if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			t.Fatalf("MinVersion = %#x, want >= TLS 1.2", tr.TLSClientConfig.MinVersion)
		}
		if tr.TLSClientConfig.NextProtos != nil {
			t.Fatalf("NextProtos = %v; http2configureTransports owns that field", tr.TLSClientConfig.NextProtos)
		}
	})

	t.Run("timeouts_from_config", func(t *testing.T) {
		checks := []struct {
			name string
			got  time.Duration
			want time.Duration
		}{
			{"TLSHandshakeTimeout", tr.TLSHandshakeTimeout, 11 * time.Second},
			{"ResponseHeaderTimeout", tr.ResponseHeaderTimeout, 13 * time.Second},
			{"IdleConnTimeout", tr.IdleConnTimeout, 17 * time.Second},
			{"ExpectContinueTimeout", tr.ExpectContinueTimeout, 19 * time.Second},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
			}
		}
		if tr.MaxIdleConns != 55 || tr.MaxIdleConnsPerHost != 23 || tr.MaxConnsPerHost != 3 {
			t.Errorf("conn limits = %d/%d/%d, want 55/23/3",
				tr.MaxIdleConns, tr.MaxIdleConnsPerHost, tr.MaxConnsPerHost)
		}
		if tr.MaxResponseHeaderBytes == 0 {
			t.Errorf("MaxResponseHeaderBytes = 0; a hostile upstream must be bounded")
		}
		if tr.DisableKeepAlives {
			t.Errorf("DisableKeepAlives = true; it would add Connection: close and break upgrades")
		}
	})

	t.Run("proxy_env_is_never_honoured", func(t *testing.T) {
		// http.ProxyFromEnvironment would route every upstream request
		// through an operator-controlled host and bypass the SSRF dialer.
		if tr.Proxy != nil {
			t.Fatalf("Transport.Proxy must be nil, not ProxyFromEnvironment")
		}
	})

	t.Run("dial_context_runs_the_ssrf_guard", func(t *testing.T) {
		if tr.DialContext == nil {
			t.Fatalf("DialContext is nil; the netguard Control hook would never run")
		}
		// AllowPrivateIPs is false for this upstream, so loopback is blocked
		// at connect time and the sentinel survives net's *net.OpError wrap.
		_, err := tr.DialContext(t.Context(), "tcp", "127.0.0.1:9")
		if err == nil {
			t.Fatalf("dialling loopback succeeded; the Control hook is not wired in")
		}
		if !errors.Is(err, netguard.ErrBlocked) {
			t.Fatalf("dial error = %v; want it to satisfy errors.Is(err, netguard.ErrBlocked)", err)
		}
	})

	t.Run("accept_encoding_not_injected_and_body_not_decompressed", func(t *testing.T) {
		// The end-to-end consequence of DisableCompression: an allowlist
		// policy drops Accept-Encoding, the transport must not put it back,
		// and a gzip body must arrive byte-identical with its
		// Content-Encoding intact.
		var payload bytes.Buffer
		zw := gzip.NewWriter(&payload)
		if _, err := zw.Write([]byte(strings.Repeat("compress me ", 64))); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
		want := payload.Bytes()

		backend, received := captureBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", itoa(len(want)))
			_, _ = w.Write(want)
		})

		gzCfg := baseUpstreamConfig("gz", "gz.test", backend.URL)
		gzCfg.RequestHeaders = config.HeaderPolicyConfig{Mode: "allowlist", Pass: []string{"Accept"}}
		gz := mustUpstream(t, gzCfg)

		req := httptest.NewRequest(http.MethodGet, "/blob", nil)
		req.Host = "gz.test"
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		gz.ServeHTTP(rec, req)

		got := <-received
		if ae := got.Header.Get("Accept-Encoding"); ae != "" {
			t.Fatalf("backend saw Accept-Encoding = %q; the allowlist dropped it and the transport must not re-add it", ae)
		}
		if ce := rec.Result().Header.Get("Content-Encoding"); ce != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip; the transport decompressed transparently", ce)
		}
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("body is not byte-identical: got %d bytes, want %d", rec.Body.Len(), len(want))
		}
	})

	t.Run("invalid_targets_are_rejected", func(t *testing.T) {
		bad := []struct {
			name string
			mut  func(*config.UpstreamConfig)
		}{
			{"http_without_opt_in", func(c *config.UpstreamConfig) {
				c.Target, c.AllowInsecureUpstream = "http://plain.example.com", false
			}},
			{"unknown_scheme", func(c *config.UpstreamConfig) { c.Target = "ftp://files.example.com" }},
			{"target_with_path", func(c *config.UpstreamConfig) { c.Target = "https://api.example.com/v1" }},
			{"target_with_trailing_slash", func(c *config.UpstreamConfig) { c.Target = "https://api.example.com/" }},
			{"target_with_query", func(c *config.UpstreamConfig) { c.Target = "https://api.example.com?a=1" }},
			{"empty_host", func(c *config.UpstreamConfig) { c.Target = "https://" }},
			{"empty_local_domain", func(c *config.UpstreamConfig) { c.LocalDomain = "" }},
			{"unknown_mode", func(c *config.UpstreamConfig) {
				c.RequestHeaders = config.HeaderPolicyConfig{Mode: "passthrough"}
			}},
			{"exempt_header_in_policy", func(c *config.UpstreamConfig) {
				c.ResponseHeaders = config.HeaderPolicyConfig{Mode: "denylist", Remove: []string{"Content-Length"}}
			}},
		}
		for _, tc := range bad {
			t.Run(tc.name, func(t *testing.T) {
				c := baseUpstreamConfig("bad", "bad.test", "https://api.example.com")
				tc.mut(c)
				if _, err := NewUpstream(c, testSecurity(), discardLogger()); err == nil {
					t.Fatalf("NewUpstream() accepted an invalid config")
				}
			})
		}
		if _, err := NewUpstream(nil, testSecurity(), discardLogger()); err == nil {
			t.Fatalf("NewUpstream(nil) succeeded")
		}
	})

	t.Run("accessors", func(t *testing.T) {
		if u.Name() != "wired" {
			t.Errorf("Name() = %q, want wired", u.Name())
		}
		if u.LocalDomain() != "wired.test" {
			t.Errorf("LocalDomain() = %q, want wired.test", u.LocalDomain())
		}
		mixed := mustUpstream(t, baseUpstreamConfig("mixed", "Mixed.Test", "https://api.example.com"))
		if mixed.LocalDomain() != "mixed.test" {
			t.Errorf("LocalDomain() = %q, want it lower-cased", mixed.LocalDomain())
		}
	})
}

// ---------------------------------------------------------------------------
// T-PRX-08
// ---------------------------------------------------------------------------

func TestNewUpstream_CABundle(t *testing.T) {
	t.Parallel()

	caPEM, caCert := selfSignedCA(t)
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(goodPath, caPEM, 0o600); err != nil {
		t.Fatalf("writing bundle: %v", err)
	}

	t.Run("bundle_lands_in_root_cas", func(t *testing.T) {
		cfg := baseUpstreamConfig("ca", "ca.test", "https://ca.example.com")
		cfg.Transport.CABundle = goodPath
		u := mustUpstream(t, cfg)

		pool := u.transport.TLSClientConfig.RootCAs
		if pool == nil {
			t.Fatalf("RootCAs is nil; the configured bundle was ignored")
		}
		// Verifying the CA against the pool proves the certificate really is
		// a trusted root there, rather than merely that a pool was built.
		if _, err := caCert.Verify(x509.VerifyOptions{
			Roots:       pool,
			CurrentTime: caCert.NotBefore.Add(time.Hour),
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err != nil {
			t.Fatalf("configured CA does not verify against RootCAs: %v", err)
		}
	})

	t.Run("no_bundle_uses_the_system_pool", func(t *testing.T) {
		u := mustUpstream(t, baseUpstreamConfig("sys", "sys.test", "https://sys.example.com"))
		if u.transport.TLSClientConfig.RootCAs != nil {
			t.Fatalf("RootCAs must stay nil (= host roots) when no bundle is configured")
		}
	})

	t.Run("missing_file_is_an_error", func(t *testing.T) {
		cfg := baseUpstreamConfig("ca", "ca.test", "https://ca.example.com")
		cfg.Transport.CABundle = filepath.Join(dir, "nope.pem")
		_, err := NewUpstream(cfg, testSecurity(), discardLogger())
		if err == nil {
			t.Fatalf("NewUpstream() accepted a missing ca_bundle")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want it to wrap os.ErrNotExist", err)
		}
	})

	t.Run("corrupt_file_is_an_error", func(t *testing.T) {
		// A bundle that yields zero certificates must fail loudly: silently
		// falling back to the system pool would mean an operator who pinned a
		// private CA and typo'd the file ends up trusting the public web.
		for _, content := range []string{
			"not a certificate at all",
			"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
			"",
		} {
			path := filepath.Join(t.TempDir(), "bad.pem")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("writing bundle: %v", err)
			}
			cfg := baseUpstreamConfig("ca", "ca.test", "https://ca.example.com")
			cfg.Transport.CABundle = path
			if _, err := NewUpstream(cfg, testSecurity(), discardLogger()); err == nil {
				t.Fatalf("NewUpstream() accepted a bundle with no certificates (%q)", content)
			}
		}
	})
}

// selfSignedCA returns a PEM-encoded self-signed CA and its parsed form.
func selfSignedCA(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "go-proxy test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert
}

// ---------------------------------------------------------------------------
// T-PRX-14
// ---------------------------------------------------------------------------

func TestUpstream_CloseIdleConnections(t *testing.T) {
	t.Parallel()

	t.Run("no_panic_without_traffic", func(t *testing.T) {
		u := mustUpstream(t, baseUpstreamConfig("idle", "idle.test", "https://idle.example.com"))
		u.CloseIdleConnections()
		u.CloseIdleConnections()
		// A nil receiver can be reached during a failed reload.
		var nilUpstream *Upstream
		nilUpstream.CloseIdleConnections()
	})

	t.Run("idle_connections_are_closed", func(t *testing.T) {
		// The backend reports connection-state transitions, so the test waits
		// on a real event rather than on a sleep.
		closedConns := make(chan struct{}, 8)
		idleConns := make(chan struct{}, 8)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateIdle:
				select {
				case idleConns <- struct{}{}:
				default:
				}
			case http.StateClosed:
				select {
				case closedConns <- struct{}{}:
				default:
				}
			}
		}
		srv.Start()
		t.Cleanup(srv.Close)

		u := mustUpstream(t, baseUpstreamConfig("idle", "idle.test", srv.URL))

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "idle.test"
		rec := httptest.NewRecorder()
		u.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}

		// The connection is only idle once the body has been copied and
		// closed, which ServeHTTP has already done by the time it returns.
		select {
		case <-idleConns:
		case <-time.After(10 * time.Second):
			t.Fatalf("backend never saw the connection go idle")
		}

		u.CloseIdleConnections()

		select {
		case <-closedConns:
		case <-time.After(10 * time.Second):
			t.Fatalf("CloseIdleConnections did not close the idle connection")
		}
	})
}
