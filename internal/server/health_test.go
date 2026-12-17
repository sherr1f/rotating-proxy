package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ------------------------------------------------------------------ T-SRV-10

func TestHealth_LiveAndReady(t *testing.T) {
	var ready atomic.Bool
	health := NewHealthServer("127.0.0.1:0", &ready)

	ts := httptest.NewServer(health.Handler)
	defer ts.Close()

	get := func(t *testing.T, path string) (int, string) {
		t.Helper()
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return resp.StatusCode, strings.TrimSpace(string(body))
	}

	t.Run("healthz is 200 before readiness", func(t *testing.T) {
		if code, _ := get(t, healthPath); code != http.StatusOK {
			t.Fatalf("%s = %d, want 200 while the process is up", healthPath, code)
		}
	})

	t.Run("readyz is 503 until the listener is open", func(t *testing.T) {
		if code, _ := get(t, readyPath); code != http.StatusServiceUnavailable {
			t.Fatalf("%s = %d, want 503 before readiness", readyPath, code)
		}
	})

	ready.Store(true)

	t.Run("readyz is 200 once ready", func(t *testing.T) {
		if code, _ := get(t, readyPath); code != http.StatusOK {
			t.Fatalf("%s = %d, want 200 once ready", readyPath, code)
		}
	})

	t.Run("healthz stays 200 while draining", func(t *testing.T) {
		ready.Store(false) // §10.4 step 1
		if code, _ := get(t, readyPath); code != http.StatusServiceUnavailable {
			t.Fatalf("%s = %d, want 503 during shutdown", readyPath, code)
		}
		if code, _ := get(t, healthPath); code != http.StatusOK {
			t.Fatalf("%s = %d, want 200: the process is still alive", healthPath, code)
		}
		ready.Store(true)
	})

	t.Run("nothing else is served on the health listener", func(t *testing.T) {
		if code, _ := get(t, "/"); code != http.StatusNotFound {
			t.Fatalf("GET / = %d, want 404", code)
		}
		if code, _ := get(t, "/get"); code != http.StatusNotFound {
			t.Fatalf("GET /get = %d, want 404", code)
		}
	})

	t.Run("the probes are never answered by the proxy chain", func(t *testing.T) {
		// §10.2: the health endpoints live on a separate listener precisely
		// so that an upstream owning /healthz keeps working.
		var seen []string
		proxied := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = append(seen, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		}), Recover(discardLogger()), RequestID(), AccessLog(discardLogger()))

		for _, path := range []string{healthPath, readyPath} {
			rec := httptest.NewRecorder()
			proxied.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("the proxy chain intercepted %s with %d", path, rec.Code)
			}
		}
		if len(seen) != 2 || seen[0] != healthPath || seen[1] != readyPath {
			t.Fatalf("the proxy chain forwarded %v, want both probe paths", seen)
		}
	})

	t.Run("a nil readiness flag is never ready", func(t *testing.T) {
		nilReady := httptest.NewServer(NewHealthServer("", nil).Handler)
		defer nilReady.Close()
		resp, err := nilReady.Client().Get(nilReady.URL + readyPath)
		if err != nil {
			t.Fatalf("GET %s: %v", readyPath, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
	})
}

// ------------------------------------------------------------------ T-SRV-12

func TestHealthCheck_ClientSide(t *testing.T) {
	var ready atomic.Bool
	ready.Store(true)

	ts := httptest.NewServer(NewHealthServer("", &ready).Handler)
	defer ts.Close()
	addr := ts.Listener.Addr().String()

	t.Run("a live and ready health listener returns nil", func(t *testing.T) {
		if err := HealthCheck(addr, 2*time.Second); err != nil {
			t.Fatalf("HealthCheck(%s) = %v, want nil", addr, err)
		}
	})

	t.Run("a bare port is probed on loopback", func(t *testing.T) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("split %s: %v", addr, err)
		}
		if err := HealthCheck(":"+port, 2*time.Second); err != nil {
			t.Fatalf("HealthCheck(:%s) = %v, want nil", port, err)
		}
	})

	t.Run("a zero timeout falls back to the documented default", func(t *testing.T) {
		if err := HealthCheck(addr, 0); err != nil {
			t.Fatalf("HealthCheck with no timeout = %v, want nil", err)
		}
	})

	t.Run("a listener that is not ready is an error", func(t *testing.T) {
		ready.Store(false)
		defer ready.Store(true)
		if err := HealthCheck(addr, 2*time.Second); err == nil {
			t.Fatal("HealthCheck returned nil against a 503")
		}
	})

	t.Run("a dead address is an error", func(t *testing.T) {
		dead := freePort(t)
		if err := HealthCheck(dead, 2*time.Second); err == nil {
			t.Fatalf("HealthCheck(%s) returned nil against a closed port", dead)
		}
	})

	t.Run("an unparsable address is an error", func(t *testing.T) {
		for _, bad := range []string{"", "   ", "no-port-here"} {
			if err := HealthCheck(bad, time.Second); err == nil {
				t.Fatalf("HealthCheck(%q) returned nil", bad)
			}
		}
	})
}

// freePort returns an address that nothing is listening on: it binds a port,
// learns its number and closes it again.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}
