package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// healthPath is liveness: the process is up.
	healthPath = "/healthz"
	// readyPath is readiness: the process is up AND the main listener is
	// open and not shutting down.
	readyPath = "/readyz"

	// healthReadHeaderTimeout bounds the slowloris window on the health
	// listener, which has no admission check in front of it.
	healthReadHeaderTimeout = 5 * time.Second

	// defaultHealthCheckTimeout is the budget the -healthcheck flag uses when
	// the caller passes none (§10.2).
	defaultHealthCheckTimeout = 2 * time.Second
)

// NewHealthServer builds the separate health listener of §10.2.
//
// It is a second http.Server on its own address for two reasons: an upstream
// may legitimately own /healthz on the proxied domains, and the probes must
// answer while the main listener is still closed or already draining. There
// is no admission check here, which is safe because the address is never
// published outside the container.
//
// ready is owned by the caller: it is set once net.Listen on the main
// listener has succeeded and cleared again at the start of shutdown, so that
// an orchestrator stops sending traffic before the drain begins.
//
// The returned server has no listener yet; the caller runs ListenAndServe and
// shuts it down last (§10.4 step 5).
func NewHealthServer(addr string, ready *atomic.Bool) *http.Server {
	mux := http.NewServeMux()

	mux.HandleFunc("GET "+healthPath, func(w http.ResponseWriter, r *http.Request) {
		writePlain(w, http.StatusOK, "ok")
	})

	mux.HandleFunc("GET "+readyPath, func(w http.ResponseWriter, r *http.Request) {
		if ready != nil && ready.Load() {
			writePlain(w, http.StatusOK, "ready")
			return
		}
		writePlain(w, http.StatusServiceUnavailable, "not ready")
	})

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: healthReadHeaderTimeout,
	}
}

func writePlain(w http.ResponseWriter, status int, body string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body+"\n")
}

// HealthCheck is the client side of §10.2: it performs GET /readyz against
// the health listener and returns nil only for a 200.
//
// This is what `proxy -healthcheck` runs, which is what the container's
// HEALTHCHECK runs (§13): the distroless image has neither a shell nor curl,
// and the root filesystem is read-only, so the binary probes itself. It never
// reads the configuration file — the address comes from the flag.
//
// Readiness rather than liveness is the right probe for an orchestrator: it
// is false while the main listener is still closed and false again as soon as
// the drain starts.
func HealthCheck(addr string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultHealthCheckTimeout
	}

	target, err := healthURL(addr)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}

	// A dedicated client with no keep-alives: this process makes exactly one
	// request and exits, and a pooled connection would outlive it.
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: %s returned %d", target, resp.StatusCode)
	}
	return nil
}

// healthURL turns a listen address into a probe URL. A bare ":8081" — the
// form the configuration uses — is probed on the loopback interface, which is
// where the healthcheck process runs.
func healthURL(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	addr = strings.TrimPrefix(addr, "http://")
	if addr == "" {
		return "", fmt.Errorf("healthcheck: empty address")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("healthcheck: bad address %q: %w", addr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + readyPath, nil
}
