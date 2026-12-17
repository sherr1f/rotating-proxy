package server

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/local/go-proxy/internal/config"
)

func testServerConfig(grace time.Duration) config.ServerConfig {
	return config.ServerConfig{
		Listen:            "127.0.0.1:0",
		HealthListen:      "127.0.0.1:0",
		ReadHeaderTimeout: config.Duration(5 * time.Second),
		IdleTimeout:       config.Duration(30 * time.Second),
		ShutdownGrace:     config.Duration(grace),
		MaxHeaderBytes:    1 << 20,
	}
}

// startServer runs srv and returns a channel carrying Run's result. It waits
// for the listener to be open, so the caller can use Addr immediately.
func startServer(t *testing.T, srv *Server, ctx context.Context) <-chan error {
	t.Helper()
	runCh := make(chan error, 1)
	go func() { runCh <- srv.Run(ctx) }()

	select {
	case <-srv.Ready():
	case err := <-runCh:
		t.Fatalf("Run returned before listening: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the server never opened its listener")
	}
	if srv.Addr() == nil {
		t.Fatal("Addr is nil although the listener is open")
	}
	return runCh
}

func waitForRun(t *testing.T, runCh <-chan error, within time.Duration) {
	t.Helper()
	select {
	case err := <-runCh:
		if err != nil {
			t.Fatalf("Run returned %v, want nil on a clean shutdown", err)
		}
	case <-time.After(within):
		t.Fatalf("Run did not return within %s", within)
	}
}

// ------------------------------------------------------------------ T-SRV-11

func TestServer_GracefulShutdown(t *testing.T) {
	t.Run("an in-flight request completes and new connections are refused", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			_, _ = io.WriteString(w, "finished")
		})

		srv := New(testServerConfig(5*time.Second), handler, discardLogger())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runCh := startServer(t, srv, ctx)
		addr := srv.Addr().String()

		type result struct {
			status int
			body   string
			err    error
		}
		resCh := make(chan result, 1)
		go func() {
			client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
			resp, err := client.Get("http://" + addr + "/slow")
			if err != nil {
				resCh <- result{err: err}
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			resCh <- result{status: resp.StatusCode, body: string(body), err: err}
		}()

		<-started // the request is in flight
		cancel()  // SIGTERM equivalent
		close(release)

		res := <-resCh
		if res.err != nil {
			t.Fatalf("the in-flight request failed across shutdown: %v", res.err)
		}
		if res.status != http.StatusOK || res.body != "finished" {
			t.Fatalf("in-flight response = %d %q, want 200 \"finished\"", res.status, res.body)
		}

		waitForRun(t, runCh, 10*time.Second)

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			conn.Close()
			t.Fatal("the listener still accepts connections after shutdown")
		}
	})

	t.Run("a hijacked connection is closed by the tracker", func(t *testing.T) {
		// http.Server.Shutdown neither closes nor waits for hijacked
		// connections, so without the §10.4 tracking listener an open
		// WebSocket would keep the process alive forever.
		hijacked := make(chan struct{})
		copyDone := make(chan struct{})

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				close(hijacked)
				close(copyDone)
				return
			}
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = brw.Flush()
			close(hijacked)

			// Returns only when the connection is closed under us.
			_, _ = io.Copy(io.Discard, conn)
			close(copyDone)
		})

		srv := New(testServerConfig(5*time.Second), handler, discardLogger())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runCh := startServer(t, srv, ctx)

		conn, err := net.Dial("tcp", srv.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if _, err := io.WriteString(conn,
			"GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Fatalf("write upgrade request: %v", err)
		}
		br := bufio.NewReader(conn)
		status, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read status line: %v", err)
		}
		if !strings.Contains(status, "101") {
			t.Fatalf("status line = %q, want 101", status)
		}
		<-hijacked

		cancel()

		select {
		case <-copyDone:
		case <-time.After(10 * time.Second):
			t.Fatal("the hijacked connection was never closed at shutdown")
		}
		waitForRun(t, runCh, 10*time.Second)
	})

	t.Run("Run returns nil when nothing is in flight", func(t *testing.T) {
		srv := New(testServerConfig(time.Second),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), discardLogger())
		ctx, cancel := context.WithCancel(context.Background())
		runCh := startServer(t, srv, ctx)
		cancel()
		waitForRun(t, runCh, 10*time.Second)
	})

	t.Run("Addr is nil before the listener is open", func(t *testing.T) {
		srv := New(testServerConfig(time.Second), http.NotFoundHandler(), discardLogger())
		if srv.Addr() != nil {
			t.Fatalf("Addr = %v before Run, want nil", srv.Addr())
		}
	})

	t.Run("a listen failure is reported", func(t *testing.T) {
		cfg := testServerConfig(time.Second)
		cfg.Listen = "127.0.0.1:not-a-port"
		srv := New(cfg, http.NotFoundHandler(), discardLogger())
		if err := srv.Run(context.Background()); err == nil {
			t.Fatal("Run returned nil for an unusable listen address")
		}
	})

	t.Run("the server speaks HTTP/1.1 so that upgrades can hijack", func(t *testing.T) {
		var proto string
		srv := New(testServerConfig(time.Second),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				proto = r.Proto
			}), discardLogger())
		ctx, cancel := context.WithCancel(context.Background())
		runCh := startServer(t, srv, ctx)

		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get("http://" + srv.Addr().String() + "/")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		_ = resp.Body.Close()
		if proto != "HTTP/1.1" {
			t.Fatalf("inbound protocol = %q, want HTTP/1.1 (§7.5)", proto)
		}

		cancel()
		waitForRun(t, runCh, 10*time.Second)
	})
}

// ------------------------------------------------- Server.Ready (readiness)

// TestServer_ReadySignal covers the edge that drives /readyz: it must close
// exactly when net.Listen has succeeded, exactly once, and never at all when
// the listener could not be opened.
func TestServer_ReadySignal(t *testing.T) {
	t.Run("the channel is open before Run", func(t *testing.T) {
		srv := New(testServerConfig(time.Second), http.NotFoundHandler(), discardLogger())
		select {
		case <-srv.Ready():
			t.Fatal("Ready is closed although Run has not been called")
		default:
		}
		if srv.Addr() != nil {
			t.Fatal("Addr is set although nothing is listening")
		}
	})

	t.Run("it closes once the listener is open, with Addr already published", func(t *testing.T) {
		srv := New(testServerConfig(time.Second), http.NotFoundHandler(), discardLogger())
		ctx, cancel := context.WithCancel(context.Background())
		runCh := make(chan error, 1)
		go func() { runCh <- srv.Run(ctx) }()

		select {
		case <-srv.Ready():
		case err := <-runCh:
			t.Fatalf("Run returned before signalling readiness: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("Ready never closed")
		}
		if srv.Addr() == nil {
			t.Fatal("Addr is nil although Ready has closed")
		}
		// The listener really is accepting by now, with no poll in between.
		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial right after Ready closed: %v", err)
		}
		_ = conn.Close()

		cancel()
		waitForRun(t, runCh, 10*time.Second)

		// Still closed after the drain: it is an edge, not a state.
		select {
		case <-srv.Ready():
		default:
			t.Fatal("Ready reopened after shutdown")
		}
	})

	t.Run("a second Run does not close it twice", func(t *testing.T) {
		srv := New(testServerConfig(time.Second), http.NotFoundHandler(), discardLogger())
		ctx, cancel := context.WithCancel(context.Background())
		runCh := startServer(t, srv, ctx)
		cancel()
		waitForRun(t, runCh, 10*time.Second)

		// A double close would panic; the sync.Once is what prevents it.
		done := make(chan error, 1)
		go func() { done <- srv.Run(context.Background()) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the second Run neither returned nor panicked")
		}
	})

	t.Run("a bind failure never closes it and never hangs", func(t *testing.T) {
		taken, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer taken.Close()

		cfg := testServerConfig(time.Second)
		cfg.Listen = taken.Addr().String()
		srv := New(cfg, http.NotFoundHandler(), discardLogger())

		runCh := make(chan error, 1)
		go func() { runCh <- srv.Run(context.Background()) }()

		select {
		case err := <-runCh:
			if err == nil {
				t.Fatal("Run returned nil for a port that is already taken")
			}
			if !strings.Contains(err.Error(), cfg.Listen) {
				t.Fatalf("the error does not name the address: %v", err)
			}
		case <-srv.Ready():
			t.Fatal("Ready closed although the listener could not be opened")
		case <-time.After(10 * time.Second):
			t.Fatal("Run hung on a bind failure")
		}

		select {
		case <-srv.Ready():
			t.Fatal("Ready closed after a bind failure")
		default:
		}
	})
}
