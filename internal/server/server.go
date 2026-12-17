package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/local/go-proxy/internal/config"
)

// defaultShutdownGrace is used only when the configuration carries no
// positive grace. Validation rejects that, so this is a floor, not a policy.
const defaultShutdownGrace = 30 * time.Second

// Server is the inbound listener: an http.Server, the listener it serves, and
// the connection tracker that makes §10.4's shutdown sequence complete.
//
// It is constructed by [New] and driven entirely by [Run]; nothing about it
// is mutable from outside the package.
type Server struct {
	cfg  config.ServerConfig
	log  *slog.Logger
	http *http.Server

	tracker *connTracker

	// addr is published once the listener is open so that a caller (and the
	// tests) can discover the port chosen for ":0". It is the readiness
	// signal of §10.2: non-nil means net.Listen has succeeded.
	addr atomic.Pointer[net.Addr]

	// listening is closed exactly once, immediately after addr is published
	// and before Serve is entered. It is the readiness edge of §10.2: a
	// caller waits on it instead of polling Addr. readyOnce guards the close
	// so that a second Run — or a Run that is retried after a failure —
	// cannot panic on a double close.
	listening chan struct{}
	readyOnce sync.Once
}

// New builds the inbound server around handler.
//
// ReadTimeout and WriteTimeout are taken from the configuration and are
// deliberately NOT given a non-zero default: both are deadlines on the whole
// request and the whole response, so a non-zero value truncates a streamed
// download, an SSE stream or a WebSocket at that instant. The slowloris
// defence is ReadHeaderTimeout, which validation does require (§8.2).
//
// The listener is HTTP/1.1 only. An HTTP/2 ResponseWriter cannot be hijacked,
// and hijacking the inbound connection is how ReverseProxy completes a
// WebSocket upgrade (§7.5). Caddy speaks HTTP/1.1 to this hop.
func New(cfg config.ServerConfig, handler http.Handler, log *slog.Logger) *Server {
	log = orDiscard(log)

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)

	s := &Server{
		cfg:       cfg,
		log:       log,
		tracker:   newConnTracker(),
		listening: make(chan struct{}),
	}

	s.http = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout.D(),
		ReadTimeout:       cfg.ReadTimeout.D(),
		WriteTimeout:      cfg.WriteTimeout.D(),
		IdleTimeout:       cfg.IdleTimeout.D(),
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		Protocols:         protocols,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelError),
		ConnState:         s.tracker.onConnState,
	}
	return s
}

// Ready is closed once the main listener is open, and never before. It is a
// one-shot edge, not a state: after it closes it stays closed for the rest of
// the process, including while the server drains.
//
// It exists because readiness belongs to the health server (§10.2) while the
// fact being reported — net.Listen succeeded — is known only here, and the
// two have no other connection. A caller selects on it together with its own
// context, so a Run that fails before listening (a port already in use)
// leaves the channel open forever and is reported through Run's error
// instead; nothing waits on a signal that can no longer arrive.
//
// Addr is guaranteed to be non-nil once this channel is closed.
func (s *Server) Ready() <-chan struct{} { return s.listening }

// Addr is the address the server is listening on, or nil before Run has
// opened the listener. With ":0" in the configuration this is how the caller
// learns the real port.
func (s *Server) Addr() net.Addr {
	if a := s.addr.Load(); a != nil {
		return *a
	}
	return nil
}

// Run opens the listener and serves until ctx is done, then performs the
// §10.4 shutdown sequence. It returns nil on a clean shutdown.
//
// net.Listen is called explicitly rather than through ListenAndServe so that
// the bound address is observable before the first request and so that the
// listener can be wrapped by the connection tracker.
//
// Shutdown order and why:
//
//  1. http.Server.Shutdown stops accepting, closes idle connections and waits
//     for the active HTTP/1.1 requests, bounded by shutdown_grace.
//  2. It explicitly "does not attempt to close nor wait for hijacked
//     connections such as WebSockets", so whatever the tracker still holds as
//     hijacked is closed afterwards. ReverseProxy's upgrade copier then sees
//     its client side fail and closes the backend connection.
//  3. If the grace expired with requests still running, Close drops the rest;
//     leaving them would hang the process forever.
func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("server: listen on %q: %w", s.cfg.Listen, err)
	}

	addr := ln.Addr()
	s.addr.Store(&addr)
	s.readyOnce.Do(func() { close(s.listening) })
	s.log.InfoContext(ctx, "proxy listening", slog.String("addr", addr.String()))

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- s.http.Serve(&trackingListener{Listener: ln, tracker: s.tracker})
	}()

	select {
	case err := <-serveErr:
		// Serve returned on its own: a listener failure, never a shutdown.
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("server: serve: %w", err)
	case <-ctx.Done():
	}

	grace := s.cfg.ShutdownGrace.D()
	if grace <= 0 {
		grace = defaultShutdownGrace
	}
	s.log.InfoContext(ctx, "shutting down", slog.Duration("grace", grace))

	// context.WithoutCancel is not enough here: the shutdown needs its own
	// budget, and ctx is already done.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()

	shutdownErr := s.http.Shutdown(shutdownCtx)

	closed := s.tracker.closeHijacked()
	if closed > 0 {
		s.log.InfoContext(ctx, "closed hijacked connections", slog.Int("count", closed))
	}

	if shutdownErr != nil {
		s.log.WarnContext(ctx, "graceful shutdown did not finish within the grace period",
			slog.String("error", shutdownErr.Error()))
		_ = s.http.Close()
	}

	// Serve always returns once Shutdown or Close has run.
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server: serve: %w", err)
	}
	if shutdownErr != nil {
		return fmt.Errorf("server: shutdown: %w", shutdownErr)
	}
	return nil
}

// ------------------------------------------------------- connection tracking

// connTracker records every accepted connection so that the ones hijacked for
// a WebSocket — which http.Server.Shutdown neither closes nor waits for — can
// be closed at the end of the shutdown sequence (§10.4).
type connTracker struct {
	mu    sync.Mutex
	conns map[net.Conn]bool // value: hijacked
}

func newConnTracker() *connTracker {
	return &connTracker{conns: make(map[net.Conn]bool)}
}

func (t *connTracker) add(c net.Conn) {
	t.mu.Lock()
	t.conns[c] = false
	t.mu.Unlock()
}

func (t *connTracker) remove(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

// onConnState is http.Server.ConnState. StateHijacked is terminal — net/http
// never reports StateClosed for a hijacked connection and never closes it —
// which is exactly why the connection has to be remembered here.
func (t *connTracker) onConnState(c net.Conn, state http.ConnState) {
	if state != http.StateHijacked {
		return
	}
	t.mu.Lock()
	if _, tracked := t.conns[c]; tracked {
		t.conns[c] = true
	}
	t.mu.Unlock()
}

// closeHijacked closes every connection still held that was hijacked, and
// reports how many were closed.
func (t *connTracker) closeHijacked() int {
	t.mu.Lock()
	victims := make([]net.Conn, 0, len(t.conns))
	for c, hijacked := range t.conns {
		if hijacked {
			victims = append(victims, c)
		}
	}
	t.mu.Unlock()

	for _, c := range victims {
		_ = c.Close()
	}
	return len(victims)
}

// trackingListener hands out connections that register and deregister
// themselves with the tracker.
type trackingListener struct {
	net.Listener
	tracker *connTracker
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: c, tracker: l.tracker}
	l.tracker.add(tc)
	return tc, nil
}

// trackedConn deregisters on Close, whoever closes it: net/http for an
// ordinary request, ReverseProxy's upgrade copier for a WebSocket, or
// closeHijacked at shutdown. sync.Once keeps a double close from being a
// double delete and keeps Close idempotent for the tracker's purposes.
type trackedConn struct {
	net.Conn
	tracker *connTracker
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.tracker.remove(c) })
	return c.Conn.Close()
}
