// Package server owns everything between the listener and the router: the
// middleware chain (spec §4.1), the inbound http.Server with its graceful
// shutdown machinery (§10.4), and the separate health listener (§10.2).
//
// The chain is assembled by [Chain] and is deliberately ordered; see the
// comment on Chain for the normative order and the reasoning behind it.
package server

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/local/go-proxy/internal/proxy"
	"github.com/local/go-proxy/internal/reqctx"
)

// Middleware decorates a handler. A middleware may reject a request by
// writing a response and returning without calling the next handler.
type Middleware func(http.Handler) http.Handler

// Chain wraps h in mw, with mw[0] as the OUTERMOST layer: the first
// middleware in the slice sees the request first and the response last.
//
// The production order (cmd/proxy) is:
//
//	Recover → RequestID → AccessLog → Admission → UpgradeGuard → BodyLimit → Router
//
// Why this order, layer by layer:
//
//   - Recover is outermost so that a panic anywhere — including inside
//     another middleware — still produces a response (§3.4).
//   - RequestID is next so that every later layer, every log line and every
//     error body carries the same ID, and so that the AccessLog recorder can
//     be built around an Info that already exists. A chain with AccessLog
//     outside RequestID cannot work: RequestID publishes the Info by deriving
//     a NEW *http.Request, which an outer layer never sees, so the access log
//     would find an empty Info on the request it is holding.
//   - Admission is above the router so that an unauthenticated caller gets
//     403 before any routing happens and cannot use the 421/200 split to
//     enumerate the configured local domains (§3.2).
//   - UpgradeGuard rejects non-websocket upgrades before the body limiter
//     installs anything, because such a request is never forwarded.
//   - BodyLimit is innermost so that its 413 is counted by the access log and
//     carries the request ID. It is independent of its position in the chain
//     because it hands [http.MaxBytesReader] the RAW ResponseWriter, found by
//     unwrapping whatever wrappers sit above it (see rawResponseWriter).
//
// A nil middleware in mw is skipped, so an optional layer can be passed
// unconditionally.
func Chain(h http.Handler, mw ...Middleware) http.Handler {
	for i := len(mw) - 1; i >= 0; i-- {
		if mw[i] == nil {
			continue
		}
		h = mw[i](h)
	}
	return h
}

// ---------------------------------------------------------------- recorder --

// responseRecorder is the §10.1 ResponseWriter wrapper. One type serves all
// three wrapping layers of the chain (Recover, RequestID and AccessLog), each
// using the parts it needs, because the bookkeeping is identical and a single
// implementation means a single place where the net/http subtleties below are
// handled:
//
//   - Header returns the UNDERLYING map, never a copy, so that trailer writes
//     made after the body still land on the real response (§7.8).
//   - A 1xx interim status (100–199 except 101) is forwarded without being
//     recorded and without touching any field of the recorder. That is both
//     what §7.7 requires and what makes the recorder race-free: the
//     Got1xxResponse hook runs on the transport's read goroutine while the
//     handler goroutine is parked inside RoundTrip.
//   - A Write with no prior WriteHeader latches 200, mirroring net/http.
//   - Unwrap is what http.NewResponseController walks, so hijacking (§7.5),
//     flushing (§7.4) and the read/write deadline setters all keep working
//     through the wrapper. Without it a WebSocket upgrade fails with
//     ErrNotSupported and SSE buffers to completion.
//
// Hijack is implemented as well as Unwrap, which §10.1 does not require: it
// is the only place that can observe a successful hijack, and the access log
// needs that fact (§10.3 hijacked). It delegates through a ResponseController
// so an underlying writer that cannot hijack still reports ErrNotSupported
// rather than a wrapper that lies about its capabilities.
type responseRecorder struct {
	rw http.ResponseWriter

	// requestID, when non-empty, is written to the response header map at the
	// moment the final status is written. Doing it there rather than up front
	// is what guarantees exactly one X-Request-Id on the response (§4.1):
	// ReverseProxy copies the upstream header map with Header.Add, so an
	// upstream that echoes the ID would otherwise produce two values.
	requestID string

	// info is the shared per-request record, or nil for a layer that does not
	// need one. Only the atomic fields are touched through it.
	info *reqctx.Info

	status      int
	bytes       int64
	wroteHeader bool
	hijacked    bool
}

// Compile-time proof that the wrapper keeps the capabilities net/http and
// httputil.ReverseProxy discover by type assertion.
var (
	_ http.ResponseWriter                       = (*responseRecorder)(nil)
	_ http.Flusher                              = (*responseRecorder)(nil)
	_ http.Hijacker                             = (*responseRecorder)(nil)
	_ io.ReaderFrom                             = (*responseRecorder)(nil)
	_ interface{ Unwrap() http.ResponseWriter } = (*responseRecorder)(nil)
)

func (r *responseRecorder) Header() http.Header { return r.rw.Header() }

func (r *responseRecorder) WriteHeader(code int) {
	// Interim response: forward it and record nothing (§7.7).
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		r.rw.WriteHeader(code)
		return
	}
	if r.wroteHeader {
		// Swallow the duplicate rather than letting net/http log a
		// "superfluous WriteHeader call" for it; the first status stands.
		return
	}
	r.wroteHeader = true
	r.status = code
	r.stampRequestID()
	r.rw.WriteHeader(code)
}

func (r *responseRecorder) Write(p []byte) (int, error) {
	r.implicitOK()
	n, err := r.rw.Write(p)
	r.bytes += int64(n)
	return n, err
}

// ReadFrom keeps the sendfile / io.Copy fast path reachable through the
// wrapper: io.Copy only uses it when the destination implements
// io.ReaderFrom, and the byte count has to be recorded either way.
func (r *responseRecorder) ReadFrom(src io.Reader) (int64, error) {
	r.implicitOK()
	n, err := io.Copy(r.rw, src)
	r.bytes += n
	return n, err
}

// Flush mirrors net/http, which treats a flush before any WriteHeader as an
// implicit 200, and delegates through a ResponseController so that a wrapper
// further down that only has FlushError is still used.
func (r *responseRecorder) Flush() {
	r.implicitOK()
	_ = http.NewResponseController(r.rw).Flush()
}

func (r *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(r.rw).Hijack()
	if err != nil {
		return nil, nil, err
	}
	r.hijacked = true
	if r.info != nil {
		r.info.Hijacked.Store(true)
	}
	return conn, brw, nil
}

func (r *responseRecorder) Unwrap() http.ResponseWriter { return r.rw }

func (r *responseRecorder) implicitOK() {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true
	r.status = http.StatusOK
	r.stampRequestID()
}

func (r *responseRecorder) stampRequestID() {
	if r.requestID != "" {
		r.rw.Header().Set("X-Request-Id", r.requestID)
	}
}

// rawResponseWriter walks the Unwrap chain down to the writer net/http itself
// handed to the outermost handler.
//
// http.MaxBytesReader needs that value and nothing else: on overflow it type
// asserts its ResponseWriter against the unexported requestTooLarger
// interface, which only net/http's own *response implements, and does NOT
// unwrap. Handing it a wrapper silently loses the Connection: close that must
// accompany a 413 (§3.4, §4.4).
//
// The loop is bounded because a pathological writer could Unwrap to itself.
func rawResponseWriter(w http.ResponseWriter) http.ResponseWriter {
	for i := 0; i < 16; i++ {
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return w
		}
		inner := u.Unwrap()
		if inner == nil {
			return w
		}
		w = inner
	}
	return w
}

// --------------------------------------------------------------- Recover --

// Recover turns a panic in any inner layer into a 500 internal JSON error.
//
// http.ErrAbortHandler is re-panicked rather than recovered: net/http uses it
// deliberately to abort a response without logging, and ReverseProxy panics
// with it when a half-streamed body cannot be finished (§7.6). Swallowing it
// would leave a truncated response on a connection the server believes is
// still usable.
//
// Recover is the outermost layer, so it runs before RequestID has published a
// reqctx.Info and cannot read the request ID from the context — the Info
// lives on a derived *http.Request that this layer never sees. It reads the
// ID back from the response header map instead, which RequestID populates
// eagerly for exactly this reason.
func Recover(log *slog.Logger) Middleware {
	log = orDiscard(log)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := &responseRecorder{rw: w}
			defer func() {
				v := recover()
				if v == nil {
					return
				}
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}

				requestID := rec.Header().Get("X-Request-Id")
				log.ErrorContext(r.Context(), "panic recovered",
					slog.String("request_id", requestID),
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Any("panic", v),
					slog.String("stack", string(debug.Stack())),
				)

				// Nothing can be said to a client whose response is already
				// on the wire or whose connection has been taken over.
				if rec.wroteHeader || rec.hijacked {
					return
				}
				proxy.WriteJSONError(rec, http.StatusInternalServerError, proxy.CodeInternal, requestID)
			}()
			next.ServeHTTP(rec, r)
		})
	}
}

// ------------------------------------------------------------- RequestID --

// maxRequestIDLen caps a reused inbound ID. 128 is far more than any sane
// generator emits and keeps an attacker from using the header as a log
// amplification channel.
const maxRequestIDLen = 128

// RequestID normalises the request ID and publishes the per-request
// reqctx.Info that every later layer shares (§4.1, §11.3).
//
// An inbound X-Request-Id is reused only if it matches
// ^[A-Za-z0-9._-]{1,128}$ — anything else (including a header with several
// values) is replaced by 16 crypto/rand bytes, hex encoded. The ID is Set,
// never added, on the request, and is guaranteed to appear exactly once on
// the response: eagerly on the header map so that an error written by an
// outer layer carries it, and again when the final status is written so that
// an upstream's own echoed value cannot turn it into a duplicate.
func RequestID() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := reusableRequestID(r.Header.Values("X-Request-Id"))
			if id == "" {
				id = newRequestID()
			}
			r.Header.Set("X-Request-Id", id)
			w.Header().Set("X-Request-Id", id)

			info := &reqctx.Info{
				RequestID:   id,
				ClientHost:  clientHost(r),
				ClientIP:    clientIP(r),
				ClientProto: clientProto(r),
				Start:       time.Now(),
			}
			r = r.WithContext(reqctx.With(r.Context(), info))

			next.ServeHTTP(&responseRecorder{rw: w, requestID: id, info: info}, r)
		})
	}
}

// reusableRequestID returns the single inbound value if it is a safe token,
// else "".
func reusableRequestID(values []string) string {
	if len(values) != 1 {
		return ""
	}
	v := values[0]
	if len(v) == 0 || len(v) > maxRequestIDLen {
		return ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return ""
		}
	}
	return v
}

// newRequestID returns 16 random bytes, hex encoded. crypto/rand.Read is
// documented never to fail since Go 1.24; the fallback exists so that a
// future failure degrades to a timestamp rather than an empty ID.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "t" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

// clientHost is the §3.2 routing key, or "" when the request carries nothing
// usable. Leaving it empty lets proxy.Router fill it in with the key it
// actually matched.
func clientHost(r *http.Request) string {
	if key, ok := proxy.RoutingKey(r); ok {
		return key
	}
	return ""
}

// clientProto mirrors internal/proxy: the Caddy→Go hop is always plaintext so
// r.TLS says nothing, and anything that is not a literal "http" is treated as
// https, because under-reporting the scheme is what drops Secure cookies and
// downgrades a rewritten Location.
func clientProto(r *http.Request) string {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "http") {
		return "http"
	}
	return "https"
}

// clientIP is the first X-Forwarded-For element that parses as an IP, else
// the address part of RemoteAddr (§5.7).
func clientIP(r *http.Request) string {
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if ip, err := netip.ParseAddr(part); err == nil {
				return ip.String()
			}
			return remoteIP(r.RemoteAddr)
		}
	}
	return remoteIP(r.RemoteAddr)
}

func remoteIP(remoteAddr string) string {
	if remoteAddr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// ------------------------------------------------------------- AccessLog --

// AccessLog emits exactly one structured line per request (§10.3) and
// installs the §10.1 recorder that captures the status and the byte count.
//
// No header value is ever logged here. Redaction is therefore not a matter of
// trusting this function: the only way a header value reaches the output is
// through some other call site, where the handler built by logging.New masks
// the configured names a second time.
func AccessLog(log *slog.Logger) Middleware {
	log = orDiscard(log)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := reqctx.From(r.Context())
			start := rc.Start
			if start.IsZero() {
				start = time.Now()
			}
			rec := &responseRecorder{rw: w, info: rc}

			defer func() {
				attrs := []slog.Attr{
					slog.String("request_id", rc.RequestID),
					slog.String("client_host", rc.ClientHost),
					slog.String("client_ip", rc.ClientIP),
					slog.String("upstream", rc.Upstream),
					slog.String("upstream_host", rc.UpstreamHost),
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Int("status", rec.status),
					slog.Float64("duration_ms", msSince(start)),
					slog.Int64("bytes_out", rec.bytes),
					slog.String("error", rc.ErrorCode),
					slog.Bool("hijacked", rc.Hijacked.Load()),
					slog.Bool("body_limit_exceeded", rc.BodyLimitExceeded.Load()),
				}
				if ms, ok := upstreamDurationMS(rc); ok {
					attrs = append(attrs, slog.Float64("upstream_duration_ms", ms))
				}
				log.LogAttrs(r.Context(), slog.LevelInfo, "access", attrs...)
			}()

			next.ServeHTTP(rec, r)
		})
	}
}

// upstreamDurationMS is the time from the start of RoundTrip to the arrival
// of the response header (§10.3). It is absent when the request never reached
// an upstream or never got a header back.
func upstreamDurationMS(rc *reqctx.Info) (float64, bool) {
	startNS := rc.RoundTripStart.Load()
	firstNS := rc.FirstByte.Load()
	if startNS <= 0 || firstNS < startNS {
		return 0, false
	}
	return float64(firstNS-startNS) / float64(time.Millisecond), true
}

func msSince(start time.Time) float64 {
	return float64(time.Since(start)) / float64(time.Millisecond)
}

// ------------------------------------------------------------- Admission --

// Admission enforces the Caddy→Go shared secret (§3.2). A request whose
// X-Proxy-Auth does not match is answered 403 unauthorized and never reaches
// the router, so the 421/200 split cannot be used to enumerate local domains.
//
// The comparison is crypto/subtle.ConstantTimeCompare against a candidate
// that is always the length of the secret: a header of the wrong length is
// replaced by a fixed zero dummy so that the compare does the same work in
// every case. The length of the inbound header is observable regardless —
// it is the attacker's own input — but the secret's content never is.
//
// On success the header is deleted, because it is exempt from the header
// engine (§5.3) and would otherwise be forwarded upstream verbatim (§9.3).
func Admission(secret []byte) Middleware {
	// Both copies are made once, at construction, and never mutated.
	want := make([]byte, len(secret))
	copy(want, secret)
	dummy := make([]byte, len(secret))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !admitted(want, dummy, r.Header.Get("X-Proxy-Auth")) {
				rc := reqctx.From(r.Context())
				rc.ErrorCode = string(proxy.CodeUnauthorized)
				proxy.WriteJSONError(w, http.StatusForbidden, proxy.CodeUnauthorized, rc.RequestID)
				return
			}
			r.Header.Del("X-Proxy-Auth")
			next.ServeHTTP(w, r)
		})
	}
}

func admitted(want, dummy []byte, got string) bool {
	// An unconfigured secret admits nothing. ConstantTimeCompare reports two
	// empty slices as equal, which would turn a misconfiguration into an open
	// proxy; config validation already rejects it, this is the second line.
	if len(want) == 0 {
		return false
	}
	candidate := []byte(got)
	if len(candidate) != len(want) {
		candidate = dummy
	}
	return subtle.ConstantTimeCompare(want, candidate) == 1
}

// ---------------------------------------------------------- UpgradeGuard --

// UpgradeGuard rejects every protocol upgrade except websocket with 501
// upgrade_unsupported (§4.1, §7.5).
//
// Only websocket is supported end to end: ReverseProxy pins an upgrade
// request to HTTP/1.1 and copies bytes after the 101, and the inbound
// listener is HTTP/1.1 only because an HTTP/2 ResponseWriter cannot be
// hijacked. Anything else — h2c, TLS, a comma-separated list, several Upgrade
// lines — is refused rather than forwarded and left to fail obscurely.
func UpgradeGuard() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			values := r.Header.Values("Upgrade")
			if len(values) > 0 && !isWebSocketUpgrade(values) {
				rc := reqctx.From(r.Context())
				rc.ErrorCode = string(proxy.CodeUpgradeUnsupported)
				proxy.WriteJSONError(w, http.StatusNotImplemented, proxy.CodeUpgradeUnsupported, rc.RequestID)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isWebSocketUpgrade(values []string) bool {
	if len(values) != 1 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(values[0]), "websocket")
}

// ------------------------------------------------------------- BodyLimit --

// BodyLimit bounds the inbound request body (§4.4). A max of zero or less
// disables it.
//
// Two mechanisms, because only the first is deterministic:
//
//   - A declared Content-Length over the limit is answered 413 immediately,
//     with the body unread and Connection: close, before the handler runs.
//   - Everything else (chunked, or a lying Content-Length) is wrapped in
//     http.MaxBytesReader, whose error surfaces wherever the body is read —
//     inside the transport's write loop for a proxied request, which
//     ReverseProxy turns into a 413 through ErrorHandler (§4.4). The wrapper
//     around it records the fact in reqctx, from whatever goroutine does that
//     read, so the access log can report body_limit_exceeded even in the case
//     where the upstream answered before draining and the client sees the
//     upstream's own status.
//
// MaxBytesReader is handed the RAW ResponseWriter, not the one this layer was
// given, so the position of BodyLimit in the chain is irrelevant: see
// rawResponseWriter.
func BodyLimit(max int64) Middleware {
	return func(next http.Handler) http.Handler {
		if max <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := reqctx.From(r.Context())

			if r.ContentLength > max {
				rc.BodyLimitExceeded.Store(true)
				rc.ErrorCode = string(proxy.CodeBodyTooLarge)
				// The body is never drained, so the connection cannot be
				// reused; say so explicitly, as net/http would have done had
				// MaxBytesReader been the one to reject this.
				w.Header().Set("Connection", "close")
				proxy.WriteJSONError(w, http.StatusRequestEntityTooLarge, proxy.CodeBodyTooLarge, rc.RequestID)
				return
			}

			if r.Body != nil && r.Body != http.NoBody {
				r.Body = &limitWatcher{
					body: http.MaxBytesReader(rawResponseWriter(w), r.Body, max),
					info: rc,
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// limitWatcher notes that the limit was hit. The Read may happen on the
// transport's write goroutine, which is why the flag it sets is an atomic.
type limitWatcher struct {
	body io.ReadCloser
	info *reqctx.Info
}

func (l *limitWatcher) Read(p []byte) (int, error) {
	n, err := l.body.Read(p)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			l.info.BodyLimitExceeded.Store(true)
		}
	}
	return n, err
}

func (l *limitWatcher) Close() error { return l.body.Close() }

// ----------------------------------------------------------------- misc --

func orDiscard(log *slog.Logger) *slog.Logger {
	if log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return log
}
