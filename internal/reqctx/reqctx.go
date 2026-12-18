// Package reqctx carries the per-request facts that the middleware chain, the
// proxy callbacks and the access log all need to agree on (spec §11.1, §11.3).
//
// Exactly one [Info] exists per inbound request. It is created by the
// RequestID middleware, attached to the request context with [With], and read
// back anywhere downstream with [From].
package reqctx

import (
	"context"
	"sync/atomic"
	"time"
)

// Info is the per-request record. It is created once per inbound request and
// shared between goroutines, so it must ALWAYS be handled as a *Info and must
// never be copied by value — copying would duplicate the atomics and silently
// split the state the writers and readers are meant to share. The embedded
// [atomic.Int64] and [atomic.Bool] values contain a noCopy marker, so go vet's
// copylocks analyser reports any accidental copy; do not try to work around
// that diagnostic.
//
// Field-by-field concurrency rules (spec §11.3):
//
//   - RequestID, ClientHost, ClientIP, ClientProto and Start are written once
//     at construction, before the Info is published through [With]. Publishing
//     establishes the happens-before edge, so every later reader may read them
//     without synchronisation.
//   - Upstream is written by the router on the handler goroutine before the
//     request is forwarded, and read by the access log after the handler
//     returns. UpstreamHost is written by proxy.Upstream the same way — on the
//     handler goroutine before forwarding — and read by Rewrite, ModifyResponse
//     and the access log.
//   - ErrorCode is written only by the proxy's ErrorHandler, on the handler
//     goroutine, and read by the access log after the handler returns.
//   - RoundTripStart, FirstByte, BodyLimitExceeded and Hijacked are written
//     from other goroutines (Got1xxResponse runs on the transport's read
//     goroutine, the body limiter on whichever goroutine reads the body), so
//     they are atomics and must only ever be touched through their methods.
type Info struct {
	// RequestID is the value of the X-Request-Id header echoed to the client.
	RequestID string
	// ClientHost is the normalised routing key (host, no port, lowercased).
	ClientHost string
	// ClientIP is the originating client address, without a port.
	ClientIP string
	// ClientProto is the scheme the client used to reach the edge: http or https.
	ClientProto string

	// Upstream is the configured upstream name, set by the Router.
	Upstream string

	// UpstreamHost is the outbound host authority the request is dialled to
	// (host, with the target's port when it has one). For a plain upstream it is
	// the static target host; for a whole-domain subdomain upstream it is the
	// dynamically resolved subdomain host. It is written once by
	// proxy.Upstream.ServeHTTP on the handler goroutine, before the request is
	// forwarded, and read by Rewrite, ModifyResponse and the access log — the
	// same single-writer-then-publish discipline as Upstream above.
	UpstreamHost string

	// Start is when the request entered the server.
	Start time.Time

	// RoundTripStart and FirstByte are unix nanosecond timestamps, set by the
	// proxy and read by the access log. Zero means "never happened".
	RoundTripStart atomic.Int64
	FirstByte      atomic.Int64

	// ErrorCode is the closed-set proxy error code (spec §11.2), set by the
	// proxy's ErrorHandler and read by the access log. Empty means no error.
	ErrorCode string

	// BodyLimitExceeded records that the request body hit the configured
	// limit. Hijacked records that the connection was taken over for a
	// WebSocket upgrade, after which the response writer's status and byte
	// counts are meaningless.
	BodyLimitExceeded atomic.Bool
	Hijacked          atomic.Bool
}

// ctxKey is unexported so no other package can collide with this key or
// overwrite the Info behind our back.
type ctxKey struct{}

// With returns a copy of ctx carrying i.
//
// i is stored by pointer and is never copied. Passing a nil i is permitted and
// is indistinguishable from not calling With at all: [From] will still return
// a usable non-nil *Info.
func With(ctx context.Context, i *Info) context.Context {
	return context.WithValue(ctx, ctxKey{}, i)
}

// From returns the [Info] carried by ctx.
//
// It never returns nil and never panics, so callers on the hot path can write
// reqctx.From(ctx).RequestID without a guard. If ctx carries no Info — a bare
// context in a test, or a request that never passed through the middleware
// chain — From returns a freshly allocated zero Info. That fallback is a
// distinct value per call rather than a shared package-level one, because a
// shared instance would turn two unrelated callers' writes into a data race.
// Writes to the fallback are therefore discarded, which is the intended
// behaviour: an Info that was never published has no reader.
func From(ctx context.Context) *Info {
	if ctx != nil {
		if i, ok := ctx.Value(ctxKey{}).(*Info); ok && i != nil {
			return i
		}
	}
	return &Info{}
}
