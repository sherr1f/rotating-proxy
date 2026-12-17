package headers

import "net/textproto"

// exemptNames are the headers the policy engine never reads or writes, in any
// mode, at any stage (spec §5.3). Config may not name them in pass, remove,
// set or add; Compile rejects such a Spec.
//
// Three groups:
//
//   - transport/framing: stripped before the engine runs, or owned by
//     ReverseProxy/Transport. Connection and Upgrade are here (not in the
//     implicit-pass set) because ReverseProxy re-adds the pair just before
//     Rewrite for upgrade requests; being exempt they also survive the
//     allowlist mode filter, which is what keeps WebSockets working.
//   - forwarding: set explicitly by Rewrite after the engine runs, so a config
//     entry would be a silent no-op.
//   - owned by another subsystem: cookies (§7.4), the request id (§4.1), the
//     admission header, and the WebSocket handshake headers, which must reach
//     the peer verbatim for a 101 to succeed.
var exemptNames = canonicalSet(
	// Transport / framing.
	"Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive",
	"Upgrade", "TE", "Trailer", "Proxy-Authenticate", "Proxy-Authorization",
	"Proxy-Connection", "Expect", "Content-Encoding",
	// Forwarding.
	"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Via",
	// Owned by other subsystems.
	"Cookie", "Set-Cookie", "X-Request-Id", "X-Proxy-Auth",
	"Sec-WebSocket-Key", "Sec-WebSocket-Accept", "Sec-WebSocket-Version",
	"Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
)

// implicitPassRequest is P_req (spec §5.4): headers that survive allowlist mode
// without being listed in pass. Unlike the exempt set, config may remove, set
// or add them.
var implicitPassRequest = canonicalSet(
	"Content-Type", "Range", "If-Match", "If-None-Match", "If-Modified-Since",
	"If-Unmodified-Since", "If-Range",
)

// implicitPassResponse is P_resp (spec §5.4).
//
// Accept-Encoding is deliberately absent from both sets: with
// Transport.DisableCompression the proxy must not resurrect it implicitly.
var implicitPassResponse = canonicalSet(
	"Content-Type", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified",
	"Date", "Location", "Vary", "Cache-Control", "Expires", "Retry-After",
)

// canonicalSet builds a read-only lookup table keyed by canonical header name.
// It is called only during package initialisation; the resulting maps are never
// written to afterwards, which is what makes Apply safe for concurrent use.
func canonicalSet(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[textproto.CanonicalMIMEHeaderKey(n)] = struct{}{}
	}
	return m
}

// IsExempt reports whether the named header is exempt from the policy engine
// (spec §5.3). The argument is canonicalised defensively, so callers may pass
// any spelling.
func IsExempt(canonicalName string) bool {
	_, ok := exemptNames[textproto.CanonicalMIMEHeaderKey(canonicalName)]
	return ok
}

// IsImplicitPass reports whether the named header survives allowlist mode for
// the given direction without being listed in pass (spec §5.4). The set is
// direction-sensitive and disjoint from the exempt set. The argument is
// canonicalised defensively, so callers may pass any spelling.
func IsImplicitPass(dir Direction, canonicalName string) bool {
	name := textproto.CanonicalMIMEHeaderKey(canonicalName)
	_, ok := implicitPassFor(dir)[name]
	return ok
}

// implicitPassFor returns the implicit-pass table for dir. An unknown direction
// yields the request table; Compile rejects unknown directions up front, so
// this is unreachable in practice and exists only so no code path can panic.
func implicitPassFor(dir Direction) map[string]struct{} {
	if dir == Response {
		return implicitPassResponse
	}
	return implicitPassRequest
}
