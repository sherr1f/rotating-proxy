package proxy

import (
	"net"
	"net/http/httputil"
	"strings"

	"github.com/local/go-proxy/internal/headers"
	"github.com/local/go-proxy/internal/reqctx"
)

// rewrite is ReverseProxy.Rewrite. It runs on the handler goroutine, once per
// request, and may only mutate pr.Out (§3.4) — it cannot reject anything.
//
// What ReverseProxy has already done to pr.Out by the time this is called,
// verified against Go 1.25 reverseproxy.go:
//
//   - pr.Out is req.Clone(ctx), so its header map is a deep copy and its body
//     is the same reader (still wrapped by the BodyLimit middleware's
//     MaxBytesReader).
//   - removeHopByHopHeaders has run, so Connection, Upgrade, TE, Trailer,
//     Transfer-Encoding, Keep-Alive, the Proxy-* pair and everything named in
//     Connection are gone.
//   - Te: trailers and the Connection: Upgrade / Upgrade: <type> pair have been
//     re-added where the inbound request warranted them. Both are exempt in
//     the header engine, which is what keeps WebSockets working under an
//     allowlist policy (§5.3, §7.5).
//   - Forwarded and all three X-Forwarded-* headers have been DELETED from
//     pr.Out. This is why every read of client information below goes to
//     pr.In: pr.Out no longer has any.
//   - cleanQueryParams has run. A query containing ';', a '%' not followed by
//     two hex digits, or more than 10 000 parameters has been re-encoded with
//     keys sorted; any other query is byte-identical. This is accepted
//     behaviour and must not be undone — restoring In.URL.RawQuery would
//     reintroduce the semicolon-smuggling class Go closed in 1.17.
//
// The order below is normative (§4.3) and the reason is that each step is
// defined in terms of the previous one's output: the policy engine must see
// the header set the upstream would otherwise receive, including the cookie
// decision, and the forwarding headers are stamped last so no policy rule can
// forge them.
func (u *Upstream) rewrite(pr *httputil.ProxyRequest) {
	in, out := pr.In, pr.Out
	rc := reqctx.From(in.Context())

	// 1. Target. SetURL sets Scheme and Host, joins the paths through
	// joinURLPath (which preserves RawPath because the target has no path),
	// and sets Out.Host = "" so Request.write derives Host from URL.Host —
	// i.e. the upstream's own hostname, which is what TLS SNI and upstream
	// virtual-host routing need (§3.3). Out.Host must not be set to anything
	// else, and Out.URL.Path must not be post-processed.
	pr.SetURL(u.target)

	// 2. The Caddy-to-Go admission secret stops here, unconditionally
	// (§5.3, §9.3). It is exempt from the header engine, so the engine can
	// never remove it; if Rewrite does not delete it, any path that reaches
	// this method without Admission in front — a future embedding, the reload
	// path, a direct call — would forward the shared secret to the upstream
	// verbatim.
	out.Header.Del("X-Proxy-Auth")

	// 3. Request-side cookie policy. Owned by the cookies block, not by the
	// header engine: Cookie is exempt there (§5.8).
	if !u.cookies.ForwardRequestCookies {
		out.Header.Del("Cookie")
	}

	// 4. Header policy (§5.2), on the header set as it stands now.
	u.requestPolicy.Apply(out.Header, headers.Vars{
		RequestID:    rc.RequestID,
		ClientHost:   rc.ClientHost,
		ClientIP:     rc.ClientIP,
		ClientProto:  rc.ClientProto,
		UpstreamHost: u.target.Host,
	})

	// 5. Forwarding headers, set explicitly from the validated inbound values.
	//
	// pr.SetXForwarded() is deliberately NOT used. It would take
	// X-Forwarded-For from In.RemoteAddr alone (Caddy's address, not the
	// client's, because step 6 above dropped the inbound chain) and would
	// derive X-Forwarded-Proto from In.TLS, which is nil on the plaintext
	// Caddy to Go hop — stamping "http" on every HTTPS request and silently
	// breaking Secure-cookie and Location rewriting downstream.
	if ff := forwardedFor(in.Header.Values("X-Forwarded-For"), in.RemoteAddr); ff != "" {
		out.Header["X-Forwarded-For"] = []string{ff}
	} else {
		out.Header.Del("X-Forwarded-For")
	}
	out.Header.Set("X-Forwarded-Host", rc.ClientHost)
	out.Header.Set("X-Forwarded-Proto", rc.ClientProto)

	// 6. Body rewriting needs a decodable response. The transport has
	// DisableCompression, so whatever the client sent is forwarded verbatim
	// and the upstream may answer brotli, which has no stdlib decoder. Force
	// gzip (overwriting the client's value AND whatever the header policy
	// left) so ModifyResponse only ever sees identity or gzip. Done last, and
	// only for a rewrite-enabled upstream, so a disabled upstream's request is
	// byte-for-byte unchanged.
	if u.bodyRewriter != nil {
		out.Header.Set("Accept-Encoding", "gzip")
	}

	// Stamped last so the access log's upstream_duration_ms measures the
	// round trip and not the policy work (§10.3).
	rc.RoundTripStart.Store(nowNanos())
}

// forwardedFor builds the outbound X-Forwarded-For: the inbound chain folded
// into one comma-separated value with this hop's peer appended.
//
// This reproduces what SetXForwarded would have computed if Out still carried
// the inbound value. Folding multiple inbound header lines into a single value
// is intentional and matches RFC 9110 §5.3 list semantics; it also means an
// upstream parsing the header sees one well-formed list rather than a set of
// lines whose order the transport does not guarantee.
func forwardedFor(prior []string, remoteAddr string) string {
	var parts []string
	for _, v := range prior {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, v)
		}
	}
	// An unparseable RemoteAddr (a synthesised request, a Unix socket) simply
	// contributes nothing; the inbound chain is still worth forwarding.
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		parts = append(parts, host)
	}
	return strings.Join(parts, ", ")
}
