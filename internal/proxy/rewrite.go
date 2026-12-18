package proxy

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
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

	// The outbound host authority. target.Host for a plain upstream; the
	// dynamically resolved subdomain host for a whole-domain upstream (stamped
	// into reqctx by ServeHTTP before this runs). Empty only on a path that
	// never set it, in which case target.Host is the right fallback.
	upstreamHost := rc.UpstreamHost
	if upstreamHost == "" {
		upstreamHost = u.target.Host
	}

	// 1. Target. SetURL sets Scheme and Host, joins the paths through
	// joinURLPath (which preserves RawPath because the target has no path),
	// and sets Out.Host = "" so Request.write derives Host from URL.Host —
	// i.e. the upstream's own hostname, which is what TLS SNI and upstream
	// virtual-host routing need (§3.3). Out.Host must not be set to anything
	// else, and Out.URL.Path must not be post-processed.
	//
	// For a mapped subdomain host the target is copied and only its Host is
	// changed, so joinURLPath still sees an empty target Path and RawPath
	// survives byte-for-byte. For every other request SetURL is handed u.target
	// itself, so the path stays exactly as it was before this feature existed.
	if u.hosts != nil && upstreamHost != u.target.Host {
		tcopy := *u.target
		tcopy.Host = upstreamHost
		pr.SetURL(&tcopy)
	} else {
		pr.SetURL(u.target)
	}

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

	// 3b. CORS request side (subdomain upstreams only, BEFORE the header policy
	// so an explicit `set: Origin` rule still wins). A browser fetching a
	// sibling API subdomain sends Origin/Referer naming a *.localDomain host;
	// left as-is, the real API would reject the foreign origin. Rewriting them
	// to the matching upstream host makes the request look same-site to the
	// API. A null, foreign or unparsable value is left untouched.
	u.rewriteRequestOrigin(out.Header)

	// 4. Header policy (§5.2), on the header set as it stands now.
	u.requestPolicy.Apply(out.Header, headers.Vars{
		RequestID:    rc.RequestID,
		ClientHost:   rc.ClientHost,
		ClientIP:     rc.ClientIP,
		ClientProto:  rc.ClientProto,
		UpstreamHost: upstreamHost,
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

	// 6. Body rewriting needs a decodable response, and the transport has
	// DisableCompression so whatever Accept-Encoding we forward is what the
	// upstream keys on. We override it, but CLIENT-AWARELY: request gzip only
	// when the client itself would accept gzip, otherwise request identity.
	// This matters on every passthrough path (image, over-cap, decode
	// failure, non-200): there we relay the upstream body and its encoding
	// verbatim, so forcing gzip against a client that only offered identity or
	// br would hand it a body it cannot read. Requesting identity for such a
	// client keeps both the rewrite path (rewrite the identity body directly,
	// no gunzip) and every passthrough path correct. Done only for a
	// rewrite-enabled upstream, so a disabled upstream's request is unchanged.
	if u.bodyRewriter != nil {
		if clientAcceptsGzip(in.Header.Get("Accept-Encoding")) {
			out.Header.Set("Accept-Encoding", "gzip")
		} else {
			out.Header.Set("Accept-Encoding", "identity")
		}
	}

	// Stamped last so the access log's upstream_duration_ms measures the
	// round trip and not the policy work (§10.3).
	rc.RoundTripStart.Store(nowNanos())
}

// rewriteRequestOrigin bends a request's Origin and Referer, when they name a
// host this upstream's mapper recognises, onto the matching upstream host so a
// CORS-guarded API that echoes a SPECIFIC origin accepts the request. It runs
// only for a subdomain upstream; for a plain upstream it is a no-op.
//
//   - Origin is an origin (scheme://host, no path): the whole value is replaced
//     with "<target scheme>://<mapped upstream host>". "null" and any value
//     whose host the mapper does not recognise are left untouched.
//   - Referer keeps its path and query; only its host (and scheme) are swapped.
//
// A value that does not parse, or that carries no host, is left exactly as it
// arrived — the engine never fabricates one.
func (u *Upstream) rewriteRequestOrigin(h http.Header) {
	if u.hosts == nil {
		return
	}
	if origin := h.Get("Origin"); origin != "" && origin != "null" {
		if o, err := url.Parse(origin); err == nil && o.Host != "" {
			if mapped, ok := u.hosts.toUpstream(o.Hostname()); ok {
				o.Scheme = u.target.Scheme
				o.Host = withTargetPort(mapped, u.target)
				h.Set("Origin", o.String())
			}
		}
	}
	if referer := h.Get("Referer"); referer != "" {
		if r, err := url.Parse(referer); err == nil && r.Host != "" {
			if mapped, ok := u.hosts.toUpstream(r.Hostname()); ok {
				r.Scheme = u.target.Scheme
				r.Host = withTargetPort(mapped, u.target)
				h.Set("Referer", r.String())
			}
		}
	}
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

// clientAcceptsGzip reports whether the client's Accept-Encoding permits a
// gzip-encoded response (RFC 9110 §12.5.3). An absent or empty header means no
// preference, so any encoding — including gzip — is acceptable. A codings with
// q=0 is an explicit refusal; "*" is the wildcard for codings not named.
func clientAcceptsGzip(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return true
	}
	starSeen, starOK := false, false
	for _, part := range strings.Split(accept, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		name, q := tok, 1.0
		if i := strings.IndexByte(tok, ';'); i >= 0 {
			name = strings.TrimSpace(tok[:i])
			q = parseAcceptQ(tok[i+1:])
		}
		switch strings.ToLower(name) {
		case "gzip", "x-gzip":
			return q > 0
		case "*":
			starSeen, starOK = true, q > 0
		}
	}
	if starSeen {
		return starOK
	}
	// The client named specific codings and gzip was not among them
	// (identity, br-only, deflate-only, …): do not send gzip.
	return false
}

// parseAcceptQ extracts the q-value from an Accept-Encoding element's
// parameters, defaulting to 1.0 when absent or unparsable.
func parseAcceptQ(params string) float64 {
	for _, p := range strings.Split(params, ";") {
		p = strings.TrimSpace(p)
		if v, ok := strings.CutPrefix(p, "q="); ok {
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return f
			}
		}
	}
	return 1.0
}
