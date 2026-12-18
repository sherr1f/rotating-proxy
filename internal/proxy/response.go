package proxy

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/local/go-proxy/internal/headers"
	"github.com/local/go-proxy/internal/reqctx"
)

// modifyResponse is ReverseProxy.ModifyResponse. ReverseProxy has already run
// removeHopByHopHeaders on res.Header (for every status but 101, where the
// Connection/Upgrade pair must survive for handleUpgradeResponse to match it
// against the request), and has not yet copied anything to the client.
//
// It never returns a non-nil error. A non-nil return would close the body and
// route the request to ErrorHandler as a 502, turning a cosmetic problem — an
// unparsable Location, a cookie Go cannot model — into a failed request. Those
// are logged at debug and the header is relayed as received (§7.6).
//
// It also never touches res.StatusCode or res.Body: the status is the
// upstream's to decide and the body is streamed through untouched, which is
// what keeps Content-Length, Content-Encoding and ETag accurate (§7.1).
func (u *Upstream) modifyResponse(res *http.Response) error {
	ctx := responseContext(res)
	rc := reqctx.From(ctx)

	// The response headers are in hand, which is the definition of first byte
	// for the access log's upstream_duration_ms (§10.3).
	rc.FirstByte.Store(nowNanos())

	// 2. Cookie policy, on the raw Set-Cookie values and before the header
	// engine, which treats Set-Cookie as exempt (§5.8).
	if !u.cookies.PassSetCookie {
		res.Header.Del("Set-Cookie")
	} else if u.hosts != nil {
		// Subdomain upstream: a cookie Domain is mapped through the whole-domain
		// mapper, so Domain=.aljazeera.net -> aljazeera.colasloth.com and
		// Domain=x.aljazeera.net -> x.aljazeera.colasloth.com. This code is
		// inert unless pass_set_cookie is on (it is off in every real config).
		headers.RewriteSetCookiesFunc(
			res.Header,
			u.hosts.toLocal,
			u.cookies.RewriteDomain,
			u.cookies.ForceSecure,
			rc.ClientProto == "https",
		)
	} else {
		headers.RewriteSetCookies(
			res.Header,
			u.target.Host,
			u.localDomain,
			u.cookies.RewriteDomain,
			u.cookies.ForceSecure,
			rc.ClientProto == "https",
		)
	}

	// 2b. CORS response side (subdomain upstreams only, BEFORE the header engine
	// so a policy rule still has the last word). An API that echoed a SPECIFIC
	// Access-Control-Allow-Origin — the mapped upstream origin we sent in the
	// request — has it bent back to the client-facing origin so the browser's
	// same-origin check passes. A "*" wildcard and any foreign origin are left
	// alone, and Vary / Access-Control-Allow-Credentials are never touched.
	u.rewriteCORS(res.Header, rc)

	// 3. Response header policy (§5.2, identical ordering to the request side).
	u.responsePolicy.Apply(res.Header, headers.Vars{
		RequestID:    rc.RequestID,
		ClientHost:   rc.ClientHost,
		ClientIP:     rc.ClientIP,
		ClientProto:  rc.ClientProto,
		UpstreamHost: upstreamHost(u, rc),
	})

	// 4. Location (§7.3). After the policy so that a policy-set Location is
	// rewritten too, and so that a policy that removes Location wins.
	u.rewriteLocationHeader(ctx, res.Header, rc)

	// 5. Exactly one X-Request-Id on the response, ours, replacing whatever
	// the upstream echoed (§4.1).
	if rc.RequestID != "" {
		res.Header.Set("X-Request-Id", rc.RequestID)
	}

	// 6. Response text rewriting (§1.2 opt-in), LAST so the header-level steps
	// above have already settled. The header rewrite runs independently of the
	// body (it applies to a 304 or an image too); the body rewrite is gated by
	// content type and size. Both are a strict no-op when the rewriter is nil,
	// leaving the existing streaming path byte-for-byte unchanged.
	u.bodyRewriter.applyHeaders(res)
	u.bodyRewriter.apply(ctx, u.log, res)

	return nil
}

// responseContext returns the inbound request's context. res.Request is the
// outbound clone, whose context derives from the inbound one, so reqctx
// resolves through it. A nil Request (only reachable from a hand-built
// response) degrades to the background context and a zero Info.
func responseContext(res *http.Response) context.Context {
	if res != nil && res.Request != nil {
		return res.Request.Context()
	}
	return context.Background()
}

// rewriteLocationHeader implements §7.3: a redirect that points back at the
// upstream's own host is re-pointed at the local domain the client used, so
// the client's next request comes back through the proxy instead of leaving
// it. Everything else is relayed untouched.
//
// The proxy never issues a request to the redirect target, which is what
// removes the whole redirect-based SSRF class: a hostile upstream can only
// ever make the *client* go somewhere, subject to the client's own rules.
func (u *Upstream) rewriteLocationHeader(ctx context.Context, h http.Header, rc *reqctx.Info) {
	if !u.rewriteLocation {
		return
	}
	raw := h.Get("Location")
	if raw == "" {
		return
	}
	loc, err := url.Parse(raw)
	if err != nil {
		u.log.DebugContext(ctx, "unparsable Location relayed untouched",
			slog.String("request_id", rc.RequestID), slog.String("error", err.Error()))
		return
	}
	// A relative Location already points at whatever host the client used.
	if loc.Host == "" {
		return
	}

	proto := rc.ClientProto
	if proto == "" {
		proto = "https"
	}

	// Same-host: the redirect points back at the host this request was actually
	// dialled to. For a mapped subdomain request that is the resolved upstream
	// host, not the static target — comparing against rc.UpstreamHost is what
	// makes a self-redirect from an API subdomain come back to the matching
	// local subdomain (rc.ClientHost), not to the apex.
	resolvedHost := upstreamHost(u, rc)
	if sameHost(loc.Host, loc.Scheme, resolvedHost, u.target.Scheme) {
		host := rc.ClientHost
		if host == "" {
			host = u.localDomain
		}
		loc.Scheme = proto
		loc.Host = host
		h.Set("Location", loc.String())
		return
	}

	// Sibling subdomain: a redirect to a DIFFERENT host still under the upstream
	// suffix (e.g. the API points the browser at www.aljazeera.net) is bent back
	// to the matching local subdomain so the client stays inside the proxy.
	if u.hosts != nil {
		if local, ok := u.hosts.toLocal(loc.Hostname()); ok {
			loc.Scheme = proto
			loc.Host = local
			h.Set("Location", loc.String())
			return
		}
	}

	u.log.DebugContext(ctx, "foreign Location relayed untouched",
		slog.String("request_id", rc.RequestID), slog.String("location_host", loc.Host))
}

// upstreamHost returns the outbound host authority for this request: the
// dynamically resolved subdomain host recorded in reqctx, or the static target
// host when nothing resolved it (a plain upstream, or a hand-built response in
// a test). It is the value the response-side rewrites compare and expand
// against, kept in one place so cookies, CORS and Location agree.
func upstreamHost(u *Upstream, rc *reqctx.Info) string {
	if rc != nil && rc.UpstreamHost != "" {
		return rc.UpstreamHost
	}
	return u.target.Host
}

// rewriteCORS maps an echoed Access-Control-Allow-Origin back to the
// client-facing origin for a subdomain upstream. A "*" wildcard, an empty
// header, and any origin whose host the mapper does not recognise are left
// untouched; Vary and Access-Control-Allow-Credentials are never considered.
func (u *Upstream) rewriteCORS(h http.Header, rc *reqctx.Info) {
	if u.hosts == nil {
		return
	}
	const acao = "Access-Control-Allow-Origin"
	v := h.Get(acao)
	if v == "" || v == "*" {
		return
	}
	o, err := url.Parse(v)
	if err != nil || o.Host == "" {
		return
	}
	local, ok := u.hosts.toLocal(o.Hostname())
	if !ok {
		return
	}
	proto := rc.ClientProto
	if proto == "" {
		proto = "https"
	}
	h.Set(acao, proto+"://"+local)
}

// sameHost compares two authorities for equality after lower-casing and
// dropping a port that is the default for that authority's scheme, so that
// https://api.example.com and https://API.example.com:443 compare equal.
func sameHost(hostA, schemeA, hostB, schemeB string) bool {
	return normaliseHost(hostA, schemeA) == normaliseHost(hostB, schemeB)
}

func normaliseHost(host, scheme string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	scheme = strings.ToLower(scheme)
	if h, port, err := net.SplitHostPort(host); err == nil {
		if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
			host = h
		}
	}
	// SplitHostPort strips the brackets from an IPv6 literal while a bare
	// literal keeps them, so both forms are normalised to the unbracketed one.
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}
