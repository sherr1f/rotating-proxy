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

	// 3. Response header policy (§5.2, identical ordering to the request side).
	u.responsePolicy.Apply(res.Header, headers.Vars{
		RequestID:    rc.RequestID,
		ClientHost:   rc.ClientHost,
		ClientIP:     rc.ClientIP,
		ClientProto:  rc.ClientProto,
		UpstreamHost: u.target.Host,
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
	if !sameHost(loc.Host, loc.Scheme, u.target.Host, u.target.Scheme) {
		u.log.DebugContext(ctx, "foreign Location relayed untouched",
			slog.String("request_id", rc.RequestID), slog.String("location_host", loc.Host))
		return
	}

	proto := rc.ClientProto
	if proto == "" {
		proto = "https"
	}
	host := rc.ClientHost
	if host == "" {
		host = u.localDomain
	}
	loc.Scheme = proto
	loc.Host = host
	h.Set("Location", loc.String())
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
