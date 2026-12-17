package headers

import (
	"net"
	"net/http"
	"slices"
	"strings"
)

// setCookieKey is the canonical form of the response cookie header. Set-Cookie
// is exempt from the policy engine (§5.3/§5.8): this function is the only code
// in the package that touches it.
const setCookieKey = "Set-Cookie"

// RewriteSetCookies applies the response-side cookie policy of §7.4 to h in
// place.
//
// For each Set-Cookie value:
//
//  1. Parse it with http.ParseSetCookie. On error the original bytes are kept
//     verbatim — a cookie this proxy cannot understand is relayed, never
//     dropped.
//  2. If rewriteDomain and the cookie's Domain (minus a leading dot) equals the
//     upstream hostname case-insensitively, replace it with localDomain.
//  3. If forceSecure and the client connection is HTTPS, add Secure.
//  4. Re-serialise only if something changed. An untouched cookie keeps its
//     exact original bytes, because Cookie.String() normalises attribute
//     spelling and order and silently drops attributes Go does not model
//     (Priority, and any future attribute).
//
// Deleting Set-Cookie entirely when pass_set_cookie is false is the caller's
// job; this function assumes the cookies are being passed through.
func RewriteSetCookies(h http.Header, upstreamHost, localDomain string, rewriteDomain, forceSecure, clientHTTPS bool) {
	if h == nil {
		return
	}
	values := h[setCookieKey]
	if len(values) == 0 {
		return
	}

	doDomain := rewriteDomain && localDomain != ""
	doSecure := forceSecure && clientHTTPS
	if !doDomain && !doSecure {
		return
	}

	host := hostWithoutPort(upstreamHost)
	if host == "" {
		doDomain = false
		if !doSecure {
			return
		}
	}

	// rewritten is allocated only once something actually changes, so the
	// common no-op case does not disturb the header map at all.
	var rewritten []string
	for i, v := range values {
		c, err := http.ParseSetCookie(v)
		if err != nil {
			continue // unparseable: relay the original bytes untouched
		}

		modified := false
		if doDomain && c.Domain != "" && strings.EqualFold(strings.TrimPrefix(c.Domain, "."), host) {
			c.Domain = localDomain
			modified = true
		}
		if doSecure && !c.Secure {
			c.Secure = true
			modified = true
		}
		if !modified {
			continue // byte-identical relay
		}

		s := c.String()
		if s == "" {
			continue // String() refused the cookie; keep the original
		}
		if rewritten == nil {
			rewritten = slices.Clone(values)
		}
		rewritten[i] = s
	}

	if rewritten != nil {
		h[setCookieKey] = rewritten
	}
}

// hostWithoutPort returns the hostname part of an authority, dropping any port
// and the brackets around an IPv6 literal. A bare hostname is returned
// unchanged.
func hostWithoutPort(hostport string) string {
	if hostport == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	// No port (or an unbracketed IPv6 literal): strip brackets if present.
	if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		return hostport[1 : len(hostport)-1]
	}
	return hostport
}
