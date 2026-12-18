package proxy

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/local/go-proxy/internal/reqctx"
)

// maxHostLen is the RFC 1035 limit on a presentation-format domain name. It
// bounds what a caller can push through the routing-key normaliser.
const maxHostLen = 253

// Router maps a normalised client host to the Upstream that serves it.
//
// The map is built once by NewRouter and never written to again, so the hot
// path needs no lock. Reload swaps a whole new *Router behind an
// atomic.Pointer; in-flight requests keep serving from the old one (§8.3).
type Router struct {
	byDomain map[string]*Upstream
	// byWildcardBase indexes the subdomain-enabled upstreams by their local
	// domain, which is the base of the wildcard they own. Lookup consults it
	// only after an exact miss, so an explicit upstream for a specific
	// subdomain always wins over the wildcard that would otherwise cover it.
	byWildcardBase map[string]*Upstream
}

// NewRouter indexes the upstreams by local domain.
//
// A duplicate domain is an error rather than a last-one-wins: two upstreams
// claiming the same hostname is a config mistake whose symptom (half the
// traffic going somewhere unexpected) is very hard to diagnose at runtime.
func NewRouter(ups []*Upstream) (*Router, error) {
	byDomain := make(map[string]*Upstream, len(ups))
	byWildcardBase := make(map[string]*Upstream)
	for i, u := range ups {
		if u == nil {
			return nil, fmt.Errorf("proxy: router: upstream at index %d is nil", i)
		}
		if u.localDomain == "" {
			return nil, fmt.Errorf("proxy: router: upstream %q has an empty local_domain", u.name)
		}
		if prev, ok := byDomain[u.localDomain]; ok {
			return nil, fmt.Errorf("proxy: router: duplicate local_domain %q (upstreams %q and %q)", u.localDomain, prev.name, u.name)
		}
		byDomain[u.localDomain] = u
		if u.hosts != nil {
			// local_domain uniqueness is already enforced above, so this index
			// needs no separate duplicate check.
			byWildcardBase[u.localDomain] = u
		}
	}
	return &Router{byDomain: byDomain, byWildcardBase: byWildcardBase}, nil
}

// Lookup returns the upstream for an already-normalised routing key.
//
// An EXACT local_domain match wins first: a static upstream, or an explicit
// upstream configured for a specific subdomain (api.aljazeera.colasloth.com),
// always beats the wildcard that would otherwise cover it. On an exact miss the
// key's labels are stripped from the left so the FIRST wildcard base found is
// the longest (most specific) one; that upstream serves the key only if its
// mapper actually accepts the prefix. Anything else is a miss, which the caller
// turns into a 421 with no new error code and no enumeration signal — a
// subdomain of a NON-wildcard upstream is indistinguishable from an unknown
// host.
func (rt *Router) Lookup(key string) (*Upstream, bool) {
	if rt == nil {
		return nil, false
	}
	if u, ok := rt.byDomain[key]; ok {
		return u, true
	}
	rest := key
	for {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			return nil, false
		}
		rest = rest[i+1:]
		if u, ok := rt.byWildcardBase[rest]; ok {
			// Longest base wins: this is the first (longest) suffix of the key
			// that owns a wildcard, so its mapper is the one that decides. A
			// prefix it rejects is a no_route, not a fall-through to a shorter
			// base that would route the same name somewhere else.
			if _, mapped := u.hosts.toUpstream(key); mapped {
				return u, true
			}
			return nil, false
		}
	}
}

// ServeHTTP routes one request, or answers 421 if nothing claims the host.
//
// 421 Misdirected Request is the right status here: the connection reached a
// server that is not authoritative for the requested host, which is exactly
// what RFC 9110 §15.5.20 describes. It is deliberately decided after the
// admission check (§3.2) so that an unauthenticated caller cannot use the
// 421/200 split to enumerate which local domains exist.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc := reqctx.From(r.Context())

	key, ok := RoutingKey(r)
	if ok {
		if u, found := rt.Lookup(key); found {
			rc.ClientHost = key
			u.ServeHTTP(w, r)
			return
		}
	}

	rc.ErrorCode = string(CodeNoRoute)
	WriteJSONError(w, http.StatusMisdirectedRequest, CodeNoRoute, rc.RequestID)
}

// RoutingKey computes the §3.2 routing key: X-Forwarded-Host if Caddy set one,
// otherwise the Host header; lower-cased, with any port stripped. It reports
// false when the result is not a syntactically valid hostname, which the
// caller turns into a 421.
//
// Only the first X-Forwarded-Host line is consulted and it is never split on
// commas. Caddy sends exactly one value, so a comma here means someone is
// trying to smuggle a second host past the router; leaving the comma in the
// key makes it fail validation, which is the outcome we want.
//
// An IPv6 literal always fails validation: the §3.2 grammar is [a-z0-9.-]+,
// which has no room for colons or brackets. Stripping the port from
// "[::1]:8080" is still done correctly first, so the rejection is based on the
// host rather than on an accidental parse failure.
func RoutingKey(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}

	key := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if key == "" {
		key = strings.TrimSpace(r.Host)
	}
	if key == "" {
		return "", false
	}

	key = strings.ToLower(key)

	// SplitHostPort succeeds only on a well-formed host:port (including the
	// bracketed IPv6 form); on anything else the value is used as is, which is
	// the normal case for a bare hostname.
	if host, _, err := net.SplitHostPort(key); err == nil {
		key = host
	}

	if !validHostname(key) {
		return "", false
	}
	return key, true
}

// validHostname enforces the §3.2 grammar on an already lower-cased key.
func validHostname(key string) bool {
	if key == "" || len(key) > maxHostLen {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}
