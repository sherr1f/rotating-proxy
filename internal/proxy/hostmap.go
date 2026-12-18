package proxy

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/local/go-proxy/internal/config"
)

// hostMap is the pure, immutable bidirectional mapper for an upstream that owns
// a whole registrable domain (config.SubdomainsConfig). It translates between
// the local host the client uses and the upstream host the proxy dials:
//
//	<prefix>.<localDomain>   <->   <prefix>.<upstreamSuffix>
//	        <localDomain>    <->   <targetHost>   (the apex / static target)
//
// Every field is written once by newHostMap and only read afterwards, so a
// single *hostMap is shared across all requests without a lock, exactly like
// the header policies and the body rewriter (§11.3). It is nil when the feature
// is disabled, and every call site guards on that, so a non-subdomain upstream
// runs the pre-existing path unchanged.
type hostMap struct {
	// localDomain is the lower-cased host Caddy forwards under (the apex of the
	// wildcard, e.g. aljazeera.colasloth.com).
	localDomain string
	// upstreamSuffix is the registrable domain every mapped host anchors to
	// (e.g. aljazeera.net). A toUpstream result is always "<prefix>."+suffix or
	// the targetHost, so it can never escape the suffix.
	upstreamSuffix string
	// targetHost is the static target's host (the apex maps here), e.g.
	// www.aljazeera.net. It is kept distinct from upstreamSuffix because the two
	// differ whenever the target carries a "www." the suffix does not.
	targetHost string
	// allow, when non-empty, is the set of permitted subdomain prefixes. Empty
	// means every syntactically valid prefix is accepted.
	allow map[string]struct{}
	// maxDepth caps the label count of a prefix; 0 means no cap beyond 253 bytes.
	maxDepth int
}

// newHostMap builds the mapper for an upstream, or returns nil when the
// subdomains feature is off. It revalidates the suffix it depends on rather
// than trusting the config: a hostMap built with an empty or single-label
// suffix would emit broken hosts, so that is a startup error that names the
// upstream (config.Validate reports the same thing with a dotted key, but
// NewUpstream must not be constructible into a wrong state either).
func newHostMap(cfg *config.UpstreamConfig, localDomain string, target *url.URL) (*hostMap, error) {
	if !cfg.Subdomains.Enabled {
		return nil, nil
	}
	suffix := cfg.SubdomainSuffix()
	if suffix == "" || !strings.Contains(suffix, ".") {
		return nil, fmt.Errorf("proxy: upstream %q: subdomains enabled but upstream_suffix %q is not a registrable domain (two or more labels)", cfg.Name, suffix)
	}
	allow := make(map[string]struct{}, len(cfg.Subdomains.Allow))
	for _, a := range cfg.Subdomains.Allow {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			allow[a] = struct{}{}
		}
	}
	maxDepth := cfg.Subdomains.MaxDepth
	if maxDepth < 0 {
		maxDepth = 0
	}
	return &hostMap{
		localDomain:    localDomain,
		upstreamSuffix: suffix,
		targetHost:     strings.ToLower(target.Hostname()),
		allow:          allow,
		maxDepth:       maxDepth,
	}, nil
}

// toUpstream maps a client host to the upstream host to dial, reporting false
// for anything that does not belong to this upstream.
//
//   - The apex (host == localDomain) maps to targetHost (the static target).
//   - Otherwise host must be "<prefix>."+localDomain, and prefix must pass a
//     STRICT label grammar (1..63 bytes per label, [a-z0-9-], no leading or
//     trailing hyphen, no empty labels), its depth must be within maxDepth, and
//     it must be in allow when allow is non-empty. The result "<prefix>."+suffix
//     is suffix-anchored by construction, so a hostile prefix can never redirect
//     the dial off the registrable domain — "evil.com.aljazeera.colasloth.com"
//     maps to "evil.com.aljazeera.net", still under the suffix.
//
// router.go's validHostname is deliberately NOT reused: it accepts "..", a
// leading dot and empty labels, which would let a crafted host build a
// malformed upstream authority.
func (hm *hostMap) toUpstream(clientHost string) (string, bool) {
	if hm == nil {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(clientHost), ".")
	if host == hm.localDomain {
		return hm.targetHost, true
	}
	prefix, ok := strings.CutSuffix(host, "."+hm.localDomain)
	if !ok || prefix == "" {
		return "", false
	}
	if !validSubdomainPrefix(prefix, hm.maxDepth) {
		return "", false
	}
	if len(hm.allow) > 0 {
		if _, allowed := hm.allow[prefix]; !allowed {
			return "", false
		}
	}
	result := prefix + "." + hm.upstreamSuffix
	// The RFC 1035 presentation-length cap. A prefix long enough to breach it
	// cannot resolve anyway, and refusing it keeps the authority well-formed.
	if len(result) > maxHostLen {
		return "", false
	}
	return result, true
}

// toLocal is the inverse of toUpstream: it maps an upstream host back to the
// local host the client should see. It is intentionally more lenient than
// toUpstream — it never validates the prefix grammar — because it runs on
// response data (a Location, a Set-Cookie Domain, an Access-Control-Allow-Origin
// origin) where the job is to recognise anything under the suffix and bend it
// back, not to police it. The caller strips any port first.
//
//   - targetHost and the bare upstreamSuffix both map to localDomain (the apex).
//   - "<prefix>."+upstreamSuffix maps to "<prefix>."+localDomain.
//
// Comparison is case-insensitive; anything not under the suffix reports false.
func (hm *hostMap) toLocal(upstreamHost string) (string, bool) {
	if hm == nil {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(upstreamHost), ".")
	if host == "" {
		return "", false
	}
	if host == hm.targetHost || host == hm.upstreamSuffix {
		return hm.localDomain, true
	}
	prefix, ok := strings.CutSuffix(host, "."+hm.upstreamSuffix)
	if !ok || prefix == "" {
		return "", false
	}
	return prefix + "." + hm.localDomain, true
}

// validSubdomainPrefix enforces the strict label grammar toUpstream relies on.
// maxDepth of 0 imposes no label-count cap (the 253-byte total is still checked
// by the caller).
func validSubdomainPrefix(prefix string, maxDepth int) bool {
	if prefix == "" {
		return false
	}
	labels := strings.Split(prefix, ".")
	if maxDepth > 0 && len(labels) > maxDepth {
		return false
	}
	for _, label := range labels {
		if !validSubdomainLabel(label) {
			return false
		}
	}
	return true
}

// validSubdomainLabel reports whether one DNS label is well-formed: 1..63
// bytes, lowercase LDH, no leading or trailing hyphen.
func validSubdomainLabel(label string) bool {
	n := len(label)
	if n == 0 || n > 63 {
		return false
	}
	if label[0] == '-' || label[n-1] == '-' {
		return false
	}
	for i := 0; i < n; i++ {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}
