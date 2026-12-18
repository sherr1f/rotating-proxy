package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/local/go-proxy/internal/config"
)

// defaultBodyRewriteMaxBytes caps the DECODED body size the rewriter will
// buffer; a larger body (compressed over the cap, or decompressing over it) is
// streamed through untouched. This bounds but does not equal peak memory: a
// rewritten body holds, briefly and simultaneously, the buffered source bytes,
// the string copy strings.Replacer requires as input, and the rewritten output
// buffer — so peak is on the order of three times MaxBytes per in-flight
// rewrite, not one. The §7.1 bounded-memory guarantee is relaxed by that much
// only for a rewrite-enabled upstream.
const defaultBodyRewriteMaxBytes = 8 << 20 // 8 MiB

// defaultBodyRewriteContentTypes is the eligible media-type set when the
// config leaves ContentTypes empty. These are the textual types whose bytes a
// browser renders or executes and in which an absolute upstream hostname can
// appear; everything else (images, fonts, video, wasm, octet-stream) is
// streamed through so a chance byte match can never corrupt a binary.
var defaultBodyRewriteContentTypes = []string{
	"text/html",
	"text/css",
	"text/plain",
	"text/javascript",
	"application/javascript",
	"application/x-javascript",
	"application/json",
	"application/manifest+json",
}

// defaultBodyRewriteHeaders is the response-header set rewritten when the
// config leaves rewrite_headers nil. These two carry absolute upstream URLs
// (browser error-reporting beacon endpoints) that the browser would otherwise
// contact directly, bypassing the proxy.
var defaultBodyRewriteHeaders = []string{"Reporting-Endpoints", "Report-To"}

// bodyRewriteExcludedHeaders can never be rewritten by the header mechanism,
// even if a config names them. Set-Cookie and Location each have their own
// rewrite path (§7.4 cookies, rewrite_location), so touching them here would
// double-rewrite; the hop-by-hop headers are framing-owned and must never be
// rewritten as text. Keys are canonical (textproto) form.
var bodyRewriteExcludedHeaders = func() map[string]struct{} {
	m := map[string]struct{}{}
	for _, h := range []string{
		"Set-Cookie", "Location",
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		m[textproto.CanonicalMIMEHeaderKey(h)] = struct{}{}
	}
	return m
}()

// bodyRewriter is the compiled, immutable response-body text rewriter for one
// upstream (spec §1.2 opt-in). It is built once by compileBodyRewriter and
// only read afterwards, so a single *bodyRewriter is shared across all
// requests without a lock, exactly like the header policies (§11.3).
//
// It is nil when the feature is disabled, and every call site guards on that,
// so a disabled upstream runs the pre-existing streaming path byte-for-byte
// unchanged.
type bodyRewriter struct {
	// replacer applies every From->To pair in a single left-to-right pass.
	// strings.NewReplacer resolves overlaps by argument order and cannot
	// re-replace its own output, so compileBodyRewriter feeds it the pairs
	// longest-From-first (a stable sort). That makes the longest match win at
	// each position and guarantees a short rule can never shadow a longer one.
	replacer *strings.Replacer

	// eligible is the media-type gate (the part of Content-Type before ';').
	eligible map[string]struct{}

	// maxBytes is the in-memory buffering cap.
	maxBytes int64

	// rewriteHeaders is the set of canonical response-header names whose
	// values get the same replacer applied (independently of the body). Empty
	// means header rewriting is off. Set-Cookie, Location and the hop-by-hop
	// headers are filtered out at compile time and can never appear here.
	rewriteHeaders map[string]struct{}
}

// bodyRewritePair is one compiled From->To substitution. It exists at package
// level so the host-expansion helpers below can hand pairs back to
// compileBodyRewriter.
type bodyRewritePair struct{ from, to string }

// appendHostPair appends from->to unless it is degenerate (either end empty,
// or the two already equal). A degenerate pair is dropped silently rather than
// reported: these pairs are derived, not written, so an upstream whose target
// host already equals its local domain is not a user error.
func appendHostPair(pairs []bodyRewritePair, from, to string) []bodyRewritePair {
	if from == "" || to == "" || from == to {
		return pairs
	}
	return append(pairs, bodyRewritePair{from, to})
}

// appendHostPairUnique is appendHostPair that also drops a pair whose From is
// already present, so the subdomain suffix pair does not duplicate the
// registrable-parent pair expandAutoHost may have emitted (e.g. target
// www.aljazeera.net with suffix aljazeera.net yields the same "aljazeera.net"
// From from both paths). A duplicate From is harmless to strings.Replacer but
// untidy; this keeps the compiled pair list minimal.
func appendHostPairUnique(pairs []bodyRewritePair, from, to string) []bodyRewritePair {
	if from == "" || to == "" || from == to {
		return pairs
	}
	for _, p := range pairs {
		if p.from == from {
			return pairs
		}
	}
	return append(pairs, bodyRewritePair{from, to})
}

// expandAutoHost derives the auto_host pairs for an upstream's own target: the
// full target host, then its registrable parent when the host carries a
// leading "www.". It deliberately does NOT invent a "www." form for a host
// that lacks one -- a target of graph.facebook.com means exactly that host.
func expandAutoHost(pairs []bodyRewritePair, host, to string) []bodyRewritePair {
	pairs = appendHostPair(pairs, host, to)
	if parent := strings.TrimPrefix(host, "www."); parent != host {
		pairs = appendHostPair(pairs, parent, to)
	}
	return pairs
}

// expandConfiguredHost derives the pairs for one body_rewrite.hosts entry.
// Unlike expandAutoHost it covers BOTH www forms whichever way the entry is
// written, because the user naming a domain means "every occurrence of this
// site" -- "instagram.com" is meant to catch www.instagram.com too. The longer
// "www." form is emitted first so it survives the longest-From-first sort as
// its own rule rather than being produced by the shorter one.
func expandConfiguredHost(pairs []bodyRewritePair, host, to string) []bodyRewritePair {
	bare := strings.TrimPrefix(host, "www.")
	pairs = appendHostPair(pairs, "www."+bare, to)
	return appendHostPair(pairs, bare, to)
}

// compileBodyRewriter builds the rewriter for an upstream, or returns nil when
// the feature is off or resolves to no effective rules. A malformed explicit
// rule is a startup error that names the upstream, surfaced where cmd/proxy
// builds the upstreams (config.Validate does not construct an Upstream).
//
// Rule order (requirement 2): the auto-host rules first — full target host,
// then the registrable parent when the host has a leading "www." — then the
// configured Hosts in file order (each expanded to both www forms), then the
// explicit Rules in file order. The combined list is then stable-sorted by
// From length descending before it reaches the replacer, so overlapping rules
// are deterministic (longest wins) while equal-length rules keep the specified
// order.
// subdomainSuffix is optional and used only by the subdomains feature: when a
// non-empty suffix is supplied and auto_host is on, the registrable suffix is
// also mapped to the local domain. It is variadic purely to keep the historical
// four-argument call sites (and their tests) unchanged.
func compileBodyRewriter(name string, target *url.URL, localDomain string, cfg config.BodyRewriteConfig, subdomainSuffix ...string) (*bodyRewriter, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.MaxBytes < 0 {
		return nil, fmt.Errorf("proxy: upstream %q: body_rewrite.max_bytes is negative (%d)", name, cfg.MaxBytes)
	}

	var pairs []bodyRewritePair

	// Auto-host rules, derived from this upstream's own target. Degenerate
	// ones (empty or From==To, e.g. a target host that already equals the
	// local domain) are silently skipped: they cannot be a user error the way
	// a hand-written rule can.
	autoHost := cfg.AutoHost == nil || *cfg.AutoHost
	if autoHost && target != nil {
		pairs = expandAutoHost(pairs, strings.ToLower(target.Hostname()), localDomain)
		// Subdomain mode: map the registrable suffix itself to the local domain.
		// This matters when the target is NOT www.<suffix> (e.g. target
		// api.aljazeera.net, suffix aljazeera.net) where expandAutoHost's www
		// strip would not have produced the bare suffix. Because the replacer
		// rewrites ONLY the suffix, an occurrence of sub.<suffix> in a body
		// becomes sub.<localDomain> on its own — for a subdomain site that
		// substring behaviour IS the mechanism, no per-subdomain rule needed.
		if len(subdomainSuffix) > 0 {
			if s := strings.ToLower(strings.TrimSpace(subdomainSuffix[0])); s != "" {
				pairs = appendHostPairUnique(pairs, s, localDomain)
			}
		}
	}

	// Configured host mappings: any other domain this upstream should point
	// back at the proxy. Validated strictly — these are hand-written — and
	// lower-cased, because a hostname is case-insensitive while the replacer
	// is not, so the stored form must be the one that appears in a body.
	for i, h := range cfg.Hosts {
		from := strings.ToLower(strings.TrimSpace(h.From))
		to := strings.ToLower(strings.TrimSpace(h.To))
		if from == "" {
			return nil, fmt.Errorf("proxy: upstream %q: body_rewrite.hosts[%d]: empty from", name, i)
		}
		if to == "" {
			return nil, fmt.Errorf("proxy: upstream %q: body_rewrite.hosts[%d]: empty to", name, i)
		}
		if from == to {
			return nil, fmt.Errorf("proxy: upstream %q: body_rewrite.hosts[%d]: from == to (%q)", name, i, from)
		}
		pairs = expandConfiguredHost(pairs, from, to)
	}

	// Explicit literal rules, validated strictly.
	for i, r := range cfg.Rules {
		if r.From == "" {
			return nil, fmt.Errorf("proxy: upstream %q: body_rewrite.rules[%d]: empty from", name, i)
		}
		if r.From == r.To {
			return nil, fmt.Errorf("proxy: upstream %q: body_rewrite.rules[%d]: from == to (%q)", name, i, r.From)
		}
		pairs = append(pairs, bodyRewritePair{r.From, r.To})
	}

	if len(pairs) == 0 {
		// Enabled but nothing to do: treat as off so no body is buffered.
		return nil, nil
	}

	// Stable sort by From length descending: longest match wins, ties keep
	// the auto-host-then-file order established above.
	sort.SliceStable(pairs, func(i, j int) bool {
		return len(pairs[i].from) > len(pairs[j].from)
	})

	oldnew := make([]string, 0, len(pairs)*2)
	for _, p := range pairs {
		oldnew = append(oldnew, p.from, p.to)
	}

	maxBytes := cfg.MaxBytes
	if maxBytes == 0 {
		maxBytes = defaultBodyRewriteMaxBytes
	}

	types := cfg.ContentTypes
	if len(types) == 0 {
		types = defaultBodyRewriteContentTypes
	}
	eligible := make(map[string]struct{}, len(types))
	for _, t := range types {
		eligible[strings.ToLower(strings.TrimSpace(t))] = struct{}{}
	}

	// Effective header set: nil pointer => built-in default; a non-nil
	// pointer (even to an empty slice) => exactly what it names. Excluded
	// headers are dropped even if listed.
	var headerNames []string
	if cfg.RewriteHeaders == nil {
		headerNames = defaultBodyRewriteHeaders
	} else {
		headerNames = *cfg.RewriteHeaders
	}
	rewriteHeaders := make(map[string]struct{}, len(headerNames))
	for _, h := range headerNames {
		canon := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(h))
		if canon == "" {
			continue
		}
		if _, excluded := bodyRewriteExcludedHeaders[canon]; excluded {
			continue
		}
		rewriteHeaders[canon] = struct{}{}
	}

	return &bodyRewriter{
		replacer:       strings.NewReplacer(oldnew...),
		eligible:       eligible,
		maxBytes:       maxBytes,
		rewriteHeaders: rewriteHeaders,
	}, nil
}

// applyHeaders runs the replacer over every value of each configured response
// header, independently of the body: it ignores the Content-Type gate and the
// size cap (those bound the body only) and runs even when the body was not
// rewritten — a 304 or an image response can still carry these headers. It
// never changes Content-Length, because only header values are touched.
//
// Set-Cookie, Location and the hop-by-hop headers were filtered out of
// rewriteHeaders at compile time, so this can never double-rewrite a value one
// of the other paths owns.
func (br *bodyRewriter) applyHeaders(res *http.Response) {
	if br == nil || res == nil || len(br.rewriteHeaders) == 0 {
		return
	}
	for name := range br.rewriteHeaders {
		// name is canonical, and http.Header keys are canonical, so a direct
		// map read is the whole lookup.
		vals := res.Header[name]
		if len(vals) == 0 {
			continue
		}
		var out []string
		changed := false
		for i, v := range vals {
			nv := br.replacer.Replace(v)
			if nv != v && !changed {
				// First change: copy the prefix we skipped so the original
				// slice is never mutated in place.
				out = append(out, vals[:i]...)
				changed = true
			}
			if changed {
				out = append(out, nv)
			}
		}
		if changed {
			res.Header[name] = out
		}
	}
}

// eligibleContentType reports whether res's media type is in the configured
// set. The match is on the bare media type, lower-cased, with any parameters
// (charset, boundary) dropped.
func (br *bodyRewriter) eligibleContentType(res *http.Response) bool {
	ct := res.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	media := strings.ToLower(strings.TrimSpace(ct))
	if i := strings.IndexByte(media, ';'); i >= 0 {
		media = strings.TrimSpace(media[:i])
	}
	_, ok := br.eligible[media]
	return ok
}

// apply rewrites res's body in place when it is eligible, and otherwise leaves
// res untouched. It never returns an error and never corrupts a body: on every
// path where the body cannot be rewritten cleanly, the client receives the
// original bytes with their original Content-Encoding.
//
// Eligibility (requirement 7): only a 200 is rewritten, which inherently skips
// 101/204/304/3xx and a 206 partial (a rewritten length would break the byte
// range). The media type must be in the eligible set, and the Content-Encoding
// must be identity or gzip — brotli has no stdlib decoder, so a br body is
// passed through with a warning rather than guessed at.
//
// Buffering (requirement 5): the body is read into memory under a MaxBytes cap
// so that a From->To match straddling two upstream write chunks is applied as
// one contiguous string — the whole reason to buffer. If the cap is hit the
// rewrite is abandoned and the already-read prefix is re-joined to the
// unread remainder with io.MultiReader, so a match crossing the cap boundary
// is never half-applied.
func (br *bodyRewriter) apply(ctx context.Context, log *slog.Logger, res *http.Response) {
	if br == nil || res == nil || res.Body == nil {
		return
	}
	if res.StatusCode != http.StatusOK {
		return
	}
	// A HEAD has no body to rewrite, and §7.2 requires its upstream
	// Content-Length (which describes the GET representation) to pass through
	// untouched. Buffering would read zero bytes and stamp Content-Length: 0.
	// Header rewriting still runs — it is a separate step in modifyResponse.
	if res.Request != nil && res.Request.Method == http.MethodHead {
		return
	}
	if !br.eligibleContentType(res) {
		return
	}

	enc := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" && enc != "gzip" {
		// Brotli, deflate, zstd, … : we cannot decode it without guessing, and
		// a corrupted body is worse than an un-rewritten one.
		log.WarnContext(ctx, "body_rewrite: unsupported content-encoding, passing through",
			slog.String("content_encoding", enc))
		return
	}

	// Cheap early-out: the declared (wire) length already exceeds the cap.
	if res.ContentLength > 0 && res.ContentLength > br.maxBytes {
		return
	}

	orig := res.Body

	// Read the raw (possibly compressed) body up to the cap. compressed holds
	// at most maxBytes+1 bytes; capHit means orig still has unread remainder.
	compressed, capHit, err := readCapped(orig, br.maxBytes)
	if err != nil {
		// A read error mid-body: we have consumed part of the stream and the
		// connection is broken anyway. Hand back what we read plus the rest so
		// ReverseProxy's copy surfaces the same error it would have; do not
		// rewrite a body we could not fully read.
		res.Body = joinBody(compressed, orig)
		return
	}
	if capHit {
		// Over the cap. Stitch the prefix back onto the remainder and stream
		// through unchanged — no match can be half-applied because none was
		// applied. The original Content-Length/Content-Encoding stay correct.
		res.Body = joinBody(compressed, orig)
		return
	}

	// orig is fully consumed; close it so the connection is released, then
	// decode (if gzip) entirely from memory. From here on every return path
	// sets res.Body to an in-memory reader.
	_ = orig.Close()

	plaintext := compressed
	if enc == "gzip" {
		decoded, ok := gunzipCapped(ctx, log, compressed, br.maxBytes)
		if !ok {
			// Bad header, corrupt stream, or decompressed size over the cap.
			// Restore the original compressed body unchanged, encoding intact.
			res.Body = bytesBody(compressed)
			return
		}
		plaintext = decoded
	}

	// Write directly into the output buffer rather than materialising an
	// intermediate rewritten string and then copying it to []byte: WriteString
	// streams the replacer's output straight into buf, saving one full-body
	// copy. string(plaintext) is the one copy the Replacer API still forces.
	var buf bytes.Buffer
	buf.Grow(len(plaintext))
	_, _ = br.replacer.WriteString(&buf, string(plaintext))
	newLen := buf.Len()

	res.Body = bytesBody(buf.Bytes())
	res.ContentLength = int64(newLen)
	res.Header.Set("Content-Length", strconv.Itoa(newLen))
	// We are emitting identity now.
	res.Header.Del("Content-Encoding")
	// A length-changing rewrite invalidates any byte-range framing. We only
	// rewrite 200s so Content-Range should be absent, but drop it defensively.
	res.Header.Del("Content-Range")
	// The rewritten identity bytes are a different representation than the
	// upstream's: a cache or a Range request keyed on the old validators would
	// splice original (possibly gzip) bytes onto this output and corrupt it.
	// Weaken a strong ETag and withdraw range support for THIS response only
	// (passthrough responses above are never touched).
	res.Header.Del("Accept-Ranges")
	weakenETag(res.Header)
}

// weakenETag downgrades a strong ETag to a weak one so a conditional request
// cannot treat the rewritten representation as byte-identical to the upstream's
// original. A missing or already-weak ETag is left alone.
func weakenETag(h http.Header) {
	et := h.Get("ETag")
	if et == "" || strings.HasPrefix(et, "W/") {
		return
	}
	h.Set("ETag", "W/"+et)
}

// readCapped reads up to maxBytes+1 bytes from r. capHit is true when the
// cap+1'th byte was read, meaning r holds more. The returned buffer is exactly
// what was read (<= maxBytes+1 bytes).
func readCapped(r io.Reader, maxBytes int64) (buf []byte, capHit bool, err error) {
	buf, err = io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return buf, false, err
	}
	return buf, int64(len(buf)) > maxBytes, nil
}

// gunzipCapped decompresses compressed entirely in memory, refusing a body
// whose decompressed size exceeds maxBytes (a zip-bomb guard) and any corrupt
// stream. ok is false on every failure, and the caller then relays the
// original compressed bytes untouched.
func gunzipCapped(ctx context.Context, log *slog.Logger, compressed []byte, maxBytes int64) (plaintext []byte, ok bool) {
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		log.WarnContext(ctx, "body_rewrite: gzip header unreadable, passing through",
			slog.String("error", err.Error()))
		return nil, false
	}
	defer gz.Close()

	out, err := io.ReadAll(io.LimitReader(gz, maxBytes+1))
	if err != nil {
		log.WarnContext(ctx, "body_rewrite: gzip stream corrupt, passing through",
			slog.String("error", err.Error()))
		return nil, false
	}
	if int64(len(out)) > maxBytes {
		log.WarnContext(ctx, "body_rewrite: decompressed body exceeds max_bytes, passing through",
			slog.Int64("max_bytes", maxBytes))
		return nil, false
	}
	return out, true
}

// joinBody wraps a buffered prefix and the still-open remainder so that
// ReverseProxy streams prefix+remainder and, crucially, closes the real
// underlying body (not the MultiReader) when it is done.
func joinBody(prefix []byte, rest io.ReadCloser) io.ReadCloser {
	return &prefixedBody{
		r:      io.MultiReader(bytes.NewReader(prefix), rest),
		Closer: rest,
	}
}

type prefixedBody struct {
	r io.Reader
	io.Closer
}

func (b *prefixedBody) Read(p []byte) (int, error) { return b.r.Read(p) }

// bytesBody is a ReadCloser over an in-memory buffer. The underlying upstream
// body has already been drained and closed, so its Close is a no-op.
func bytesBody(b []byte) io.ReadCloser { return io.NopCloser(bytes.NewReader(b)) }
