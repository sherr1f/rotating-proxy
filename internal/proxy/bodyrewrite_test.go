package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/local/go-proxy/internal/config"
)

// fbConfig is a facebook-style upstream with body rewrite enabled. The httptest
// target is 127.0.0.1, so the host strings that appear in page content
// (www.facebook.com / facebook.com) are supplied as explicit rules and
// auto-host is turned off; auto-host derivation is covered directly by the unit
// test against compileBodyRewriter below.
func fbConfig(t *testing.T, target string) *config.UpstreamConfig {
	t.Helper()
	off := false
	cfg := baseUpstreamConfig("fb", "facebook.test", target)
	cfg.BodyRewrite = config.BodyRewriteConfig{
		Enabled:  true,
		AutoHost: &off,
		Rules: []config.BodyRewriteRule{
			{From: "www.facebook.com", To: "facebook.test"},
			{From: "facebook.com", To: "facebook.test"},
		},
	}
	return cfg
}

// doGet drives one request through the upstream and returns the client-visible
// response plus its fully-read body.
func doGet(t *testing.T, u *Upstream, host string) (*http.Response, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/page", nil)
	req.Host = host
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	res := rec.Result()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("reading client body: %v", err)
	}
	res.Body.Close()
	return res, body
}

func gzipBytes(t *testing.T, p []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(p); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// TestBodyRewrite_GzipDecodedRewrittenIdentity checks a gzip body is decoded,
// rewritten, and delivered identity with a corrected Content-Length and no
// Content-Encoding, and that Rewrite forced Accept-Encoding: gzip upstream.
func TestBodyRewrite_GzipDecodedRewrittenIdentity(t *testing.T) {
	t.Parallel()

	plain := []byte(strings.Repeat("x", 200) + " visit www.facebook.com now " + strings.Repeat("y", 200))
	gz := gzipBytes(t, plain)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ae := r.Header.Get("Accept-Encoding"); ae != "gzip" {
			t.Errorf("upstream Accept-Encoding = %q, want gzip forced by Rewrite", ae)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", itoa(len(gz)))
		w.Write(gz)
	}))
	t.Cleanup(backend.Close)

	u := mustUpstream(t, fbConfig(t, backend.URL))
	res, body := doGet(t, u, "facebook.test")

	if ce := res.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("Content-Encoding = %q, want it deleted (identity emitted)", ce)
	}
	want := bytes.ReplaceAll(plain, []byte("www.facebook.com"), []byte("facebook.test"))
	if !bytes.Equal(body, want) {
		t.Fatalf("rewritten body mismatch:\n got %q\nwant %q", body, want)
	}
	if cl := res.Header.Get("Content-Length"); cl != itoa(len(want)) {
		t.Fatalf("Content-Length = %q, want %d", cl, len(want))
	}
	if res.ContentLength != int64(len(want)) {
		t.Fatalf("res.ContentLength = %d, want %d", res.ContentLength, len(want))
	}
	if bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
		t.Fatalf("body still looks gzip-compressed")
	}
}

// TestBodyRewrite_AutoHostDerivesBothForms checks compileBodyRewriter derives
// both the full target host (www.facebook.com) and the registrable parent
// (facebook.com) from the target + local domain, longest first.
func TestBodyRewrite_AutoHostDerivesBothForms(t *testing.T) {
	t.Parallel()

	br, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test",
		config.BodyRewriteConfig{Enabled: true}) // AutoHost nil => on
	if err != nil {
		t.Fatalf("compileBodyRewriter error = %v", err)
	}
	if br == nil {
		t.Fatalf("rewriter is nil; auto-host rules were not derived")
	}

	got := br.replacer.Replace(`<a href="https://www.facebook.com/a"> and bare facebook.com/b`)
	if strings.Contains(got, "facebook.com") {
		t.Fatalf("a facebook.com form survived auto-host: %q", got)
	}
	if !strings.Contains(got, "https://facebook.test/a") {
		t.Fatalf("full host www.facebook.com not rewritten: %q", got)
	}
	if !strings.Contains(got, "facebook.test/b") {
		t.Fatalf("registrable facebook.com not rewritten: %q", got)
	}

	t.Run("non_www_host_yields_only_one_rule", func(t *testing.T) {
		br, err := compileBodyRewriter("api", mustURL(t, "https://graph.facebook.com"), "graph.test",
			config.BodyRewriteConfig{Enabled: true})
		if err != nil {
			t.Fatalf("compileBodyRewriter error = %v", err)
		}
		got := br.replacer.Replace("x graph.facebook.com y")
		if got != "x graph.test y" {
			t.Fatalf("got %q, want the full host rewritten and no www stripping", got)
		}
	})

	t.Run("auto_host_disabled_derives_nothing", func(t *testing.T) {
		off := false
		br, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test",
			config.BodyRewriteConfig{Enabled: true, AutoHost: &off})
		if err != nil {
			t.Fatalf("compileBodyRewriter error = %v", err)
		}
		if br != nil {
			t.Fatalf("rewriter should be nil: auto-host off and no explicit rules")
		}
	})
}

// TestBodyRewrite_NonTextPassedThroughByteIdentical checks a binary type is
// never touched even when it happens to contain the host bytes.
func TestBodyRewrite_NonTextPassedThroughByteIdentical(t *testing.T) {
	t.Parallel()

	// A PNG header followed by bytes that spell the host.
	raw := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []byte("www.facebook.com")...)
	raw = append(raw, 0x00, 0xff, 0x00)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Content-Length", itoa(len(raw)))
		w.Write(raw)
	}))
	t.Cleanup(backend.Close)

	u := mustUpstream(t, fbConfig(t, backend.URL))
	res, body := doGet(t, u, "facebook.test")

	if !bytes.Equal(body, raw) {
		t.Fatalf("image body was altered:\n got %v\nwant %v", body, raw)
	}
	if res.Header.Get("Content-Length") != itoa(len(raw)) {
		t.Fatalf("Content-Length changed on a passthrough body")
	}
}

// TestBodyRewrite_OverMaxBytesPassedThrough checks a body larger than the cap
// is streamed through untouched, with no half-applied straddling match.
func TestBodyRewrite_OverMaxBytesPassedThrough(t *testing.T) {
	t.Parallel()

	// Body is 100 bytes; cap is 16. The host sits past the cap boundary.
	body := []byte(strings.Repeat("a", 40) + "www.facebook.com" + strings.Repeat("b", 44))
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// No Content-Length: force the actual-read cap path, not the early-out.
		w.Write(body)
	}))
	t.Cleanup(backend.Close)

	cfg := fbConfig(t, backend.URL)
	cfg.BodyRewrite.MaxBytes = 16
	u := mustUpstream(t, cfg)

	_, got := doGet(t, u, "facebook.test")
	if !bytes.Equal(got, body) {
		t.Fatalf("over-cap body was not passed through intact:\n got %q\nwant %q", got, body)
	}
	if !bytes.Contains(got, []byte("www.facebook.com")) {
		t.Fatalf("host was (partially) rewritten despite exceeding the cap: %q", got)
	}
}

// TestBodyRewrite_UndecodableEncodingPassedThrough checks a body whose
// Content-Encoding we cannot decode (brotli) is relayed byte-identical rather
// than guessed at and corrupted.
func TestBodyRewrite_UndecodableEncodingPassedThrough(t *testing.T) {
	t.Parallel()

	// Not real brotli; the point is only that the encoding is unsupported, so
	// the rewriter must not decode or rewrite it.
	raw := []byte("pretend-brotli-bytes-containing-www.facebook.com-somewhere")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "br")
		w.Header().Set("Content-Length", itoa(len(raw)))
		w.Write(raw)
	}))
	t.Cleanup(backend.Close)

	u := mustUpstream(t, fbConfig(t, backend.URL))
	res, body := doGet(t, u, "facebook.test")

	if !bytes.Equal(body, raw) {
		t.Fatalf("undecodable body was altered:\n got %q\nwant %q", body, raw)
	}
	if res.Header.Get("Content-Encoding") != "br" {
		t.Fatalf("Content-Encoding = %q, want br preserved on passthrough", res.Header.Get("Content-Encoding"))
	}
}

// TestBodyRewrite_ExplicitRulesOrderAndLongestMatch checks the compiled rule
// set applies explicit rules after the auto-host rules and that the longest
// From wins at any position (the stable longest-first sort feeding
// strings.NewReplacer), with no short rule shadowing a longer one.
func TestBodyRewrite_ExplicitRulesOrderAndLongestMatch(t *testing.T) {
	t.Parallel()

	br, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test",
		config.BodyRewriteConfig{
			Enabled: true, // auto-host on: www.facebook.com + facebook.com derived
			Rules: []config.BodyRewriteRule{
				// Longer than the auto "facebook.com"; must win where they overlap.
				{From: "graph.facebook.com", To: "graph.facebook.test"},
				// Overlapping explicit pair, listed short-then-long: the longer
				// must still win, proving the sort (not file order) decides overlap.
				{From: "facebook", To: "FB"},
				{From: "facebookapp", To: "FBAPP"},
			},
		})
	if err != nil {
		t.Fatalf("compileBodyRewriter error = %v", err)
	}

	got := br.replacer.Replace("www.facebook.com | graph.facebook.com | facebook.com | facebookapp | facebook")
	want := "facebook.test | graph.facebook.test | facebook.test | FBAPP | FB"
	if got != want {
		t.Fatalf("rule application mismatch:\n got %q\nwant %q", got, want)
	}
}

// TestBodyRewrite_DisabledIsByteForByteNoOp checks that a disabled rewriter
// leaves the response — headers and body — exactly as the upstream sent it,
// including a gzip body that stays gzip and an Accept-Encoding that is NOT
// forced.
func TestBodyRewrite_DisabledIsByteForByteNoOp(t *testing.T) {
	t.Parallel()

	gz := gzipBytes(t, []byte("www.facebook.com stays"))
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ae := r.Header.Get("Accept-Encoding"); ae != "identity" {
			t.Errorf("Accept-Encoding = %q, want the client's value untouched when disabled", ae)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", itoa(len(gz)))
		w.Write(gz)
	}))
	t.Cleanup(backend.Close)

	cfg := baseUpstreamConfig("plain", "facebook.test", backend.URL)
	// Enabled stays false.
	u := mustUpstream(t, cfg)
	if u.bodyRewriter != nil {
		t.Fatalf("bodyRewriter is non-nil for a disabled upstream")
	}

	req := httptest.NewRequest(http.MethodGet, "/page", nil)
	req.Host = "facebook.test"
	req.Header.Set("Accept-Encoding", "identity")
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()

	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding changed on the disabled path")
	}
	if !bytes.Equal(body, gz) {
		t.Fatalf("disabled path altered the body bytes")
	}
}

// TestBodyRewrite_NewUpstreamErrors checks the startup validation of §requirement 1.
func TestBodyRewrite_NewUpstreamErrors(t *testing.T) {
	t.Parallel()

	neg := int64(-1)
	tests := []struct {
		name string
		mut  func(*config.BodyRewriteConfig)
	}{
		{"empty_from", func(b *config.BodyRewriteConfig) {
			b.Rules = []config.BodyRewriteRule{{From: "", To: "x"}}
		}},
		{"from_equals_to", func(b *config.BodyRewriteConfig) {
			b.Rules = []config.BodyRewriteRule{{From: "same", To: "same"}}
		}},
		{"negative_max_bytes", func(b *config.BodyRewriteConfig) {
			b.MaxBytes = neg
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseUpstreamConfig("fb", "facebook.test", "https://www.facebook.com")
			cfg.BodyRewrite = config.BodyRewriteConfig{Enabled: true}
			tc.mut(&cfg.BodyRewrite)
			if _, err := NewUpstream(cfg, testSecurity(), discardLogger()); err == nil {
				t.Fatalf("NewUpstream accepted an invalid body_rewrite config")
			}
		})
	}

	t.Run("valid_config_builds", func(t *testing.T) {
		cfg := baseUpstreamConfig("fb", "facebook.test", "https://www.facebook.com")
		cfg.BodyRewrite = config.BodyRewriteConfig{
			Enabled: true,
			Rules:   []config.BodyRewriteRule{{From: "a", To: "b"}},
		}
		u := mustUpstream(t, cfg)
		if u.bodyRewriter == nil {
			t.Fatalf("bodyRewriter is nil for a valid enabled config")
		}
	})

	t.Run("enabled_but_no_effective_rules_is_off", func(t *testing.T) {
		no := false
		cfg := baseUpstreamConfig("fb", "facebook.test", "https://www.facebook.com")
		cfg.BodyRewrite = config.BodyRewriteConfig{Enabled: true, AutoHost: &no}
		u := mustUpstream(t, cfg)
		if u.bodyRewriter != nil {
			t.Fatalf("bodyRewriter should be nil when enabled with no auto-host and no rules")
		}
	})
}

// TestBodyRewrite_StatusGate checks 304 and 206 (and other non-200s) are never
// rewritten, so their framing stays correct.
func TestBodyRewrite_StatusGate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		status int
		setup  func(w http.ResponseWriter)
		want   string // "" means expect an empty/untouched body
	}{
		{
			name:   "304_not_modified",
			status: http.StatusNotModified,
			setup: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusNotModified)
			},
			want: "",
		},
		{
			name:   "206_partial_content",
			status: http.StatusPartialContent,
			setup: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Content-Range", "bytes 0-15/100")
				w.WriteHeader(http.StatusPartialContent)
				io.WriteString(w, "www.facebook.com")
			},
			want: "www.facebook.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				tc.setup(w)
			}))
			t.Cleanup(backend.Close)

			u := mustUpstream(t, fbConfig(t, backend.URL))
			res, body := doGet(t, u, "facebook.test")

			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.status)
			}
			if string(body) != tc.want {
				t.Fatalf("body = %q, want %q (status %d must not be rewritten)", body, tc.want, tc.status)
			}
			if tc.status == http.StatusPartialContent {
				if res.Header.Get("Content-Range") != "bytes 0-15/100" {
					t.Fatalf("Content-Range was altered on a 206")
				}
			}
		})
	}
}

// serveWithHeaders drives a request through u against a backend that sets the
// given response headers (name,value pairs; a repeated name is multi-valued)
// on a response of the given status and content type, and returns the
// client-visible response.
func serveWithHeaders(t *testing.T, cfg *config.UpstreamConfig, status int, contentType string, headerPairs [][2]string) *http.Response {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		for _, p := range headerPairs {
			w.Header().Add(p[0], p[1])
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(backend.Close)

	cfg.Target = backend.URL
	cfg.AllowInsecureUpstream = true
	u := mustUpstream(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/page", nil)
	req.Host = "facebook.test"
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	res := rec.Result()
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

// TestBodyRewrite_HeaderRewriteDefaultSet checks both default headers are
// rewritten, including a multi-valued one.
func TestBodyRewrite_HeaderRewriteDefaultSet(t *testing.T) {
	t.Parallel()

	res := serveWithHeaders(t, fbConfig(t, "http://placeholder"), http.StatusOK, "text/html", [][2]string{
		{"Reporting-Endpoints", `default="https://www.facebook.com/ajax/browser_error_reports/"`},
		{"Report-To", `{"endpoints":[{"url":"https://www.facebook.com/a"}]}`},
		{"Report-To", `{"endpoints":[{"url":"https://facebook.com/b"}]}`},
	})

	if got := res.Header.Get("Reporting-Endpoints"); strings.Contains(got, "facebook.com") || !strings.Contains(got, "facebook.test") {
		t.Fatalf("Reporting-Endpoints = %q, want facebook.com rewritten to facebook.test", got)
	}
	rt := res.Header.Values("Report-To")
	if len(rt) != 2 {
		t.Fatalf("Report-To has %d values, want 2 (multi-value preserved)", len(rt))
	}
	for i, v := range rt {
		if strings.Contains(v, "facebook.com") || !strings.Contains(v, "facebook.test") {
			t.Fatalf("Report-To[%d] = %q, want the host rewritten", i, v)
		}
	}
}

// TestBodyRewrite_HeaderRewriteUnlistedUntouched checks a header not in the
// default set keeps its facebook.com value.
func TestBodyRewrite_HeaderRewriteUnlistedUntouched(t *testing.T) {
	t.Parallel()

	res := serveWithHeaders(t, fbConfig(t, "http://placeholder"), http.StatusOK, "text/html", [][2]string{
		{"X-Some-Other", "https://www.facebook.com/not-listed"},
	})
	if got := res.Header.Get("X-Some-Other"); got != "https://www.facebook.com/not-listed" {
		t.Fatalf("X-Some-Other = %q, want it untouched (not in the rewrite set)", got)
	}
}

// TestBodyRewrite_HeaderRewriteEmptySliceDisables checks a non-nil empty
// rewrite_headers slice turns header rewriting off while body rewriting stays on.
func TestBodyRewrite_HeaderRewriteEmptySliceDisables(t *testing.T) {
	t.Parallel()

	cfg := fbConfig(t, "http://placeholder")
	empty := []string{}
	cfg.BodyRewrite.RewriteHeaders = &empty

	res := serveWithHeaders(t, cfg, http.StatusOK, "text/html", [][2]string{
		{"Report-To", "https://www.facebook.com/x"},
	})
	if got := res.Header.Get("Report-To"); got != "https://www.facebook.com/x" {
		t.Fatalf("Report-To = %q, want it untouched when rewrite_headers is an explicit empty slice", got)
	}
}

// TestBodyRewrite_HeaderRewriteAppliesWhenBodyIsNot checks the header rewrite
// runs even when the body is not rewritten: a 304 (status-gated) and an image
// (content-type-gated) both still get their reporting headers cleaned.
func TestBodyRewrite_HeaderRewriteAppliesWhenBodyIsNot(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		status      int
		contentType string
	}{
		{"304_not_modified", http.StatusNotModified, "text/html"},
		{"image_png", http.StatusOK, "image/png"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := serveWithHeaders(t, fbConfig(t, "http://placeholder"), tc.status, tc.contentType, [][2]string{
				{"Report-To", "https://www.facebook.com/err"},
			})
			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.status)
			}
			if got := res.Header.Get("Report-To"); strings.Contains(got, "facebook.com") || !strings.Contains(got, "facebook.test") {
				t.Fatalf("Report-To = %q, want it rewritten even though the body is not", got)
			}
		})
	}
}

// TestBodyRewrite_HeaderRewriteExcludesCookieAndLocation checks that even when
// a config explicitly names Set-Cookie and Location, this mechanism never
// touches them — they have their own rewrite paths and must not be
// double-rewritten.
func TestBodyRewrite_HeaderRewriteExcludesCookieAndLocation(t *testing.T) {
	t.Parallel()

	cfg := fbConfig(t, "http://placeholder")
	// Point the target at facebook.com so Location's own rewrite path would
	// fire on a same-host redirect; here we assert THIS mechanism does not.
	named := []string{"Set-Cookie", "Location", "Report-To"}
	cfg.BodyRewrite.RewriteHeaders = &named
	// Turn off Location's own rewriting and cookie passthrough so any change
	// we see could only come from the header rewriter under test.
	cfg.RewriteLocation = false
	cfg.Cookies = config.CookieConfig{PassSetCookie: true}

	res := serveWithHeaders(t, cfg, http.StatusOK, "text/html", [][2]string{
		{"Set-Cookie", "sid=1; Domain=www.facebook.com; Path=/"},
		{"Location", "https://www.facebook.com/next"},
		{"Report-To", "https://www.facebook.com/err"},
	})

	if got := res.Header.Get("Set-Cookie"); !strings.Contains(got, "www.facebook.com") {
		t.Fatalf("Set-Cookie = %q, want www.facebook.com untouched by the header rewriter", got)
	}
	if got := res.Header.Get("Location"); got != "https://www.facebook.com/next" {
		t.Fatalf("Location = %q, want it untouched by the header rewriter", got)
	}
	// The one legitimately-listed header still gets rewritten, proving the
	// exclusion is targeted, not a blanket disable.
	if got := res.Header.Get("Report-To"); !strings.Contains(got, "facebook.test") {
		t.Fatalf("Report-To = %q, want it rewritten", got)
	}
}

// TestBodyRewrite_ConfiguredHostsExpandBothForms checks that a
// body_rewrite.hosts entry is expanded into both the bare and the "www." form
// however it is written, so one line of config catches every occurrence of a
// domain this upstream does not itself target.
func TestBodyRewrite_ConfiguredHostsExpandBothForms(t *testing.T) {
	t.Parallel()

	for _, written := range []string{"instagram.com", "www.instagram.com", "  Instagram.COM "} {
		t.Run(written, func(t *testing.T) {
			br, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test",
				config.BodyRewriteConfig{
					Enabled: true,
					Hosts:   []config.BodyRewriteHost{{From: written, To: "instagram.test"}},
				})
			if err != nil {
				t.Fatalf("compileBodyRewriter error = %v", err)
			}
			if br == nil {
				t.Fatalf("rewriter is nil; hosts entry produced no rule")
			}

			got := br.replacer.Replace(`<a href="https://www.instagram.com/a"> and bare instagram.com/b`)
			if strings.Contains(got, "instagram.com") {
				t.Fatalf("an instagram.com form survived: %q", got)
			}
			if !strings.Contains(got, "https://instagram.test/a") {
				t.Fatalf("www.instagram.com not rewritten: %q", got)
			}
			if !strings.Contains(got, "instagram.test/b") {
				t.Fatalf("bare instagram.com not rewritten: %q", got)
			}
			// The upstream's own auto-host rules must still apply alongside.
			if got := br.replacer.Replace("www.facebook.com"); got != "facebook.test" {
				t.Fatalf("auto-host rule lost when hosts is set: %q", got)
			}
		})
	}

	t.Run("hosts_alone_without_auto_host", func(t *testing.T) {
		off := false
		br, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test",
			config.BodyRewriteConfig{
				Enabled:  true,
				AutoHost: &off,
				Hosts:    []config.BodyRewriteHost{{From: "instagram.com", To: "instagram.test"}},
			})
		if err != nil {
			t.Fatalf("compileBodyRewriter error = %v", err)
		}
		if br == nil {
			t.Fatalf("rewriter is nil; a hosts entry alone must enable rewriting")
		}
		if got := br.replacer.Replace("www.facebook.com and instagram.com"); got != "www.facebook.com and instagram.test" {
			t.Fatalf("got %q: auto_host off must leave the target host alone while hosts still applies", got)
		}
	})

	t.Run("longest_from_still_wins", func(t *testing.T) {
		// cdn.instagram.com must not be half-rewritten by the shorter
		// instagram.com rule.
		br, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test",
			config.BodyRewriteConfig{
				Enabled: true,
				Hosts: []config.BodyRewriteHost{
					{From: "instagram.com", To: "instagram.test"},
					{From: "cdn.instagram.com", To: "cdn.instagram.test"},
				},
			})
		if err != nil {
			t.Fatalf("compileBodyRewriter error = %v", err)
		}
		if got := br.replacer.Replace("cdn.instagram.com"); got != "cdn.instagram.test" {
			t.Fatalf("got %q, want the longer rule to win", got)
		}
	})

	t.Run("malformed_entries_are_startup_errors", func(t *testing.T) {
		for name, h := range map[string]config.BodyRewriteHost{
			"empty_from": {From: "", To: "instagram.test"},
			"empty_to":   {From: "instagram.com", To: ""},
			"from_eq_to": {From: "instagram.test", To: "instagram.test"},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test",
					config.BodyRewriteConfig{Enabled: true, Hosts: []config.BodyRewriteHost{h}})
				if err == nil {
					t.Fatalf("compileBodyRewriter(%+v) = nil error, want a startup error", h)
				}
				if !strings.Contains(err.Error(), "body_rewrite.hosts[0]") {
					t.Fatalf("error %q does not name the offending key", err)
				}
			})
		}
	})
}

// fbRewriter builds a facebook-style *bodyRewriter directly (auto-host off,
// explicit host rules) for unit-level tests that call apply without a full
// request round-trip. mut may adjust the config (e.g. MaxBytes) before compile.
func fbRewriter(t *testing.T, mut func(*config.BodyRewriteConfig)) *bodyRewriter {
	t.Helper()
	off := false
	cfg := config.BodyRewriteConfig{
		Enabled:  true,
		AutoHost: &off,
		Rules: []config.BodyRewriteRule{
			{From: "www.facebook.com", To: "facebook.test"},
			{From: "facebook.com", To: "facebook.test"},
		},
	}
	if mut != nil {
		mut(&cfg)
	}
	br, err := compileBodyRewriter("fb", mustURL(t, "https://www.facebook.com"), "facebook.test", cfg)
	if err != nil {
		t.Fatalf("compileBodyRewriter error = %v", err)
	}
	if br == nil {
		t.Fatalf("rewriter is nil")
	}
	return br
}

// textRes builds a 200 text/html response whose body is bodyR, with an outbound
// GET request attached (apply reads res.Request.Method).
func textRes(body io.ReadCloser, hdr http.Header) *http.Response {
	if hdr == nil {
		hdr = http.Header{}
	}
	if hdr.Get("Content-Type") == "" {
		hdr.Set("Content-Type", "text/html")
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     hdr,
		Body:       body,
		Request:    httptest.NewRequest(http.MethodGet, "/", nil),
	}
}

func drain(t *testing.T, res *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("reading rewritten body: %v", err)
	}
	res.Body.Close()
	return b
}

// perReadChunks is a ReadCloser that returns exactly one chunk per Read call,
// forcing the proxy's buffering to span multiple reads. This makes the
// cross-chunk straddle deterministic instead of relying on two loopback
// flushes failing to coalesce.
type perReadChunks struct {
	chunks [][]byte
	i      int
}

func (c *perReadChunks) Read(p []byte) (int, error) {
	if c.i >= len(c.chunks) {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[c.i])
	if n < len(c.chunks[c.i]) {
		// p was smaller than the chunk; keep the remainder for the next Read.
		c.chunks[c.i] = c.chunks[c.i][n:]
		return n, nil
	}
	c.i++
	return n, nil
}

func (c *perReadChunks) Close() error { return nil }

// TestBodyRewrite_CrossChunkStraddle proves apply buffers the whole body before
// replacing, so a match split across two separate reads is still applied. A
// per-read replacer would never form "facebook.com" and would fail this.
func TestBodyRewrite_CrossChunkStraddle(t *testing.T) {
	t.Parallel()

	br := fbRewriter(t, nil)
	body := &perReadChunks{chunks: [][]byte{
		[]byte("<a href=https://www.faceb"),
		[]byte("ook.com/x>link</a>"),
	}}
	res := textRes(body, nil)

	br.apply(context.Background(), discardLogger(), res)
	got := string(drain(t, res))

	if !strings.Contains(got, "https://facebook.test/x") {
		t.Fatalf("straddled host was not rewritten across reads; got %q", got)
	}
	if strings.Contains(got, "facebook.com") {
		t.Fatalf("original host still present after rewrite: %q", got)
	}
}

// TestBodyRewrite_CorruptGzipRestoresOriginal locks the restore path: a body
// labelled gzip but not decodable is relayed byte-for-byte with its gzip
// encoding and status intact, and a warning is logged.
func TestBodyRewrite_CorruptGzipRestoresOriginal(t *testing.T) {
	t.Parallel()

	br := fbRewriter(t, nil)
	garbage := []byte("\x1f\x8b not really gzip, mentions www.facebook.com here")

	hdr := http.Header{}
	hdr.Set("Content-Type", "text/html")
	hdr.Set("Content-Encoding", "gzip")
	res := textRes(io.NopCloser(bytes.NewReader(append([]byte(nil), garbage...))), hdr)

	var logbuf bytes.Buffer
	logger := slogText(&logbuf)
	br.apply(context.Background(), logger, res)

	got := drain(t, res)
	if !bytes.Equal(got, garbage) {
		t.Fatalf("corrupt gzip body was altered:\n got %q\nwant %q", got, garbage)
	}
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip preserved on restore", res.Header.Get("Content-Encoding"))
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status changed to %d on restore", res.StatusCode)
	}
	if !strings.Contains(logbuf.String(), "level=WARN") {
		t.Fatalf("expected a WARN log on gzip decode failure; got %q", logbuf.String())
	}
}

// TestBodyRewrite_ZipBombDecompressedOverCapPassedThrough checks a gzip body
// whose DECOMPRESSED size exceeds MaxBytes (but whose compressed size does not)
// is relayed untouched — the cap is enforced on the decompressed stream, so a
// small payload cannot be inflated past the memory bound.
func TestBodyRewrite_ZipBombDecompressedOverCapPassedThrough(t *testing.T) {
	t.Parallel()

	// Highly repetitive: large decompressed, tiny compressed.
	plain := bytes.Repeat([]byte("www.facebook.com "), 4000) // ~68 KiB
	gz := gzipBytes(t, plain)
	if int64(len(gz)) >= int64(len(plain)) {
		t.Fatalf("test setup: gzip did not shrink the payload")
	}

	// Cap sits above the compressed size but far below the decompressed size,
	// so the compressed read fits and the decompressed read is what trips.
	cap := int64(len(gz)) + 64
	if cap >= int64(len(plain)) {
		t.Fatalf("test setup: cap %d not below decompressed size %d", cap, len(plain))
	}
	br := fbRewriter(t, func(c *config.BodyRewriteConfig) { c.MaxBytes = cap })

	hdr := http.Header{}
	hdr.Set("Content-Type", "text/html")
	hdr.Set("Content-Encoding", "gzip")
	res := textRes(io.NopCloser(bytes.NewReader(gz)), hdr)

	var logbuf bytes.Buffer
	br.apply(context.Background(), slogText(&logbuf), res)

	got := drain(t, res)
	if !bytes.Equal(got, gz) {
		t.Fatalf("zip-bomb body was not passed through as the original gzip bytes")
	}
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip preserved on passthrough", res.Header.Get("Content-Encoding"))
	}
}

// TestBodyRewrite_ConcurrentSharedRewriter runs many goroutines through one
// shared *bodyRewriter on gzip bodies, under -race, to prove the compiled
// rewriter holds no per-request mutable state.
func TestBodyRewrite_ConcurrentSharedRewriter(t *testing.T) {
	t.Parallel()

	br := fbRewriter(t, nil)
	plain := []byte(strings.Repeat("x", 100) + " www.facebook.com and facebook.com " + strings.Repeat("y", 100))
	want := bytes.ReplaceAll(plain, []byte("www.facebook.com"), []byte("facebook.test"))
	want = bytes.ReplaceAll(want, []byte("facebook.com"), []byte("facebook.test"))
	gz := gzipBytes(t, plain)

	const n = 64
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			hdr := http.Header{}
			hdr.Set("Content-Type", "text/html")
			hdr.Set("Content-Encoding", "gzip")
			res := textRes(io.NopCloser(bytes.NewReader(gz)), hdr)
			br.apply(context.Background(), discardLogger(), res)
			got, err := io.ReadAll(res.Body)
			if err != nil {
				t.Errorf("read: %v", err)
				return
			}
			if !bytes.Equal(got, want) {
				t.Errorf("concurrent rewrite mismatch")
			}
		}()
	}
	wg.Wait()
}

// slogText builds a text slog.Logger writing to w at debug level, so tests can
// assert on emitted warnings.
func slogText(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// TestBodyRewrite_ClientAwareEncoding is the D2-1 regression: on every response
// path the client must never receive a Content-Encoding it did not offer. The
// proxy forces gzip upstream only when the client itself accepts gzip; a
// client that offered only identity or br must get an identity response, even
// on a passthrough path (image, over-cap) where the upstream body is relayed
// verbatim.
func TestBodyRewrite_ClientAwareEncoding(t *testing.T) {
	t.Parallel()

	// A well-behaved backend: it honours the Accept-Encoding the proxy sends
	// (gzip only if gzip was requested) and serves one of three bodies by path.
	textBody := []byte(strings.Repeat("ok ", 50) + "see www.facebook.com here")
	bigBody := []byte(strings.Repeat("www.facebook.com padding ", 4000)) // compresses tiny, decompresses huge
	pngBody := append([]byte{0x89, 'P', 'N', 'G'}, []byte(" www.facebook.com ")...)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gzipReq := strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
		var body []byte
		switch r.URL.Path {
		case "/text":
			w.Header().Set("Content-Type", "text/html")
			body = textBody
		case "/big":
			w.Header().Set("Content-Type", "text/html")
			body = bigBody
		case "/png":
			w.Header().Set("Content-Type", "image/png")
			body = pngBody
		}
		if gzipReq {
			gz := gzipBytes(t, body)
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", itoa(len(gz)))
			w.Write(gz)
			return
		}
		w.Header().Set("Content-Length", itoa(len(body)))
		w.Write(body)
	}))
	t.Cleanup(backend.Close)

	cfg := fbConfig(t, backend.URL)
	cfg.BodyRewrite.MaxBytes = 2048 // /big exceeds this once decoded
	u := mustUpstream(t, cfg)

	clients := []struct {
		name       string
		accept     string // inbound client Accept-Encoding; "" means header absent
		allowsGzip bool
	}{
		{"gzip", "gzip", true},
		{"identity", "identity", false},
		{"absent", "", true},
		{"br_only", "br", false},
		{"gzip_q0", "gzip;q=0, identity", false},
	}
	paths := []string{"/text", "/big", "/png"}

	for _, c := range clients {
		for _, path := range paths {
			t.Run(c.name+path, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Host = "facebook.test"
				if c.accept != "" {
					req.Header.Set("Accept-Encoding", c.accept)
				}
				rec := httptest.NewRecorder()
				u.ServeHTTP(rec, req)
				res := rec.Result()
				body, _ := io.ReadAll(res.Body)
				res.Body.Close()

				enc := res.Header.Get("Content-Encoding")
				// The core invariant: never an encoding the client did not offer.
				if enc == "gzip" && !c.allowsGzip {
					t.Fatalf("client %q got Content-Encoding gzip it did not offer (path %s)", c.accept, path)
				}
				if enc != "" && enc != "gzip" {
					t.Fatalf("unexpected Content-Encoding %q", enc)
				}
				// If identity reached the client, it must be readable as such:
				// a gzip magic prefix under no/identity encoding is corruption.
				if enc == "" && bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
					t.Fatalf("client %q got gzip bytes under identity encoding (path %s)", c.accept, path)
				}
				if res.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", res.StatusCode)
				}
			})
		}
	}
}

// TestBodyRewrite_HeadNotRewritten checks a HEAD response keeps its upstream
// Content-Length (§7.2) and is not zeroed by buffering, while header rewriting
// still applies.
func TestBodyRewrite_HeadNotRewritten(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// The GET representation would be 12345 bytes; a HEAD advertises that.
		w.Header().Set("Content-Length", "12345")
		w.Header().Set("Report-To", "https://www.facebook.com/err")
		// net/http suppresses the body for a HEAD automatically.
	}))
	t.Cleanup(backend.Close)

	u := mustUpstream(t, fbConfig(t, backend.URL))
	req := httptest.NewRequest(http.MethodHead, "/page", nil)
	req.Host = "facebook.test"
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()

	if cl := res.Header.Get("Content-Length"); cl != "12345" {
		t.Fatalf("HEAD Content-Length = %q, want 12345 passed through (§7.2)", cl)
	}
	if len(body) != 0 {
		t.Fatalf("HEAD response gained %d body bytes", len(body))
	}
	// Header rewriting still runs on a HEAD.
	if got := res.Header.Get("Report-To"); !strings.Contains(got, "facebook.test") {
		t.Fatalf("Report-To = %q, want it rewritten on a HEAD", got)
	}
}

// TestBodyRewrite_RewrittenBodyWithdrawsRangeValidators checks a body that is
// actually rewritten has Accept-Ranges removed and a strong ETag weakened, so a
// later Range request cannot splice original bytes onto the rewritten output.
func TestBodyRewrite_RewrittenBodyWithdrawsRangeValidators(t *testing.T) {
	t.Parallel()

	t.Run("rewritten_response", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("ETag", `"strong-v1"`)
			io.WriteString(w, "go to www.facebook.com")
		}))
		t.Cleanup(backend.Close)

		u := mustUpstream(t, fbConfig(t, backend.URL))
		res, body := doGet(t, u, "facebook.test")

		if !strings.Contains(string(body), "facebook.test") {
			t.Fatalf("precondition: body was not rewritten: %q", body)
		}
		if res.Header.Get("Accept-Ranges") != "" {
			t.Fatalf("Accept-Ranges = %q, want it withdrawn on a rewritten body", res.Header.Get("Accept-Ranges"))
		}
		if et := res.Header.Get("ETag"); et != `W/"strong-v1"` {
			t.Fatalf("ETag = %q, want it weakened to W/\"strong-v1\"", et)
		}
	})

	t.Run("passthrough_response_keeps_validators", func(t *testing.T) {
		// An image is passed through untouched, so its validators must survive.
		raw := []byte("\x89PNG not rewritten")
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("ETag", `"img-v1"`)
			w.Write(raw)
		}))
		t.Cleanup(backend.Close)

		u := mustUpstream(t, fbConfig(t, backend.URL))
		res, _ := doGet(t, u, "facebook.test")

		if res.Header.Get("Accept-Ranges") != "bytes" {
			t.Fatalf("Accept-Ranges was withdrawn on a passthrough body")
		}
		if res.Header.Get("ETag") != `"img-v1"` {
			t.Fatalf("ETag was altered on a passthrough body")
		}
	})
}

// TestBodyRewrite_SubdomainAutoPairs covers the P6 addition: with subdomains on
// and auto_host on, the registrable suffix is mapped to the local domain, so the
// substring replacer folds every sub.<suffix> occurrence to sub.<local> — that
// substring behaviour IS the whole-domain mechanism. Third-party hosts are left
// byte-identical, and the known aljazeera.network false positive is pinned, not
// fixed (there is no word-boundary notion in a substring replacer).
func TestBodyRewrite_SubdomainAutoPairs(t *testing.T) {
	t.Parallel()

	br, err := compileBodyRewriter("aj", mustURL(t, "https://www.aljazeera.net"), "aljazeera.colasloth.com",
		config.BodyRewriteConfig{Enabled: true}, "aljazeera.net")
	if err != nil {
		t.Fatalf("compileBodyRewriter error = %v", err)
	}
	if br == nil {
		t.Fatal("rewriter is nil; the auto-host pairs should have produced rules")
	}

	in := `a=https://askaj-api.aljazeera.net/x b=api.aljazeera.net c=https:\/\/www.aljazeera.net d=https://aja.ws e=https://ajplus.net f=https://cdn.cookielaw.org g=aljazeera.network`
	want := `a=https://askaj-api.aljazeera.colasloth.com/x b=api.aljazeera.colasloth.com c=https:\/\/aljazeera.colasloth.com d=https://aja.ws e=https://ajplus.net f=https://cdn.cookielaw.org g=aljazeera.colasloth.comwork`

	if got := br.replacer.Replace(in); got != want {
		t.Fatalf("subdomain auto-pair rewrite mismatch:\n got = %q\nwant = %q", got, want)
	}

	// Third-party hosts must survive untouched on their own, too.
	for _, host := range []string{"https://aja.ws", "https://ajplus.net", "https://cdn.cookielaw.org"} {
		if got := br.replacer.Replace(host); got != host {
			t.Errorf("third-party host %q was altered to %q", host, got)
		}
	}
}
