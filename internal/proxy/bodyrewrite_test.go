package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

// TestBodyRewrite_CrossChunkStraddle proves buffering fixes a match split
// across two upstream write flushes — the whole reason not to stream a
// bytes.Replace.
func TestBodyRewrite_CrossChunkStraddle(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fl, ok := w.(http.Flusher)
		if !ok {
			t.Errorf("backend ResponseWriter is not a Flusher")
			return
		}
		// "www.facebook.com" straddles the two flushes.
		io.WriteString(w, "<a href=https://www.faceb")
		fl.Flush()
		io.WriteString(w, "ook.com/x>link</a>")
		fl.Flush()
	}))
	t.Cleanup(backend.Close)

	u := mustUpstream(t, fbConfig(t, backend.URL))
	_, body := doGet(t, u, "facebook.test")

	if !strings.Contains(string(body), "https://facebook.test/x") {
		t.Fatalf("straddled host was not rewritten; got %q", body)
	}
	if strings.Contains(string(body), "facebook.com") {
		t.Fatalf("original host still present after rewrite: %q", body)
	}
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
