package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/local/go-proxy/internal/logging"
	"github.com/local/go-proxy/internal/proxy"
	"github.com/local/go-proxy/internal/reqctx"
)

// ------------------------------------------------------------------ helpers

// errBody is the §11.2 JSON error shape, as a client sees it.
type errBody struct {
	Error     string `json:"error"`
	RequestID string `json:"request_id"`
}

func decodeErrBody(t *testing.T, body []byte) errBody {
	t.Helper()
	var e errBody
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("error body is not JSON (%v): %q", err, body)
	}
	return e
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// jsonLogger returns a logger writing JSON into buf at debug level.
func jsonLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// accessLine returns the single emitted access log record.
func accessLine(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var found map[string]any
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON (%v): %q", err, line)
		}
		if rec["msg"] == "access" {
			found = rec
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want exactly one access log line, got %d in:\n%s", n, buf.String())
	}
	return found
}

// fakeRW is a bare ResponseWriter that records exactly what the §10.1 wrapper
// forwarded to it: every WriteHeader code in order, the body, and the flushes.
type fakeRW struct {
	hdr     http.Header
	codes   []int
	body    bytes.Buffer
	flushes int
}

func newFakeRW() *fakeRW { return &fakeRW{hdr: make(http.Header)} }

func (f *fakeRW) Header() http.Header         { return f.hdr }
func (f *fakeRW) WriteHeader(code int)        { f.codes = append(f.codes, code) }
func (f *fakeRW) Write(p []byte) (int, error) { return f.body.Write(p) }
func (f *fakeRW) Flush()                      { f.flushes++ }

// okHandler records that it ran and answers 200.
func okHandler(ran *bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*ran = true
		w.WriteHeader(http.StatusOK)
	})
}

// ------------------------------------------------------------------ T-SRV-01

func TestChain_Ordering(t *testing.T) {
	t.Run("mw[0] is outermost", func(t *testing.T) {
		var order []string
		mark := func(name string) Middleware {
			return func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					order = append(order, "enter:"+name)
					next.ServeHTTP(w, r)
					order = append(order, "exit:"+name)
				})
			}
		}
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "handler")
		}), mark("a"), mark("b"), mark("c"))

		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

		want := []string{"enter:a", "enter:b", "enter:c", "handler", "exit:c", "exit:b", "exit:a"}
		if fmt.Sprint(order) != fmt.Sprint(want) {
			t.Fatalf("order = %v, want %v", order, want)
		}
	})

	t.Run("an outer middleware can short-circuit an inner one", func(t *testing.T) {
		inner := false
		stop := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			})
		}
		h := Chain(okHandler(&inner), stop)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if inner {
			t.Fatal("inner handler ran although the outer middleware answered")
		}
		if rec.Code != http.StatusTeapot {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusTeapot)
		}
	})

	t.Run("nil middleware is skipped and an empty chain is the handler", func(t *testing.T) {
		ran := false
		h := Chain(okHandler(&ran), nil)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		if !ran {
			t.Fatal("handler did not run through a nil middleware")
		}
		ran = false
		Chain(okHandler(&ran)).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		if !ran {
			t.Fatal("Chain with no middleware must return the handler unchanged")
		}
	})
}

// ------------------------------------------------------------------ T-SRV-02

func TestAdmission_ConstantTimeAndStatus(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")

	cases := []struct {
		name   string
		header string
		set    bool
		want   int
	}{
		{name: "correct secret passes", header: string(secret), set: true, want: http.StatusOK},
		{name: "same length wrong secret", header: "0123456789abcdef0123456789abcdeF", set: true, want: http.StatusForbidden},
		{name: "prefix of the secret", header: "0123456789abcdef", set: true, want: http.StatusForbidden},
		{name: "longer than the secret", header: string(secret) + "x", set: true, want: http.StatusForbidden},
		{name: "empty header", header: "", set: true, want: http.StatusForbidden},
		{name: "missing header", set: false, want: http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routed := false
			h := Chain(okHandler(&routed), RequestID(), Admission(secret))

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.set {
				req.Header.Set("X-Proxy-Auth", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusOK {
				if !routed {
					t.Fatal("an admitted request never reached the router")
				}
				if got := req.Header.Get("X-Proxy-Auth"); got != "" {
					t.Fatalf("X-Proxy-Auth must be deleted before forwarding, got %q", got)
				}
				return
			}

			// T-SRV-02: rejection happens BEFORE routing, so an attacker
			// cannot probe which local domains exist (§3.2).
			if routed {
				t.Fatal("a rejected request reached the router")
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q, want application/json", ct)
			}
			body := decodeErrBody(t, rec.Body.Bytes())
			if body.Error != string(proxy.CodeUnauthorized) {
				t.Fatalf("error code = %q, want %q", body.Error, proxy.CodeUnauthorized)
			}
			if body.RequestID == "" {
				t.Fatal("the 403 body carries no request_id")
			}
		})
	}

	t.Run("an unconfigured secret admits nothing", func(t *testing.T) {
		routed := false
		h := Chain(okHandler(&routed), Admission(nil))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusForbidden || routed {
			t.Fatalf("status = %d routed = %v, want 403 and no routing", rec.Code, routed)
		}
	})

	t.Run("the comparison is structurally crypto/subtle.ConstantTimeCompare (static assertion, not timing)", func(t *testing.T) {
		// Timing flatness itself is not observable from a Go unit test: the
		// scheduler, the GC and the machine's own noise swamp the handful of
		// nanoseconds a byte-wise early return would save, so a timing
		// assertion would be either flaky or vacuous. The strongest check
		// available is therefore structural — the shape of the comparison in
		// the AST of the function that performs it.
		//
		// It is deliberately an AST check and not a text search. go/parser is
		// called without ParseComments, so no comment is part of the tree:
		// the doc comment on Admission names ConstantTimeCompare, and a text
		// search over the file would stay green with the real call replaced
		// by bytes.Equal.
		audit := auditSecretComparison(t, "middleware.go", "admitted")

		if !audit.usesConstantTime {
			t.Error("admitted() does not call subtle.ConstantTimeCompare: the secret comparison is not constant time")
		}
		for _, weak := range audit.weak {
			t.Errorf("admitted() compares secret material unsafely: %s", weak)
		}

		// And the layer that enforces admission must be the one calling it,
		// so the check cannot be satisfied by an unreachable helper.
		if !functionCalls(t, "middleware.go", "Admission", "admitted") {
			t.Error("Admission() does not call admitted(): the audited comparison is not on the request path")
		}

		// The equal-length dummy keeps the compare doing the same work for a
		// header of any length.
		want := []byte("secret-value")
		dummy := make([]byte, len(want))
		if !admitted(want, dummy, "secret-value") {
			t.Fatal("the correct secret was rejected")
		}
		if admitted(want, dummy, "secret-valuX") || admitted(want, dummy, "s") || admitted(want, dummy, "") {
			t.Fatal("a wrong secret was admitted")
		}
	})
}

// secretComparisonAudit is the result of statically inspecting one function
// for the way it compares secret material.
type secretComparisonAudit struct {
	usesConstantTime bool
	weak             []string
}

// auditSecretComparison parses filename and reports how funcName compares
// secrets. Comments are not parsed, so nothing a comment says can influence
// the result.
func auditSecretComparison(t *testing.T, filename, funcName string) secretComparisonAudit {
	t.Helper()

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	decl := findFunc(t, file, filename, funcName)

	var audit secretComparisonAudit
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			switch name := calleeName(node.Fun); name {
			case "subtle.ConstantTimeCompare":
				audit.usesConstantTime = true
			case "bytes.Equal", "bytes.Compare", "bytes.EqualFold",
				"strings.Compare", "strings.EqualFold", "strings.HasPrefix":
				audit.weak = append(audit.weak, name+" short-circuits on the first differing byte")
			}
		case *ast.BinaryExpr:
			if node.Op != token.EQL && node.Op != token.NEQ {
				return true
			}
			// A comparison is acceptable only when both sides are plainly
			// scalar: a length, an integer literal, nil, or the int that
			// ConstantTimeCompare itself returns. Anything else — notably
			// string(secret) == got — is a short-circuiting comparison of
			// the secret.
			if !scalarOperand(node.X) || !scalarOperand(node.Y) {
				audit.weak = append(audit.weak,
					fmt.Sprintf("%s is a direct comparison of non-scalar operands", exprText(fset, node)))
			}
		}
		return true
	})
	return audit
}

// functionCalls reports whether funcName's body contains a call to callee.
func functionCalls(t *testing.T, filename, funcName, callee string) bool {
	t.Helper()

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	decl := findFunc(t, file, filename, funcName)

	found := false
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && calleeName(call.Fun) == callee {
			found = true
		}
		return !found
	})
	return found
}

func findFunc(t *testing.T, file *ast.File, filename, funcName string) *ast.FuncDecl {
	t.Helper()
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == funcName && fd.Body != nil {
			return fd
		}
	}
	t.Fatalf("no func %s in %s", funcName, filename)
	return nil
}

// calleeName renders the callee of a call as "pkg.Name" or "Name".
func calleeName(fun ast.Expr) string {
	switch v := fun.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if x, ok := v.X.(*ast.Ident); ok {
			return x.Name + "." + v.Sel.Name
		}
		return v.Sel.Name
	}
	return ""
}

// scalarOperand reports whether e is obviously an integer-ish value rather
// than secret material.
func scalarOperand(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Kind == token.INT
	case *ast.Ident:
		return v.Name == "nil" || v.Name == "true" || v.Name == "false"
	case *ast.CallExpr:
		switch calleeName(v.Fun) {
		case "len", "cap", "subtle.ConstantTimeCompare", "subtle.ConstantTimeEq", "subtle.ConstantTimeByteEq":
			return true
		}
	}
	return false
}

func exprText(fset *token.FileSet, e ast.Expr) string {
	var b strings.Builder
	if err := printer.Fprint(&b, fset, e); err != nil {
		return "<unprintable expression>"
	}
	return b.String()
}

// ------------------------------------------------------------------ T-SRV-03

func TestRequestID_ReuseAndGenerate(t *testing.T) {
	cases := []struct {
		name    string
		inbound []string
		reused  bool
	}{
		{name: "valid token reused", inbound: []string{"abc-123_X.y"}, reused: true},
		{name: "single character reused", inbound: []string{"a"}, reused: true},
		{name: "missing header generates", inbound: nil},
		{name: "empty value generates", inbound: []string{""}},
		{name: "invalid character generates", inbound: []string{"not a token"}},
		{name: "control character generates", inbound: []string{"ab\ncd"}},
		{name: "over 128 characters generates", inbound: []string{strings.Repeat("a", 129)}},
		{name: "several header lines generate", inbound: []string{"aaa", "bbb"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seenHeader, seenCtx string
			h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenHeader = r.Header.Get("X-Request-Id")
				seenCtx = reqctx.From(r.Context()).RequestID
				if n := len(r.Header.Values("X-Request-Id")); n != 1 {
					t.Errorf("upstream would see %d X-Request-Id values, want 1", n)
				}
				w.WriteHeader(http.StatusOK)
			}), RequestID())

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, v := range tc.inbound {
				req.Header.Add("X-Request-Id", v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if seenHeader == "" || seenCtx == "" {
				t.Fatal("no request ID reached the handler")
			}
			if seenHeader != seenCtx {
				t.Fatalf("header %q and context %q disagree", seenHeader, seenCtx)
			}
			// Always set on the response, exactly once (§10.3, T-INT-24).
			got := rec.Header().Values("X-Request-Id")
			if len(got) != 1 || got[0] != seenCtx {
				t.Fatalf("response X-Request-Id = %v, want exactly [%s]", got, seenCtx)
			}

			if tc.reused {
				if seenCtx != tc.inbound[0] {
					t.Fatalf("inbound %q was not reused, got %q", tc.inbound[0], seenCtx)
				}
				return
			}
			if len(tc.inbound) > 0 && seenCtx == tc.inbound[0] {
				t.Fatalf("invalid inbound %q was reused", tc.inbound[0])
			}
			if len(seenCtx) != 32 {
				t.Fatalf("generated ID %q is not 16 hex-encoded random bytes", seenCtx)
			}
		})
	}

	t.Run("the published Info carries the client facts", func(t *testing.T) {
		var info *reqctx.Info
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info = reqctx.From(r.Context())
			// The same Info must be visible to every later layer.
			if again := reqctx.From(r.Context()); again != info {
				t.Error("reqctx.From returned two different Info values")
			}
		}), RequestID())

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "HTTPBIN.TEST:443"
		req.Header.Set("X-Forwarded-Proto", "http")
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
		h.ServeHTTP(httptest.NewRecorder(), req)

		if info.ClientHost != "httpbin.test" {
			t.Errorf("ClientHost = %q, want httpbin.test", info.ClientHost)
		}
		if info.ClientProto != "http" {
			t.Errorf("ClientProto = %q, want http", info.ClientProto)
		}
		if info.ClientIP != "203.0.113.9" {
			t.Errorf("ClientIP = %q, want 203.0.113.9", info.ClientIP)
		}
		if info.Start.IsZero() {
			t.Error("Start was not set")
		}
	})

	t.Run("generated IDs are unique", func(t *testing.T) {
		seen := make(map[string]bool, 64)
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := reqctx.From(r.Context()).RequestID
			if seen[id] {
				t.Errorf("duplicate generated request ID %q", id)
			}
			seen[id] = true
		}), RequestID())
		for i := 0; i < 64; i++ {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		}
	})
}

// ------------------------------------------------------------------ T-SRV-04

func TestBodyLimit_ContentLengthPrecheck(t *testing.T) {
	const max = 16

	t.Run("declared length over the limit is 413 before the handler runs", func(t *testing.T) {
		ran := false
		h := Chain(okHandler(&ran), RequestID(), BodyLimit(max))

		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", max+1)))
		if req.ContentLength != max+1 {
			t.Fatalf("fixture: ContentLength = %d, want %d", req.ContentLength, max+1)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if ran {
			t.Fatal("the handler ran although the declared body is over the limit")
		}
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		if got := rec.Header().Get("Connection"); got != "close" {
			t.Fatalf("Connection = %q, want close (the body was never drained)", got)
		}
		body := decodeErrBody(t, rec.Body.Bytes())
		if body.Error != string(proxy.CodeBodyTooLarge) {
			t.Fatalf("error code = %q, want %q", body.Error, proxy.CodeBodyTooLarge)
		}
		if body.RequestID == "" {
			t.Fatal("the 413 body carries no request_id")
		}
		// The body was not read: the reader still holds everything.
		if n, _ := io.Copy(io.Discard, req.Body); n != max+1 {
			t.Fatalf("the body was consumed: %d bytes left, want %d", n, max+1)
		}
	})

	t.Run("declared length at the limit is forwarded", func(t *testing.T) {
		var got []byte
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read body: %v", err)
			}
			got = b
		}), RequestID(), BodyLimit(max))

		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", max)))
		h.ServeHTTP(httptest.NewRecorder(), req)
		if len(got) != max {
			t.Fatalf("handler read %d bytes, want %d", len(got), max)
		}
	})

	t.Run("a limit of zero disables the layer", func(t *testing.T) {
		var n int64
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _ = io.Copy(io.Discard, r.Body)
		}), RequestID(), BodyLimit(0))
		h.ServeHTTP(httptest.NewRecorder(),
			httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", 1024))))
		if n != 1024 {
			t.Fatalf("read %d bytes, want 1024", n)
		}
	})
}

// ------------------------------------------------------------------ T-SRV-05

func TestBodyLimit_ChunkedMidStream(t *testing.T) {
	const max = 8

	var (
		readErr error
		info    *reqctx.Info
	)
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info = reqctx.From(r.Context())
		_, readErr = io.ReadAll(r.Body)
	}), RequestID(), BodyLimit(max))

	// A body of unknown length: httptest.NewRequest leaves ContentLength at
	// -1 for a reader it cannot measure, which is the chunked case.
	body := struct{ io.Reader }{strings.NewReader(strings.Repeat("y", max*4))}
	req := httptest.NewRequest(http.MethodPost, "/", body)
	if req.ContentLength != -1 {
		t.Fatalf("fixture: ContentLength = %d, want -1 (unknown length)", req.ContentLength)
	}
	h.ServeHTTP(httptest.NewRecorder(), req)

	var maxErr *http.MaxBytesError
	if !errors.As(readErr, &maxErr) {
		t.Fatalf("body read error = %v, want *http.MaxBytesError", readErr)
	}
	if maxErr.Limit != max {
		t.Fatalf("MaxBytesError.Limit = %d, want %d", maxErr.Limit, max)
	}
	if !info.BodyLimitExceeded.Load() {
		t.Fatal("reqctx BodyLimitExceeded was not set by the mid-stream overflow")
	}
}

// ------------------------------------------------------------------ T-SRV-06

func TestUpgradeGuard_RejectsNonWebsocket(t *testing.T) {
	cases := []struct {
		name    string
		upgrade []string
		want    int
	}{
		{name: "h2c is refused", upgrade: []string{"h2c"}, want: http.StatusNotImplemented},
		{name: "TLS is refused", upgrade: []string{"TLS/1.2, HTTP/1.1"}, want: http.StatusNotImplemented},
		{name: "several upgrade lines are refused", upgrade: []string{"websocket", "h2c"}, want: http.StatusNotImplemented},
		{name: "websocket passes", upgrade: []string{"websocket"}, want: http.StatusOK},
		{name: "WebSocket passes case-insensitively", upgrade: []string{"WebSocket"}, want: http.StatusOK},
		{name: "a padded websocket token passes", upgrade: []string{"  websocket "}, want: http.StatusOK},
		{name: "no upgrade passes", want: http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forwarded := false
			h := Chain(okHandler(&forwarded), RequestID(), UpgradeGuard())

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, v := range tc.upgrade {
				req.Header.Add("Upgrade", v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusOK {
				if !forwarded {
					t.Fatal("the request was not forwarded")
				}
				return
			}
			if forwarded {
				t.Fatal("an unsupported upgrade was forwarded")
			}
			if got := decodeErrBody(t, rec.Body.Bytes()).Error; got != string(proxy.CodeUpgradeUnsupported) {
				t.Fatalf("error code = %q, want %q", got, proxy.CodeUpgradeUnsupported)
			}
		})
	}
}

// ------------------------------------------------------------------ T-SRV-07

func TestRecover_ReturnsInternalAndRepanicsAbort(t *testing.T) {
	t.Run("a panic becomes 500 internal", func(t *testing.T) {
		buf := &bytes.Buffer{}
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic("boom")
		}), Recover(jsonLogger(buf)), RequestID())

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		body := decodeErrBody(t, rec.Body.Bytes())
		if body.Error != string(proxy.CodeInternal) {
			t.Fatalf("error code = %q, want %q", body.Error, proxy.CodeInternal)
		}
		if body.RequestID == "" || rec.Header().Get("X-Request-Id") != body.RequestID {
			t.Fatalf("the 500 does not carry the request ID: body %q header %q",
				body.RequestID, rec.Header().Get("X-Request-Id"))
		}
		if !strings.Contains(buf.String(), "panic recovered") || !strings.Contains(buf.String(), "stack") {
			t.Fatalf("the panic was not logged with a stack: %s", buf.String())
		}
		if strings.Contains(rec.Body.String(), "boom") {
			t.Fatal("the panic value leaked to the client")
		}
	})

	t.Run("http.ErrAbortHandler is re-panicked", func(t *testing.T) {
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic(http.ErrAbortHandler)
		}), Recover(discardLogger()))

		var got any
		func() {
			defer func() { got = recover() }()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		}()

		err, ok := got.(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("recovered %v, want http.ErrAbortHandler to be re-panicked", got)
		}
	})

	t.Run("a panic after the response started does not rewrite it", func(t *testing.T) {
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("partial"))
			panic("too late")
		}), Recover(discardLogger()))

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202 (the response was already on the wire)", rec.Code)
		}
		if rec.Body.String() != "partial" {
			t.Fatalf("body = %q, want %q", rec.Body.String(), "partial")
		}
	})
}

// ------------------------------------------------------------------ T-SRV-08

func TestAccessLog_WrapperUnwrapFlushAnd1xx(t *testing.T) {
	t.Run("the wrapper exposes Unwrap, Flush and Hijack", func(t *testing.T) {
		fake := newFakeRW()
		var inner http.ResponseWriter
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			inner = w
			w.WriteHeader(http.StatusOK)
		}), AccessLog(discardLogger()))
		h.ServeHTTP(fake, httptest.NewRequest(http.MethodGet, "/", nil))

		u, ok := inner.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			t.Fatal("the wrapper has no Unwrap() http.ResponseWriter: hijack and flush would break (§7.5)")
		}
		if u.Unwrap() != http.ResponseWriter(fake) {
			t.Fatal("Unwrap did not return the writer handed to the middleware")
		}
		if _, ok := inner.(http.Flusher); !ok {
			t.Fatal("the wrapper is not an http.Flusher")
		}
		if _, ok := inner.(http.Hijacker); !ok {
			t.Fatal("the wrapper is not an http.Hijacker")
		}
		// Header must be the underlying map so that trailers written after
		// the body still land on the real response (§7.8).
		inner.Header().Set("X-Trailer-Probe", "1")
		if fake.hdr.Get("X-Trailer-Probe") != "1" {
			t.Fatal("Header() returned a copy, not the underlying map")
		}
	})

	t.Run("1xx passes through without latching the status", func(t *testing.T) {
		buf := &bytes.Buffer{}
		fake := newFakeRW()
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusProcessing) // 102, interim
			w.WriteHeader(http.StatusEarlyHints) // 103, interim
			w.WriteHeader(http.StatusCreated)    // 201, final
			_, _ = io.WriteString(w, "hello")
		}), RequestID(), AccessLog(jsonLogger(buf)))
		h.ServeHTTP(fake, httptest.NewRequest(http.MethodGet, "/", nil))

		want := []int{http.StatusProcessing, http.StatusEarlyHints, http.StatusCreated}
		if fmt.Sprint(fake.codes) != fmt.Sprint(want) {
			t.Fatalf("forwarded codes = %v, want %v", fake.codes, want)
		}
		line := accessLine(t, buf)
		if line["status"] != float64(http.StatusCreated) {
			t.Fatalf("logged status = %v, want 201 (1xx must not be recorded)", line["status"])
		}
		if line["bytes_out"] != float64(len("hello")) {
			t.Fatalf("logged bytes_out = %v, want %d", line["bytes_out"], len("hello"))
		}
	})

	t.Run("a write with no WriteHeader records 200", func(t *testing.T) {
		buf := &bytes.Buffer{}
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "implicit")
		}), RequestID(), AccessLog(jsonLogger(buf)))
		h.ServeHTTP(newFakeRW(), httptest.NewRequest(http.MethodGet, "/", nil))

		line := accessLine(t, buf)
		if line["status"] != float64(http.StatusOK) {
			t.Fatalf("logged status = %v, want 200", line["status"])
		}
		if line["bytes_out"] != float64(len("implicit")) {
			t.Fatalf("logged bytes_out = %v, want %d", line["bytes_out"], len("implicit"))
		}
	})

	t.Run("Flush reaches the underlying writer", func(t *testing.T) {
		buf := &bytes.Buffer{}
		fake := newFakeRW()
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flush through the wrapper: %v", err)
			}
		}), RequestID(), AccessLog(jsonLogger(buf)))
		h.ServeHTTP(fake, httptest.NewRequest(http.MethodGet, "/", nil))

		if fake.flushes != 1 {
			t.Fatalf("underlying flushes = %d, want 1", fake.flushes)
		}
		if line := accessLine(t, buf); line["status"] != float64(http.StatusOK) {
			t.Fatalf("a flush before WriteHeader must record 200, got %v", line["status"])
		}
	})

	t.Run("ReadFrom counts the bytes it copies", func(t *testing.T) {
		buf := &bytes.Buffer{}
		fake := newFakeRW()
		const payload = "copied through io.Copy"
		h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := w.(io.ReaderFrom); !ok {
				t.Error("the wrapper is not an io.ReaderFrom: the sendfile path is lost")
			}
			if _, err := io.Copy(w, strings.NewReader(payload)); err != nil {
				t.Errorf("copy: %v", err)
			}
		}), RequestID(), AccessLog(jsonLogger(buf)))
		h.ServeHTTP(fake, httptest.NewRequest(http.MethodGet, "/", nil))

		if fake.body.String() != payload {
			t.Fatalf("underlying body = %q, want %q", fake.body.String(), payload)
		}
		if line := accessLine(t, buf); line["bytes_out"] != float64(len(payload)) {
			t.Fatalf("logged bytes_out = %v, want %d", line["bytes_out"], len(payload))
		}
	})

	t.Run("hijack works through the whole chain", func(t *testing.T) {
		buf := &bytes.Buffer{}
		// finished is closed by the outermost layer, so the access log line
		// is guaranteed to be in buf before the test reads it.
		finished := make(chan struct{})
		notify := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(finished)
				next.ServeHTTP(w, r)
			})
		}
		handler := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("hijack through the wrapper: %v", err)
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = brw.Flush()
			if !reqctx.From(r.Context()).Hijacked.Load() {
				t.Error("reqctx Hijacked was not set")
			}
		}), notify, Recover(discardLogger()), RequestID(), AccessLog(jsonLogger(buf)))

		ts := httptest.NewServer(handler)
		defer ts.Close()

		conn, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Fatalf("write request: %v", err)
		}
		status, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("read status line: %v", err)
		}
		if !strings.Contains(status, "101") {
			t.Fatalf("status line = %q, want a 101", status)
		}
		<-finished

		line := accessLine(t, buf)
		if line["hijacked"] != true {
			t.Fatalf("the access log reports hijacked = %v, want true", line["hijacked"])
		}
	})
}

// ------------------------------------------------------------------ T-SRV-09

func TestAccessLog_RedactionEndToEnd(t *testing.T) {
	const (
		authSecret   = "Bearer SUPERSECRETTOKEN0000"
		cookieSecret = "session=SUPERSECRETCOOKIE000"
		proxySecret  = "0123456789abcdef0123456789abcdef"
	)
	redacted := []string{"Authorization", "Cookie", "X-Proxy-Auth"}

	buf := &bytes.Buffer{}
	log, err := logging.New(buf, "debug", "json", redacted)
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}

	// The inner handler stands in for a careless call site: it logs the very
	// headers the operator asked to redact. Nothing it does may put a secret
	// in the output either (§10.3).
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Info("upstream request",
			slog.String("Authorization", r.Header.Get("Authorization")),
			slog.String("Cookie", r.Header.Get("Cookie")),
		)
		w.WriteHeader(http.StatusOK)
	})

	h := Chain(handler,
		Recover(log), RequestID(), AccessLog(log),
		Admission([]byte(proxySecret)), UpgradeGuard(), BodyLimit(1<<20),
	)

	req := httptest.NewRequest(http.MethodGet, "/some/path", nil)
	req.Header.Set("Authorization", authSecret)
	req.Header.Set("Cookie", cookieSecret)
	req.Header.Set("X-Proxy-Auth", proxySecret)
	req.Header.Set("X-Forwarded-Host", "httpbin.test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	out := buf.String()
	for _, secret := range []string{authSecret, cookieSecret, proxySecret, "SUPERSECRETTOKEN0000", "SUPERSECRETCOOKIE000"} {
		if strings.Contains(out, secret) {
			t.Fatalf("a redacted value reached the log output:\n%s", out)
		}
	}
	if !strings.Contains(out, "[redacted]") {
		t.Fatalf("nothing was redacted, which means the fixture missed:\n%s", out)
	}

	line := accessLine(t, buf)
	if line["client_host"] != "httpbin.test" || line["path"] != "/some/path" {
		t.Fatalf("the access line lost its fields: %v", line)
	}
	if line["request_id"] == "" {
		t.Fatal("the access line has no request_id")
	}
	for _, field := range []string{"client_ip", "upstream", "upstream_host", "method", "status", "duration_ms", "bytes_out", "error", "hijacked", "body_limit_exceeded"} {
		if _, ok := line[field]; !ok {
			t.Errorf("the access line is missing the %q field (§10.3)", field)
		}
	}
}

// accessLogUpstreamDuration is exercised through the proxy in the integration
// suite; this keeps the unit package honest about the shape of the field.
func TestAccessLogUpstreamDuration(t *testing.T) {
	buf := &bytes.Buffer{}
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := reqctx.From(r.Context())
		rc.Upstream = "httpbin"
		rc.ErrorCode = string(proxy.CodeBadGateway)
		rc.RoundTripStart.Store(1_000_000_000)
		rc.FirstByte.Store(1_002_500_000)
		w.WriteHeader(http.StatusBadGateway)
	}), RequestID(), AccessLog(jsonLogger(buf)))
	h.ServeHTTP(newFakeRW(), httptest.NewRequest(http.MethodGet, "/", nil))

	line := accessLine(t, buf)
	if line["upstream"] != "httpbin" {
		t.Errorf("upstream = %v", line["upstream"])
	}
	if line["error"] != string(proxy.CodeBadGateway) {
		t.Errorf("error = %v", line["error"])
	}
	if line["upstream_duration_ms"] != 2.5 {
		t.Errorf("upstream_duration_ms = %v, want 2.5", line["upstream_duration_ms"])
	}

	// With no round trip the field is absent rather than misleading.
	buf.Reset()
	h2 := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), RequestID(), AccessLog(jsonLogger(buf)))
	h2.ServeHTTP(newFakeRW(), httptest.NewRequest(http.MethodGet, "/", nil))
	if _, ok := accessLine(t, buf)["upstream_duration_ms"]; ok {
		t.Error("upstream_duration_ms is reported for a request that never reached an upstream")
	}
}

// rawResponseWriter must see through however many wrappers sit above it,
// because http.MaxBytesReader does not unwrap (§3.4).
func TestRawResponseWriterUnwrapsEveryLayer(t *testing.T) {
	fake := newFakeRW()
	var deepest http.ResponseWriter
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deepest = rawResponseWriter(w)
	}), Recover(discardLogger()), RequestID(), AccessLog(discardLogger()))
	h.ServeHTTP(fake, httptest.NewRequest(http.MethodGet, "/", nil))

	if deepest != http.ResponseWriter(fake) {
		t.Fatalf("rawResponseWriter returned %T, want the writer net/http handed in", deepest)
	}

	// A writer that unwraps to itself must not spin forever.
	self := &selfUnwrapper{}
	if got := rawResponseWriter(self); got != http.ResponseWriter(self) {
		t.Fatalf("a self-unwrapping writer resolved to %T", got)
	}
}

type selfUnwrapper struct{ hdr http.Header }

func (s *selfUnwrapper) Header() http.Header {
	if s.hdr == nil {
		s.hdr = make(http.Header)
	}
	return s.hdr
}
func (s *selfUnwrapper) Write(p []byte) (int, error) { return len(p), nil }
func (s *selfUnwrapper) WriteHeader(int)             {}
func (s *selfUnwrapper) Unwrap() http.ResponseWriter { return s }

// The whole production chain must survive concurrent use under -race.
func TestChainConcurrentUse(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	var served atomic.Int64
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	}), Recover(discardLogger()), RequestID(), AccessLog(discardLogger()),
		Admission(secret), UpgradeGuard(), BodyLimit(64))

	ts := httptest.NewServer(h)
	defer ts.Close()

	const n = 50
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			req, err := http.NewRequest(http.MethodPost, ts.URL+"/p", strings.NewReader("body"))
			if err != nil {
				errCh <- err
				return
			}
			req.Header.Set("X-Proxy-Auth", string(secret))
			resp, err := ts.Client().Do(req)
			if err != nil {
				errCh <- err
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("status %d", resp.StatusCode)
				return
			}
			if resp.Header.Get("X-Request-Id") == "" {
				errCh <- errors.New("no X-Request-Id on the response")
				return
			}
			errCh <- nil
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if served.Load() != n {
		t.Fatalf("handler ran %d times, want %d", served.Load(), n)
	}
}
