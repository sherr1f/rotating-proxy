package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/netguard"
	"github.com/local/go-proxy/internal/reqctx"
)

// fakeTimeoutError stands in for the unexported *http.timeoutError that
// Transport.ResponseHeaderTimeout produces. That type cannot be referenced or
// matched with errors.Is against any sentinel, which is exactly why Classify
// keys on the net.Error interface instead of on an error value (§11.2).
type fakeTimeoutError struct{ msg string }

func (e *fakeTimeoutError) Error() string   { return e.msg }
func (e *fakeTimeoutError) Timeout() bool   { return true }
func (e *fakeTimeoutError) Temporary() bool { return true }

// T-PRX-04
func TestClassify_Table(t *testing.T) {
	t.Parallel()

	blockedDial := &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(169, 254, 169, 254), Port: 80},
		Err:  fmt.Errorf("%w: 169.254.169.254", netguard.ErrBlocked),
	}

	tests := []struct {
		name       string
		err        error
		inbound    context.Context
		wantStatus int
		wantCode   Code
	}{
		{
			name:       "max_bytes_error_is_413",
			err:        fmt.Errorf("writing body: %w", &http.MaxBytesError{Limit: 1024}),
			wantStatus: http.StatusRequestEntityTooLarge,
			wantCode:   "body_too_large",
		},
		{
			name: "netguard_blocked_wrapped_in_op_error_is_502",
			// This is the exact shape net.Dialer produces: the Control hook's
			// error is wrapped in a *net.OpError whose Unwrap keeps errors.Is
			// working all the way out of RoundTrip (§9.2).
			err:        blockedDial,
			wantStatus: http.StatusBadGateway,
			wantCode:   "blocked_destination",
		},
		{
			name:       "deadline_exceeded_is_504",
			err:        fmt.Errorf("round trip: %w", context.DeadlineExceeded),
			wantStatus: http.StatusGatewayTimeout,
			wantCode:   "upstream_timeout",
		},
		{
			name:       "net_error_reporting_timeout_is_504",
			err:        &fakeTimeoutError{msg: "timeout awaiting response headers"},
			wantStatus: http.StatusGatewayTimeout,
			wantCode:   "upstream_timeout",
		},
		{
			name: "dial_timeout_op_error_is_504",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &fakeTimeoutError{msg: "i/o timeout"},
			},
			wantStatus: http.StatusGatewayTimeout,
			wantCode:   "upstream_timeout",
		},
		{
			name:       "cancelled_inbound_context_is_499",
			err:        errors.New("context canceled"),
			inbound:    cancelledContext(),
			wantStatus: 499,
			wantCode:   "client_gone",
		},
		{
			name: "certificate_verification_error_is_502",
			err: fmt.Errorf("proxy error: %w", &tls.CertificateVerificationError{
				Err: x509.UnknownAuthorityError{},
			}),
			wantStatus: http.StatusBadGateway,
			wantCode:   "upstream_tls",
		},
		{
			name:       "bare_x509_unknown_authority_is_502",
			err:        x509.UnknownAuthorityError{},
			wantStatus: http.StatusBadGateway,
			wantCode:   "upstream_tls",
		},
		{
			name:       "hostname_mismatch_is_502",
			err:        x509.HostnameError{Host: "wrong.example.com"},
			wantStatus: http.StatusBadGateway,
			wantCode:   "upstream_tls",
		},
		{
			name:       "plain_error_is_502",
			err:        errors.New("connection refused"),
			wantStatus: http.StatusBadGateway,
			wantCode:   "bad_gateway",
		},
		{
			name:       "connection_reset_is_502",
			err:        &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF},
			wantStatus: http.StatusBadGateway,
			wantCode:   "bad_gateway",
		},
		{
			name:       "nil_error_is_502",
			err:        nil,
			wantStatus: http.StatusBadGateway,
			wantCode:   "bad_gateway",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			inbound := tc.inbound
			if inbound == nil {
				inbound = context.Background()
			}
			got := Classify(tc.err, inbound)
			if got == nil {
				t.Fatalf("Classify() = nil; it must always return an *Error")
			}
			if got.Status != tc.wantStatus {
				t.Fatalf("Status = %d, want %d", got.Status, tc.wantStatus)
			}
			if got.Code != tc.wantCode {
				t.Fatalf("Code = %q, want %q", got.Code, tc.wantCode)
			}
			if got.Error() != string(tc.wantCode) {
				t.Fatalf("Error() = %q, want the bare code %q", got.Error(), tc.wantCode)
			}
			if !errors.Is(got.Unwrap(), tc.err) && tc.err != nil {
				t.Fatalf("Unwrap() = %v, want it to expose the cause %v", got.Unwrap(), tc.err)
			}
			// The cause must stay reachable through the *Error for logging.
			if tc.err != nil && !errors.Is(got, tc.err) {
				t.Fatalf("errors.Is(*Error, cause) = false; Unwrap is not wired up")
			}
		})
	}

	t.Run("nil_inbound_context_is_treated_as_live", func(t *testing.T) {
		t.Parallel()
		got := Classify(errors.New("boom"), nil)
		if got.Code != "bad_gateway" {
			t.Fatalf("Code = %q, want bad_gateway for a nil inbound context", got.Code)
		}
	})

	t.Run("error_handler_end_to_end", func(t *testing.T) {
		t.Parallel()

		t.Run("blocked_destination_is_502", func(t *testing.T) {
			t.Parallel()
			// AllowPrivateIPs is false here, so the dialer's Control hook
			// refuses the loopback backend and ErrBlocked travels out of
			// RoundTrip inside a *net.OpError.
			backend, _ := captureBackend(t, nil)
			cfg := baseUpstreamConfig("blocked", "blocked.test", backend.URL)
			u, err := NewUpstream(cfg, &config.SecurityConfig{}, discardLogger())
			if err != nil {
				t.Fatalf("NewUpstream() error = %v", err)
			}

			info := &reqctx.Info{RequestID: "rid-blocked", ClientHost: "blocked.test", ClientProto: "https"}
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req = req.WithContext(reqctx.With(req.Context(), info))
			rec := httptest.NewRecorder()
			u.ServeHTTP(rec, req)

			assertJSONError(t, rec, http.StatusBadGateway, "blocked_destination", "rid-blocked")
			if info.ErrorCode != "blocked_destination" {
				t.Fatalf("reqctx.ErrorCode = %q, want blocked_destination for the access log", info.ErrorCode)
			}
		})

		t.Run("response_header_timeout_is_504", func(t *testing.T) {
			t.Parallel()
			// ResponseHeaderTimeout produces an unexported *http.timeoutError
			// that no errors.Is sentinel can match; this proves the
			// net.Error/Timeout() rule catches it for real.
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			backend, _ := captureBackend(t, func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-release:
				case <-r.Context().Done():
				}
			})

			cfg := baseUpstreamConfig("slow", "slow.test", backend.URL)
			cfg.Transport.ResponseHeaderTimeout = config.Duration(100 * time.Millisecond)
			u := mustUpstream(t, cfg)

			info := &reqctx.Info{RequestID: "rid-slow", ClientHost: "slow.test", ClientProto: "https"}
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req = req.WithContext(reqctx.With(req.Context(), info))
			rec := httptest.NewRecorder()
			u.ServeHTTP(rec, req)

			assertJSONError(t, rec, http.StatusGatewayTimeout, "upstream_timeout", "rid-slow")
			if info.ErrorCode != "upstream_timeout" {
				t.Fatalf("reqctx.ErrorCode = %q, want upstream_timeout", info.ErrorCode)
			}
		})

		t.Run("upstream_error_text_never_reaches_the_client", func(t *testing.T) {
			t.Parallel()
			backend, _ := captureBackend(t, nil)
			backend.Close() // nothing is listening any more: connection refused
			u := mustUpstream(t, baseUpstreamConfig("dead", "dead.test", backend.URL))

			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Host = "dead.test"
			rec := httptest.NewRecorder()
			u.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", rec.Code)
			}
			body := rec.Body.String()
			for _, leak := range []string{"refused", "dial", "127.0.0.1"} {
				if strings.Contains(body, leak) {
					t.Fatalf("response body %q leaks upstream detail %q", body, leak)
				}
			}
		})
	})
}

// assertJSONError checks the full §7.6 error shape on a recorded response.
func assertJSONError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode, wantRequestID string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d (body %q)", rec.Code, wantStatus, rec.Body.String())
	}
	res := rec.Result()
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if got := res.Header.Get("X-Request-Id"); got != wantRequestID {
		t.Fatalf("X-Request-Id = %q, want %q", got, wantRequestID)
	}
	var body map[string]string
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decoding body: %v", err)
	}
	if body["error"] != wantCode {
		t.Fatalf("error = %q, want %q", body["error"], wantCode)
	}
	if body["request_id"] != wantRequestID {
		t.Fatalf("request_id = %q, want %q", body["request_id"], wantRequestID)
	}
}

func cancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// T-PRX-05
func TestClassify_PrecedenceCancelledOverTimeout(t *testing.T) {
	t.Parallel()

	// A client that hangs up while the upstream is slow produces both signals
	// at once: the inbound context is cancelled AND RoundTrip reports a
	// timeout. The disconnect is the real cause, so client_gone must win —
	// otherwise every client hangup inflates the upstream timeout rate and
	// the proxy answers 504 into a socket nobody is reading.
	tests := []struct {
		name string
		err  error
	}{
		{name: "response_header_timeout", err: &fakeTimeoutError{msg: "timeout awaiting response headers"}},
		{name: "deadline_exceeded", err: context.DeadlineExceeded},
		{name: "dial_timeout_op_error", err: &net.OpError{Op: "dial", Err: &fakeTimeoutError{msg: "i/o timeout"}}},
		{name: "blocked_destination", err: fmt.Errorf("%w: 127.0.0.1", netguard.ErrBlocked)},
		{name: "max_bytes", err: &http.MaxBytesError{Limit: 1}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Sanity: with a live context this error classifies as something
			// other than client_gone, so the test really is about precedence.
			if live := Classify(tc.err, context.Background()); live.Code == "client_gone" {
				t.Fatalf("precondition failed: %v already classifies as client_gone", tc.err)
			}

			got := Classify(tc.err, cancelledContext())
			if got.Code != "client_gone" {
				t.Fatalf("Code = %q, want client_gone when the inbound context is cancelled", got.Code)
			}
			if got.Status != 499 {
				t.Fatalf("Status = %d, want 499", got.Status)
			}
			if !errors.Is(got, tc.err) {
				t.Fatalf("the original cause must stay reachable for the log line")
			}
		})
	}
}

// T-PRX-06
func TestWriteJSONError_Shape(t *testing.T) {
	t.Parallel()

	closedSet := map[string]bool{
		"unauthorized": true, "no_route": true, "body_too_large": true,
		"upgrade_unsupported": true, "client_gone": true, "blocked_destination": true,
		"upstream_timeout": true, "upstream_tls": true, "bad_gateway": true,
		"internal": true,
	}

	tests := []struct {
		name      string
		status    int
		code      Code
		requestID string
	}{
		{name: "bad_gateway", status: http.StatusBadGateway, code: CodeBadGateway, requestID: "abc123"},
		{name: "no_route", status: http.StatusMisdirectedRequest, code: CodeNoRoute, requestID: "deadbeef"},
		{name: "body_too_large", status: http.StatusRequestEntityTooLarge, code: CodeBodyTooLarge, requestID: "r-1"},
		{name: "upstream_timeout", status: http.StatusGatewayTimeout, code: CodeUpstreamTimeout, requestID: "r-2"},
		{name: "unauthorized", status: http.StatusForbidden, code: CodeUnauthorized, requestID: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			WriteJSONError(rec, tc.status, tc.code, tc.requestID)

			res := rec.Result()
			defer res.Body.Close()

			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.status)
			}
			if ct := res.Header.Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q, want application/json", ct)
			}
			if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", cc)
			}
			if got := res.Header.Get("X-Request-Id"); got != tc.requestID {
				t.Fatalf("X-Request-Id = %q, want %q", got, tc.requestID)
			}

			raw, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatalf("reading body: %v", err)
			}
			if got := res.Header.Get("Content-Length"); got != "" && got != itoa(len(raw)) {
				t.Fatalf("Content-Length = %q but body is %d bytes", got, len(raw))
			}

			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatalf("body %q is not JSON: %v", raw, err)
			}
			if len(body) != 2 {
				t.Fatalf("body %v must have exactly the fields error and request_id", body)
			}
			gotCode, _ := body["error"].(string)
			if gotCode != string(tc.code) {
				t.Fatalf("error = %v, want %q", body["error"], tc.code)
			}
			if !closedSet[gotCode] {
				t.Fatalf("error = %q is outside the closed set of §11.2", gotCode)
			}
			if got, _ := body["request_id"].(string); got != tc.requestID {
				t.Fatalf("request_id = %v, want %q", body["request_id"], tc.requestID)
			}
		})
	}

	t.Run("no_internal_detail_leaks", func(t *testing.T) {
		t.Parallel()
		// Classify carries the cause, but the cause must never reach the wire.
		secret := "dial tcp 10.0.0.5:443: connect: connection refused"
		pe := Classify(errors.New(secret), context.Background())
		rec := httptest.NewRecorder()
		WriteJSONError(rec, pe.Status, pe.Code, "rid")

		dump := rec.Body.String() + "\n" + fmt.Sprint(rec.Result().Header)
		for _, leak := range []string{secret, "10.0.0.5", "connection refused", "dial tcp"} {
			if strings.Contains(dump, leak) {
				t.Fatalf("response leaks internal detail %q:\n%s", leak, dump)
			}
		}
	})

	t.Run("499_writes_status_only", func(t *testing.T) {
		t.Parallel()
		// 499 is not a real HTTP status and the client is already gone: the
		// status exists solely so the access log records the disconnect.
		rec := httptest.NewRecorder()
		WriteJSONError(rec, 499, CodeClientGone, "rid")

		if rec.Code != 499 {
			t.Fatalf("status = %d, want 499", rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("body = %q, want no body for 499", rec.Body.String())
		}
		if ct := rec.Result().Header.Get("Content-Type"); ct != "" {
			t.Fatalf("Content-Type = %q, want none for a bodiless 499", ct)
		}
	})

	t.Run("nil_writer_does_not_panic", func(t *testing.T) {
		t.Parallel()
		WriteJSONError(nil, http.StatusBadGateway, CodeBadGateway, "rid")
	})
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

// TestCode_ClosedSetWireValues pins the §11.2 wire format. The constants are
// an internal convenience; their string values are the contract that clients,
// Caddy's error matching and the integration suite all depend on, so a rename
// must never be able to change one silently.
func TestCode_ClosedSetWireValues(t *testing.T) {
	t.Parallel()

	want := map[Code]string{
		CodeUnauthorized:       "unauthorized",
		CodeNoRoute:            "no_route",
		CodeBodyTooLarge:       "body_too_large",
		CodeUpgradeUnsupported: "upgrade_unsupported",
		CodeClientGone:         "client_gone",
		CodeBlockedDestination: "blocked_destination",
		CodeUpstreamTimeout:    "upstream_timeout",
		CodeUpstreamTLS:        "upstream_tls",
		CodeBadGateway:         "bad_gateway",
		CodeInternal:           "internal",
	}

	// A duplicated value would collapse two map keys and shrink the set,
	// which is itself the bug this guards against.
	if len(want) != 10 {
		t.Fatalf("the closed set has %d distinct values, want 10; two codes share a wire value", len(want))
	}

	for code, wire := range want {
		t.Run(wire, func(t *testing.T) {
			if string(code) != wire {
				t.Fatalf("Code = %q, want %q", string(code), wire)
			}
		})
	}

	// Classify may only ever produce a member of the set.
	produced := []*Error{
		Classify(&http.MaxBytesError{Limit: 1}, context.Background()),
		Classify(fmt.Errorf("%w: 127.0.0.1", netguard.ErrBlocked), context.Background()),
		Classify(context.DeadlineExceeded, context.Background()),
		Classify(x509.UnknownAuthorityError{}, context.Background()),
		Classify(errors.New("boom"), context.Background()),
		Classify(errors.New("boom"), cancelledContext()),
	}
	for _, pe := range produced {
		if _, ok := want[pe.Code]; !ok {
			t.Fatalf("Classify produced %q, which is outside the closed set", pe.Code)
		}
	}
}
