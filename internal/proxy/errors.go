// Package proxy is the forwarding core: the router that maps a client host to
// an upstream, the per-upstream reverse proxy with its transport and header
// policies, and the error classifier that turns transport failures into the
// closed-set JSON errors of spec §11.2.
package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"

	"github.com/local/go-proxy/internal/netguard"
)

// Code is a client-facing error code. The set is closed (spec §11.2): the
// values below are the only ones this process ever emits, and nothing derived
// from an upstream error ever reaches the client.
type Code string

// The closed set of §11.2. Every code this process can emit is named here,
// including the three that other packages own (CodeUnauthorized from
// Admission, CodeUpgradeUnsupported from UpgradeGuard, CodeInternal from
// Recover), so that no call site has to spell a wire value as a string
// literal where a typo would ship silently.
//
// The string values are the client-facing contract and are asserted by
// TestCode_ClosedSetWireValues: a constant may be renamed, but its value must
// not change.
const (
	CodeUnauthorized       Code = "unauthorized"
	CodeNoRoute            Code = "no_route"
	CodeBodyTooLarge       Code = "body_too_large"
	CodeUpgradeUnsupported Code = "upgrade_unsupported"
	CodeClientGone         Code = "client_gone"
	CodeBlockedDestination Code = "blocked_destination"
	CodeUpstreamTimeout    Code = "upstream_timeout"
	CodeUpstreamTLS        Code = "upstream_tls"
	CodeBadGateway         Code = "bad_gateway"
	CodeInternal           Code = "internal"
)

// statusClientGone is the non-standard 499 of spec §7.6 row 1. There is no
// such constant in net/http and no such status on the wire: the client has
// already gone, so WriteHeader(499) exists only so the access log records it.
// http.checkWriteHeaderCode permits any three-digit code.
const statusClientGone = 499

// Error is the classified form of an upstream failure. It is produced only by
// [Classify] and never crosses a package boundary any other way (§11.2).
//
// Error() deliberately returns just the code: it is what the client sees, and
// keeping the cause out of the message removes any chance of leaking upstream
// detail into a response if a caller ever formats it. The cause stays
// reachable through Unwrap for the log line's error field.
type Error struct {
	// Status is the HTTP status to send (or, for 499, to record).
	Status int
	// Code is the closed-set code for the JSON body.
	Code Code
	// Err is the underlying cause. It is logged, never served.
	Err error
}

func (e *Error) Error() string { return string(e.Code) }

func (e *Error) Unwrap() error { return e.Err }

// Classify maps a RoundTrip (or Rewrite, or upgrade-handshake) failure to the
// §7.6 table. inbound is the inbound request's context; a nil context is
// treated as live.
//
// The order of the checks is normative, and the first row is the subtle one: a
// cancelled inbound context wins over everything, including an error that also
// reports Timeout(). The client is already gone, so the real cause is the
// disconnect and nothing we write can be delivered; classifying such a request
// as a 504 would blame the upstream for the client's hangup and pollute the
// upstream error rate.
//
// Note on row 4: Transport.ResponseHeaderTimeout surfaces an unexported
// *http.timeoutError. It cannot be matched with errors.Is against any stdlib
// sentinel and must never be matched by message, so it is caught by the
// net.Error/Timeout() rule instead (§11.2).
func Classify(err error, inbound context.Context) *Error {
	// 1. Client gone. Checked first and independently of err.
	if inbound != nil && inbound.Err() != nil {
		return &Error{Status: statusClientGone, Code: CodeClientGone, Err: err}
	}

	if err == nil {
		return &Error{Status: http.StatusBadGateway, Code: CodeBadGateway, Err: nil}
	}

	// 2. Request body exceeded the configured limit. The error originates in
	// the server's maxBytesReader and is handed back by RoundTrip before any
	// response header was written, so a 413 is still deliverable (§4.4).
	var maxBytes *http.MaxBytesError
	if errors.As(err, &maxBytes) {
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: CodeBodyTooLarge, Err: err}
	}

	// 3. SSRF guard. netguard wraps ErrBlocked with %w and net wraps that in a
	// *net.OpError, whose Unwrap keeps errors.Is working (§9.2).
	if errors.Is(err, netguard.ErrBlocked) {
		return &Error{Status: http.StatusBadGateway, Code: CodeBlockedDestination, Err: err}
	}

	// 4. Any connection-phase timeout: dial, TLS handshake, response header.
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return &Error{Status: http.StatusGatewayTimeout, Code: CodeUpstreamTimeout, Err: err}
	}

	// 5. Certificate verification. Checked after timeouts because a
	// *net.OpError wrapping a TLS error reports Timeout() == false, so the two
	// rules cannot both match.
	if isTLSVerificationError(err) {
		return &Error{Status: http.StatusBadGateway, Code: CodeUpstreamTLS, Err: err}
	}

	// 6. Everything else: DNS, connection refused, reset, protocol error, an
	// upgrade the upstream answered wrongly.
	return &Error{Status: http.StatusBadGateway, Code: CodeBadGateway, Err: err}
}

// isTimeout reports whether err, anywhere in its chain, is a net.Error that
// considers itself a timeout.
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// isTLSVerificationError reports whether err was caused by certificate
// verification failing. tls.CertificateVerificationError is the Go 1.20+
// wrapper; the bare x509 errors are matched too because they can surface
// through a custom VerifyConnection path or an older code path.
func isTLSVerificationError(err error) bool {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		return true
	}
	var invalid x509.CertificateInvalidError
	return errors.As(err, &invalid)
}

// errorBody is the entire client-facing error representation (§7.6). Upstream
// error text is never a field here; it goes to the log line only.
type errorBody struct {
	Error     Code   `json:"error"`
	RequestID string `json:"request_id"`
}

// WriteJSONError writes the single error shape this service produces:
// {"error":"<code>","request_id":"<id>"} as application/json, with
// X-Request-Id echoed and Cache-Control: no-store.
//
// Status 499 is special-cased: it is written as a status with no body because
// the client connection is already gone (§7.6 row 1). Calling WriteHeader(499)
// is legal and is what lets the access log record the disconnect; the bytes go
// nowhere, so writing a body would be pointless and, on a hijacked or
// half-written response, actively harmful.
//
// Any headers an earlier stage put on the response are left alone except
// Content-Length, which is rewritten to match this body.
func WriteJSONError(w http.ResponseWriter, status int, code Code, requestID string) {
	if w == nil {
		return
	}
	h := w.Header()
	if requestID != "" {
		h.Set("X-Request-Id", requestID)
	}
	h.Set("Cache-Control", "no-store")

	if status == statusClientGone {
		h.Del("Content-Length")
		w.WriteHeader(status)
		return
	}

	// json.Marshal cannot fail for two strings, but an explicit fallback keeps
	// the function total: a client must never receive a zero-length body with
	// a JSON content type.
	body, err := json.Marshal(errorBody{Error: code, RequestID: requestID})
	if err != nil {
		body = []byte(`{"error":"internal","request_id":""}`)
	}

	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
