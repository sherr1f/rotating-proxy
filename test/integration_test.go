package integration

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/proxy"
	"github.com/local/go-proxy/internal/server"
)

// singleUpstream is the fixture most tests need: one loopback upstream on
// alpha.test with a denylist policy that touches nothing.
func singleUpstream(handler http.Handler) *fixture {
	return &fixture{Upstreams: []*upstreamFixture{{
		Name:        "alpha",
		LocalDomain: alphaDomain,
		Handler:     handler,
	}}}
}

// ---------------------------------------------------------------------------
// T-INT-01
// ---------------------------------------------------------------------------

// TestForwarding_MethodPathQueryBody proves the proxy is transparent on the
// request line: method, escaped path and query reach the upstream byte for
// byte, and the body is streamed through unchanged (§14.1).
//
// The one documented exception is cleanQueryParams: ReverseProxy re-encodes a
// query containing ';' with sorted keys, and dropping that behaviour would
// reintroduce the semicolon-smuggling class Go closed in 1.17 (§4.3). The last
// subtest pins that exception rather than pretending it does not exist.
func TestForwarding_MethodPathQueryBody(t *testing.T) {
	h := newHarness(t, singleUpstream(observeHandler()))

	t.Run("methods_and_body", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			t.Run(method, func(t *testing.T) {
				payload := "payload-for-" + method
				var body io.Reader
				if method != http.MethodGet {
					body = strings.NewReader(payload)
				}
				resp := h.do(h.newRequest(method, alphaDomain, "/echo", body))
				raw, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				resp.Body.Close()
				obs := decodeObservation(t, raw)
				if obs.Method != method {
					t.Errorf("upstream method = %q, want %q", obs.Method, method)
				}
				want := payload
				if method == http.MethodGet {
					want = ""
				}
				if obs.Body != want {
					t.Errorf("upstream body = %q, want %q", obs.Body, want)
				}
			})
		}
	})

	paths := []struct{ name, target, wantURI string }{
		{"empty_segment", "/a//b", "/a//b"},
		{"encoded_slash", "/a%2Fb", "/a%2Fb"},
		{"plain", "/a/b", "/a/b"},
	}
	for _, tc := range paths {
		t.Run("path_"+tc.name, func(t *testing.T) {
			_, raw := h.get(alphaDomain, tc.target)
			obs := decodeObservation(t, raw)
			if obs.RequestURI != tc.wantURI {
				t.Errorf("upstream RequestURI = %q, want %q", obs.RequestURI, tc.wantURI)
			}
		})
	}

	t.Run("query_preserved_verbatim", func(t *testing.T) {
		// No ';', no malformed '%', few parameters: cleanQueryParams must
		// leave this byte-identical, including '+' and repeated keys in their
		// original order.
		const query = "b=2&a=1&a=3&c=%2F&d=x+y&e="
		_, raw := h.get(alphaDomain, "/echo?"+query)
		obs := decodeObservation(t, raw)
		if obs.RawQuery != query {
			t.Errorf("upstream RawQuery = %q, want %q", obs.RawQuery, query)
		}
	})

	t.Run("semicolon_query_is_reencoded_sorted", func(t *testing.T) {
		const query = "b=2&a=1&x=y;z"
		values, _ := url.ParseQuery(query)
		want := values.Encode()
		if want == query {
			t.Fatalf("fixture is wrong: %q should not survive re-encoding", query)
		}
		_, raw := h.get(alphaDomain, "/echo?"+query)
		obs := decodeObservation(t, raw)
		if obs.RawQuery != want {
			t.Errorf("upstream RawQuery = %q, want %q (cleanQueryParams re-encoding)", obs.RawQuery, want)
		}
	})
}

// ---------------------------------------------------------------------------
// T-INT-02
// ---------------------------------------------------------------------------

// TestRequestHeaderPolicy_EndToEnd drives remove/set/add and both modes
// through the whole stack, and pins the two allowlist subtleties of §5.4:
// Content-Type survives without being listed because it is implicit-pass,
// while Accept-Encoding survives only when the operator lists it.
func TestRequestHeaderPolicy_EndToEnd(t *testing.T) {
	f := &fixture{Upstreams: []*upstreamFixture{
		{
			Name: "alpha", LocalDomain: alphaDomain, Handler: observeHandler(),
			RequestHeaders: `
mode: denylist
remove: ["X-Debug", "X-Internal"]
set:
  User-Agent: "CustomProxy/1.0"
  X-Proxy-Environment: "production"
add:
  X-Trace: "${request_id}"
`,
		},
		{
			Name: "beta", LocalDomain: betaDomain, Handler: observeHandler(),
			RequestHeaders: `
mode: allowlist
pass: ["Accept", "Accept-Language", "Range"]
set:
  X-Allowlisted: "yes"
`,
		},
		{
			Name: "gamma", LocalDomain: "gamma.test", Handler: observeHandler(),
			RequestHeaders: `
mode: allowlist
pass: ["Accept", "Accept-Encoding"]
`,
		},
	}}
	h := newHarness(t, f)

	decorate := func(req *http.Request) {
		req.Header.Set("Accept", "text/plain")
		req.Header.Set("Accept-Language", "en")
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Range", "bytes=0-9")
		req.Header.Set("X-Debug", "debug-value")
		req.Header.Set("X-Internal", "internal-value")
		req.Header.Set("X-Random", "random-value")
		req.Header.Set("User-Agent", "client-agent/9")
	}

	observe := func(t *testing.T, domain string) (observation, *http.Response) {
		t.Helper()
		req := h.newRequest(http.MethodPost, domain, "/echo", strings.NewReader("{}"))
		decorate(req)
		resp := h.do(req)
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		resp.Body.Close()
		return decodeObservation(t, raw), resp
	}

	t.Run("denylist_remove_set_add", func(t *testing.T) {
		obs, resp := observe(t, alphaDomain)
		assertNoHeader(t, obs.Header, "X-Debug")
		assertNoHeader(t, obs.Header, "X-Internal")
		assertHeader(t, obs.Header, "User-Agent", "CustomProxy/1.0")
		assertHeader(t, obs.Header, "X-Proxy-Environment", "production")
		assertHeader(t, obs.Header, "X-Random", "random-value") // denylist lets it through
		if got, want := obs.Header.Get("X-Trace"), resp.Header.Get("X-Request-Id"); got == "" || got != want {
			t.Errorf("X-Trace = %q, want the request id %q", got, want)
		}
	})

	t.Run("allowlist_drops_unlisted", func(t *testing.T) {
		obs, _ := observe(t, betaDomain)
		assertHeader(t, obs.Header, "Accept", "text/plain")
		assertHeader(t, obs.Header, "Accept-Language", "en")
		assertHeader(t, obs.Header, "Range", "bytes=0-9")
		assertHeader(t, obs.Header, "X-Allowlisted", "yes")
		assertNoHeader(t, obs.Header, "X-Random")
		assertNoHeader(t, obs.Header, "X-Debug")
		assertNoHeader(t, obs.Header, "User-Agent")
	})

	t.Run("content_type_survives_allowlist", func(t *testing.T) {
		obs, _ := observe(t, betaDomain)
		assertHeader(t, obs.Header, "Content-Type", "application/json")
	})

	t.Run("accept_encoding_dropped_unless_listed", func(t *testing.T) {
		obs, _ := observe(t, betaDomain)
		assertNoHeader(t, obs.Header, "Accept-Encoding")

		listed, _ := observe(t, "gamma.test")
		assertHeader(t, listed.Header, "Accept-Encoding", "gzip")
	})
}

// ---------------------------------------------------------------------------
// T-INT-03
// ---------------------------------------------------------------------------

// TestResponseHeaderPolicy_EndToEnd checks the response side of the engine and
// the asymmetry §7.1 demands: Server is the operator's to delete, while
// Content-Encoding is exempt and naming it is a startup failure, because the
// body is relayed encoded and a missing Content-Encoding would corrupt it.
func TestResponseHeaderPolicy_EndToEnd(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "upstream-server/1")
		w.Header().Set("X-Internal-Debug", "leak")
		w.Header().Set("X-Keep", "kept")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	})

	policy := `
mode: denylist
remove: ["X-Internal-Debug", "Server"]
set:
  X-Proxy: "GoProxy"
add:
  X-Trace-Response: "${request_id}"
`

	t.Run("remove_set_add", func(t *testing.T) {
		h := newHarness(t, &fixture{Upstreams: []*upstreamFixture{{
			Name: "alpha", LocalDomain: alphaDomain, Handler: upstream,
			ResponseHeaders: policy,
		}}})
		resp, body := h.get(alphaDomain, "/x")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%q)", resp.StatusCode, body)
		}
		assertNoHeader(t, resp.Header, "Server")
		assertNoHeader(t, resp.Header, "X-Internal-Debug")
		assertHeader(t, resp.Header, "X-Keep", "kept")
		assertHeader(t, resp.Header, "X-Proxy", "GoProxy")
		assertHeader(t, resp.Header, "X-Trace-Response", resp.Header.Get("X-Request-Id"))
		if string(body) != "ok" {
			t.Errorf("body = %q, want %q", body, "ok")
		}
	})

	t.Run("content_encoding_removal_fails_at_startup", func(t *testing.T) {
		_, err := parseFixture(t, &fixture{Upstreams: []*upstreamFixture{{
			Name: "alpha", LocalDomain: alphaDomain, Handler: upstream,
			ResponseHeaders: "mode: denylist\nremove: [\"Content-Encoding\"]\n",
		}}})
		if err == nil {
			t.Fatal("config naming Content-Encoding in response_headers.remove was accepted; §5.3 makes it exempt")
		}
		var ve *config.ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("error is %T (%v), want a *config.ValidationError", err, err)
		}
		if !strings.Contains(strings.ToLower(ve.Key), "response_headers") {
			t.Errorf("ValidationError.Key = %q, want it to name response_headers", ve.Key)
		}
	})
}

// ---------------------------------------------------------------------------
// T-INT-04
// ---------------------------------------------------------------------------

// TestStatusCodesPreserved proves the proxy never substitutes a status of its
// own for one the upstream chose (§7).
func TestStatusCodesPreserved(t *testing.T) {
	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var code int
		if _, err := fmt.Sscanf(r.URL.Path, "/status/%d", &code); err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		w.WriteHeader(code)
	})))

	for _, code := range []int{200, 201, 204, 301, 304, 400, 401, 404, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			resp, _ := h.get(alphaDomain, fmt.Sprintf("/status/%d", code))
			if resp.StatusCode != code {
				t.Errorf("status = %d, want %d", resp.StatusCode, code)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// T-INT-05
// ---------------------------------------------------------------------------

// TestBodilessResponses covers §7.2: 204, 304 and any response to HEAD must
// gain no body bytes; 204 must carry no Content-Length, while a HEAD response
// relays the upstream's, because RFC 9110 §8.6 says it describes the
// representation a GET would return.
func TestBodilessResponses(t *testing.T) {
	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/head":
			w.Header().Set("Content-Length", "1234")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		case "/304":
			w.WriteHeader(http.StatusNotModified)
		default:
			http.NotFound(w, r)
		}
	})))

	read := func(t *testing.T, resp *http.Response) int {
		t.Helper()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		resp.Body.Close()
		return len(body)
	}

	t.Run("HEAD_relays_content_length", func(t *testing.T) {
		resp := h.do(h.newRequest(http.MethodHead, alphaDomain, "/head", nil))
		if n := read(t, resp); n != 0 {
			t.Errorf("HEAD response carried %d body bytes, want 0", n)
		}
		assertHeader(t, resp.Header, "Content-Length", "1234")
	})

	t.Run("204_has_no_body_and_no_content_length", func(t *testing.T) {
		resp, body := h.get(alphaDomain, "/204")
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", resp.StatusCode)
		}
		if len(body) != 0 {
			t.Errorf("204 carried %d body bytes, want 0", len(body))
		}
		assertNoHeader(t, resp.Header, "Content-Length")
	})

	t.Run("304_has_no_body", func(t *testing.T) {
		resp, body := h.get(alphaDomain, "/304")
		if resp.StatusCode != http.StatusNotModified {
			t.Fatalf("status = %d, want 304", resp.StatusCode)
		}
		if len(body) != 0 {
			t.Errorf("304 carried %d body bytes, want 0", len(body))
		}
	})
}

// ---------------------------------------------------------------------------
// T-INT-06
// ---------------------------------------------------------------------------

const (
	backpressureChunk  = 1 << 20
	backpressureChunks = 256
	// backpressureCeiling is §14.6's bound on chunks in flight: a 32 KiB copy
	// buffer, a 4 KiB bufio and two loopback TCP socket pairs that autotune to
	// a few MiB each cannot account for more than 32 MiB.
	backpressureCeiling = 32
)

// TestStreaming_Backpressure proves the proxy streams rather than buffers, by
// observation rather than by measuring memory.
//
// The upstream writes a 256 MiB body in flushed 1 MiB chunks and counts them.
// The client reads one chunk and then stops. If the proxy buffered, the
// counter would keep climbing while nobody reads; because it streams, the
// write blocks and the counter freezes. Two snapshots a second apart assert
// exactly that, and the ceiling asserts the frozen value is small. Finally the
// client drains the rest and checks the SHA-256 the upstream computed over
// what it wrote, which proves nothing was lost or reordered on the way.
//
// The two one-second waits are the observation window §14.6 prescribes; they
// are not synchronisation.
func TestStreaming_Backpressure(t *testing.T) {
	var chunksWritten atomic.Int64
	digest := make(chan [sha256.Size]byte, 1)

	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)

		sum := sha256.New()
		rng := rand.New(rand.NewPCG(0x5eed, 0xf00d))
		buf := make([]byte, backpressureChunk)
		for i := 0; i < backpressureChunks; i++ {
			for off := 0; off < len(buf); off += 8 {
				binary.LittleEndian.PutUint64(buf[off:], rng.Uint64())
			}
			if _, err := w.Write(buf); err != nil {
				return
			}
			sum.Write(buf)
			if err := rc.Flush(); err != nil {
				return
			}
			chunksWritten.Add(1)
		}
		var out [sha256.Size]byte
		copy(out[:], sum.Sum(nil))
		digest <- out
	})))

	resp := h.do(h.newRequest(http.MethodGet, alphaDomain, "/stream", nil))
	defer resp.Body.Close()
	watchdog(t, resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	seen := sha256.New()
	first := make([]byte, backpressureChunk)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatalf("read first chunk: %v", err)
	}
	seen.Write(first)

	// Stop reading. Whatever is still in flight settles within the first
	// second; the second snapshot must then be identical.
	time.Sleep(time.Second)
	snapshot1 := chunksWritten.Load()
	time.Sleep(time.Second)
	snapshot2 := chunksWritten.Load()

	t.Logf("chunks in flight while the client was not reading: %d then %d (ceiling %d)",
		snapshot1, snapshot2, backpressureCeiling)

	if snapshot1 != snapshot2 {
		t.Errorf("upstream wrote %d then %d chunks while the client was not reading: "+
			"the proxy is buffering instead of applying backpressure", snapshot1, snapshot2)
	}
	if snapshot2 > backpressureCeiling {
		t.Errorf("%d MiB in flight while the client was not reading, want <= %d MiB",
			snapshot2, backpressureCeiling)
	}

	n, err := io.Copy(seen, resp.Body)
	if err != nil {
		t.Fatalf("drain body: %v", err)
	}
	if total := int64(backpressureChunk) + n; total != int64(backpressureChunk)*backpressureChunks {
		t.Fatalf("received %d bytes, want %d", total, int64(backpressureChunk)*backpressureChunks)
	}

	var want [sha256.Size]byte
	select {
	case want = <-digest:
	case <-time.After(failDeadline):
		t.Fatal("upstream never finished writing the body")
	}
	if got := seen.Sum(nil); !bytes.Equal(got, want[:]) {
		t.Errorf("body SHA-256 = %s, want %s", hex.EncodeToString(got), hex.EncodeToString(want[:]))
	}
}

// ---------------------------------------------------------------------------
// T-INT-07
// ---------------------------------------------------------------------------

// TestSSE_IncrementalDelivery proves events reach the client as they are
// produced. The upstream writes event N only after receiving a token on an
// unbuffered gate channel, and the client sends token N+1 only after reading
// event N. A proxy that buffered the stream to completion would deadlock on
// the very first event, because the upstream cannot produce event 1 until the
// client has seen event 0.
func TestSSE_IncrementalDelivery(t *testing.T) {
	const events = 8
	gate := make(chan struct{})

	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		// Flush the headers so the client's RoundTrip returns before the
		// first token is released. No event bytes are written here.
		_ = rc.Flush()

		for i := 0; i < events; i++ {
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
			if _, err := fmt.Fprintf(w, "data: event %d\n\n", i); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	})))

	resp := h.do(h.newRequest(http.MethodGet, alphaDomain, "/events", nil))
	defer resp.Body.Close()
	watchdog(t, resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	br := newLineReader(resp.Body)
	for i := 0; i < events; i++ {
		// The send only completes once the upstream is parked on <-gate,
		// which it reaches only after event i-1 has been written and flushed.
		gate <- struct{}{}
		line, err := br.next()
		if err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		if want := fmt.Sprintf("data: event %d", i); line != want {
			t.Fatalf("event %d = %q, want %q", i, line, want)
		}
	}
}

// ---------------------------------------------------------------------------
// T-INT-08
// ---------------------------------------------------------------------------

// TestWebSocketUpgradeEcho runs a complete RFC 6455 handshake through the
// proxy with nothing but the standard library on either side, then echoes
// opaque bytes across the hijacked connection. It also pins the upgrade guard:
// anything other than websocket is 501, which is what keeps the proxy from
// becoming a generic tunnel (§7.5).
func TestWebSocketUpgradeEcho(t *testing.T) {
	upstreamDone := make(chan struct{})
	h := newHarness(t, singleUpstream(wsEchoHandler(t, upstreamDone)))

	conn, br := dialWebSocket(t, h.Addr(), alphaDomain, "/ws")

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write frame bytes: %v", err)
	}
	echo := make([]byte, 4)
	// Read from br, not conn: ReadResponse may already have buffered bytes
	// that followed the 101 on the wire.
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Errorf("echo = %q, want %q", echo, "ping")
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	awaitClose(t, upstreamDone, "the upstream websocket handler to return after the client closed")

	t.Run("h2c_upgrade_is_501", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://"+h.Addr()+"/ws", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "h2c")
		req.Header.Set("HTTP2-Settings", "AAMAAABkAAQAAP__")
		req.Header.Set("X-Proxy-Auth", sharedSecret)
		req.Header.Set("X-Forwarded-Host", alphaDomain)
		req.Header.Set("X-Forwarded-Proto", "https")

		_, _, resp := rawRoundTrip(t, h.Addr(), req)
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		resp.Body.Close()
		assertErrorBody(t, resp, body, http.StatusNotImplemented, proxy.CodeUpgradeUnsupported)
	})
}

// ---------------------------------------------------------------------------
// T-INT-09 / T-INT-10
// ---------------------------------------------------------------------------

// TestRedirect_NotFollowedLocationRewritten asserts the proxy relays a 3xx
// instead of chasing it, and re-points a Location aimed at the upstream's own
// host back at the local domain the client used, with the client-facing scheme
// taken from X-Forwarded-Proto (§7.3).
func TestRedirect_NotFollowedLocationRewritten(t *testing.T) {
	var requests atomic.Int64
	f := singleUpstream(nil)
	up := f.Upstreams[0]
	up.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Location", "https://"+up.HostPort()+"/x")
		w.WriteHeader(http.StatusFound)
	})
	h := newHarness(t, f)

	resp, _ := h.get(alphaDomain, "/go")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	assertHeader(t, resp.Header, "Location", "https://"+alphaDomain+"/x")
	if n := requests.Load(); n != 1 {
		t.Errorf("upstream saw %d requests, want exactly 1 (the proxy must not follow redirects)", n)
	}
}

// TestRedirect_ForeignHostUntouched asserts a Location pointing anywhere else
// is relayed byte for byte, not normalised and certainly not followed: the
// proxy issues no request to a redirect target, which is what removes the
// whole redirect-based SSRF class.
func TestRedirect_ForeignHostUntouched(t *testing.T) {
	const foreign = "https://other.example.com:8443/a//b?q=1&r=%2F#frag"
	var requests atomic.Int64
	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Location", foreign)
		w.WriteHeader(http.StatusMovedPermanently)
	})))

	resp, _ := h.get(alphaDomain, "/go")
	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", resp.StatusCode)
	}
	assertHeader(t, resp.Header, "Location", foreign)
	if n := requests.Load(); n != 1 {
		t.Errorf("upstream saw %d requests, want exactly 1", n)
	}
}

// ---------------------------------------------------------------------------
// T-INT-11
// ---------------------------------------------------------------------------

// TestTLSVerification_SelfSignedIs502 proves the upstream transport verifies
// certificates. The upstream is a real TLS server whose certificate is not in
// any trust store the proxy was given, so the handshake must fail and be
// classified as upstream_tls rather than a generic bad_gateway.
func TestTLSVerification_SelfSignedIs502(t *testing.T) {
	h := newHarness(t, &fixture{Upstreams: []*upstreamFixture{{
		Name:        "alpha",
		LocalDomain: alphaDomain,
		Handler:     observeHandler(),
		TLS:         true,
		NoCABundle:  true,
	}}})

	resp, body := h.get(alphaDomain, "/x")
	assertErrorBody(t, resp, body, http.StatusBadGateway, proxy.CodeUpstreamTLS)
}

// ---------------------------------------------------------------------------
// T-INT-12
// ---------------------------------------------------------------------------

// TestResponseHeaderTimeoutIs504 pins the §6 bound on the non-streaming phase.
// The upstream stalls for a second before writing any header; the transport's
// 200 ms response_header_timeout must fire first and Classify must map the
// resulting net.Error to upstream_timeout, not to bad_gateway.
//
// The one-second stall is the contract's own observation window.
func TestResponseHeaderTimeoutIs504(t *testing.T) {
	h := newHarness(t, &fixture{Upstreams: []*upstreamFixture{{
		Name: "alpha", LocalDomain: alphaDomain,
		Transport: "response_header_timeout: 200ms\n",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(time.Second):
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusOK)
		}),
	}}})

	resp, body := h.get(alphaDomain, "/slow")
	assertErrorBody(t, resp, body, http.StatusGatewayTimeout, proxy.CodeUpstreamTimeout)
}

// ---------------------------------------------------------------------------
// T-INT-13
// ---------------------------------------------------------------------------

// TestBodyLimit_413Variants covers all three places a body limit can bite
// (§4.4). They are genuinely different code paths, and only the first is a
// clean rejection.
func TestBodyLimit_413Variants(t *testing.T) {
	const limit = 1024

	t.Run("content_length_precheck", func(t *testing.T) {
		var reached atomic.Int64
		h := newHarness(t, &fixture{
			MaxBodySize: limit,
			Upstreams: []*upstreamFixture{{
				Name: "alpha", LocalDomain: alphaDomain,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reached.Add(1)
					w.WriteHeader(http.StatusOK)
				}),
			}},
		})

		body := bytes.NewReader(bytes.Repeat([]byte("a"), limit*4))
		resp := h.do(h.newRequest(http.MethodPost, alphaDomain, "/upload", body))
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		resp.Body.Close()

		assertErrorBody(t, resp, raw, http.StatusRequestEntityTooLarge, proxy.CodeBodyTooLarge)
		if n := reached.Load(); n != 0 {
			t.Errorf("upstream saw %d requests, want 0: a declared over-limit Content-Length must be rejected before proxying", n)
		}
	})

	t.Run("chunked_upstream_drains_first", func(t *testing.T) {
		h := newHarness(t, &fixture{
			MaxBodySize: limit,
			Upstreams: []*upstreamFixture{{
				Name: "alpha", LocalDomain: alphaDomain,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Fully drain before responding, so RoundTrip has nothing
					// to prefer over the body read error.
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(http.StatusOK)
				}),
			}},
		})

		payload := &chunkedBody{bytes.NewReader(bytes.Repeat([]byte("b"), limit*8))}
		req := h.newRequest(http.MethodPost, alphaDomain, "/upload", payload)
		resp := h.do(req)
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		resp.Body.Close()

		assertErrorBody(t, resp, raw, http.StatusRequestEntityTooLarge, proxy.CodeBodyTooLarge)
		if !resp.Close && !strings.EqualFold(resp.Header.Get("Connection"), "close") {
			t.Errorf("413 response did not ask for the connection to close; "+
				"MaxBytesReader must be given the raw ResponseWriter (headers: %v)", resp.Header)
		}
	})

	t.Run("chunked_upstream_responds_first", func(t *testing.T) {
		gate := make(chan struct{})
		finish := make(chan struct{})
		responded := make(chan struct{})

		h := newHarness(t, &fixture{
			MaxBodySize:        limit,
			FrontKeepAlivesOff: true,
			Upstreams: []*upstreamFixture{{
				Name: "alpha", LocalDomain: alphaDomain,
				// See upstreamFixture.DisableKeepAlives: without it the
				// upstream drains the unread request body while flushing its
				// headers, and the response never gets out.
				DisableKeepAlives: true,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Consume only the prelude, answer, and hold the response
					// open so the proxy is still copying when the limit is hit.
					if _, err := io.ReadFull(r.Body, make([]byte, 100)); err != nil {
						t.Errorf("upstream: read prelude: %v", err)
						return
					}
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "ok")
					_ = http.NewResponseController(w).Flush()
					close(responded)
					<-finish
				}),
			}},
		})
		// Released before any server is torn down: cleanups run LIFO, and an
		// upstream handler still parked on this channel would make
		// httptest.Server.Close wait for it forever.
		t.Cleanup(func() { close(finish) })

		payload := &chunkedBody{&blockingReader{
			prelude: bytes.Repeat([]byte("p"), 100),
			gate:    gate,
			rest:    bytes.Repeat([]byte("q"), limit*8),
		}}
		resp := h.do(h.newRequest(http.MethodPost, alphaDomain, "/upload", payload))
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200: the upstream answered before reading the body", resp.StatusCode)
		}
		prefix := make([]byte, 2)
		if _, err := io.ReadFull(resp.Body, prefix); err != nil {
			t.Fatalf("read relayed body: %v", err)
		}
		awaitClose(t, responded, "the upstream to answer")

		requestID := resp.Header.Get("X-Request-Id")
		if requestID == "" {
			t.Fatal("response carried no X-Request-Id")
		}

		// Release the over-limit remainder. MaxBytesReader fails inside the
		// transport's write loop, which closes the upstream connection; the
		// proxy's in-progress body copy then aborts. Every one of those steps
		// happens before the access log line is emitted.
		close(gate)
		_, _ = io.Copy(io.Discard, resp.Body)

		line := h.log.accessLogFor(t, requestID)
		if exceeded, _ := line["body_limit_exceeded"].(bool); !exceeded {
			t.Errorf("access log = %v, want body_limit_exceeded=true", line)
		}
		if status, _ := line["status"].(float64); int(status) != http.StatusOK {
			t.Errorf("access log status = %v, want 200", line["status"])
		}
	})
}

// ---------------------------------------------------------------------------
// T-INT-14
// ---------------------------------------------------------------------------

// TestRouting_UnknownHostIs421 covers the §3.2 routing key: the proxy answers
// 421 for a host it does not serve and for one that is not a syntactically
// valid hostname, and normalises case and port before looking up.
func TestRouting_UnknownHostIs421(t *testing.T) {
	h := newHarness(t, singleUpstream(observeHandler()))

	t.Run("unknown_host", func(t *testing.T) {
		resp, body := h.get("unknown.test", "/x")
		assertErrorBody(t, resp, body, http.StatusMisdirectedRequest, proxy.CodeNoRoute)
	})

	t.Run("invalid_characters", func(t *testing.T) {
		resp, body := h.get("bad_host!", "/x")
		assertErrorBody(t, resp, body, http.StatusMisdirectedRequest, proxy.CodeNoRoute)
	})

	t.Run("uppercase_with_port_routes", func(t *testing.T) {
		resp, body := h.get(strings.ToUpper(alphaDomain)+":443", "/x")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %q)", resp.StatusCode, body)
		}
		obs := decodeObservation(t, body)
		// The upstream sees the normalised local host, not the raw header.
		assertHeader(t, obs.Header, "X-Forwarded-Host", alphaDomain)
	})
}

// ---------------------------------------------------------------------------
// T-INT-15
// ---------------------------------------------------------------------------

// TestAdmission_MissingSecretIs403 pins the admission order of §3.2: the
// shared-secret check is decided before routing, so an unauthenticated caller
// cannot use the 421/200 split to enumerate which local domains exist.
func TestAdmission_MissingSecretIs403(t *testing.T) {
	var reached atomic.Int64
	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusOK)
	})))

	cases := []struct {
		name   string
		absent bool // omit X-Proxy-Auth entirely rather than sending a value
		secret string
		domain string
	}{
		{name: "missing_known_host", absent: true, domain: alphaDomain},
		{name: "empty_known_host", secret: "", domain: alphaDomain},
		{name: "wrong_known_host", secret: "not-the-shared-secret-but-long-enough", domain: alphaDomain},
		{name: "prefix_of_secret_known_host", secret: sharedSecret[:len(sharedSecret)-1], domain: alphaDomain},
		{name: "missing_unknown_host", absent: true, domain: "unknown.test"},
		{name: "wrong_unknown_host", secret: "wrong", domain: "unknown.test"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := h.newRequest(http.MethodGet, tc.domain, "/x", nil)
			if tc.absent {
				req.Header.Del("X-Proxy-Auth")
			} else {
				req.Header.Set("X-Proxy-Auth", tc.secret)
			}
			resp := h.do(req)
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			resp.Body.Close()
			assertErrorBody(t, resp, body, http.StatusForbidden, proxy.CodeUnauthorized)
		})
	}

	if n := reached.Load(); n != 0 {
		t.Errorf("upstream saw %d requests, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// T-INT-16
// ---------------------------------------------------------------------------

// TestClientDisconnect_CancelsUpstream proves a vanished client does not leave
// an upstream request running. The request is a GET with no body on purpose:
// net/http only starts the background read that detects the disconnect once
// the request body has been consumed (§7.6 note), so a request with a body
// would surface as a body read error instead of a cancelled context.
func TestClientDisconnect_CancelsUpstream(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})

	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(cancelled)
	})))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req := h.newRequest(http.MethodGet, alphaDomain, "/block", nil).WithContext(ctx)
	done := make(chan error, 1)
	go func() {
		resp, err := h.client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()

	awaitClose(t, started, "the upstream handler to be entered")
	cancel()
	awaitCloseWithin(t, cancelled, 2*time.Second, "the upstream request context to be cancelled")
	awaitClose(t, done, "the client request to return")

	line := h.log.wait(t, "an access log line recording the disconnect", func(m map[string]any) bool {
		status, _ := m["status"].(float64)
		code, _ := m["error"].(string)
		return int(status) == 499 && code == string(proxy.CodeClientGone)
	})
	t.Logf("disconnect access log: %v", line)
}

// ---------------------------------------------------------------------------
// T-INT-17
// ---------------------------------------------------------------------------

// TestTransportReuse_SingleConnection proves the per-upstream transport keeps
// its keep-alive pool: ten sequential requests must share one upstream TCP
// connection. The counter is the upstream server's own ConnState hook, which
// sees every accepted connection and is the only honest way to count them.
func TestTransportReuse_SingleConnection(t *testing.T) {
	t.Run("http1_keepalive", func(t *testing.T) {
		var conns atomic.Int64
		h := newHarness(t, &fixture{Upstreams: []*upstreamFixture{{
			Name: "alpha", LocalDomain: alphaDomain, Handler: observeHandler(),
			ConnState: func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					conns.Add(1)
				}
			},
		}}})

		for i := 0; i < 10; i++ {
			resp, body := h.get(alphaDomain, fmt.Sprintf("/n/%d", i))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("request %d: status = %d, want 200 (%q)", i, resp.StatusCode, body)
			}
		}
		if n := conns.Load(); n != 1 {
			t.Errorf("upstream accepted %d connections for 10 sequential requests, want 1", n)
		}
	})

	t.Run("http2_over_tls", func(t *testing.T) {
		var conns atomic.Int64
		h := newHarness(t, &fixture{Upstreams: []*upstreamFixture{{
			Name: "alpha", LocalDomain: alphaDomain, Handler: observeHandler(),
			HTTP2:     true,
			Transport: "force_http2: true\n",
			ConnState: func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					conns.Add(1)
				}
			},
		}}})

		for i := 0; i < 10; i++ {
			resp, body := h.get(alphaDomain, fmt.Sprintf("/n/%d", i))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("request %d: status = %d, want 200 (%q)", i, resp.StatusCode, body)
			}
			obs := decodeObservation(t, body)
			if obs.ProtoMajor != 2 {
				t.Fatalf("request %d reached the upstream as %s, want HTTP/2", i, obs.Proto)
			}
		}
		if n := conns.Load(); n != 1 {
			t.Errorf("upstream accepted %d connections for 10 sequential requests, want 1", n)
		}
	})
}

// ---------------------------------------------------------------------------
// T-INT-18
// ---------------------------------------------------------------------------

// TestConcurrency_NoPolicyBleed is the designated bleed detector (§11.3). Two
// upstreams with deliberately conflicting policies are hammered at once; each
// rejects the other's marker. Under -race this also exercises the claim that
// a compiled *headers.Policy is safe to share across goroutines.
func TestConcurrency_NoPolicyBleed(t *testing.T) {
	var alphaBad, betaBad atomic.Int64

	marked := func(tag, foreign string, bad *atomic.Int64) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("X-Upstream-Tag"); got != tag {
				bad.Add(1)
			}
			if r.Header.Get(foreign) != "" {
				bad.Add(1)
			}
			w.Header().Set("X-Served-By", tag)
			w.WriteHeader(http.StatusOK)
		}
	}

	h := newHarness(t, &fixture{Upstreams: []*upstreamFixture{
		{
			Name: "alpha", LocalDomain: alphaDomain,
			Handler: marked("alpha", "X-Only-Beta", &alphaBad),
			RequestHeaders: `
mode: denylist
remove: ["X-Only-Beta"]
set:
  X-Upstream-Tag: "alpha"
`,
		},
		{
			Name: "beta", LocalDomain: betaDomain,
			Handler: marked("beta", "X-Only-Alpha", &betaBad),
			RequestHeaders: `
mode: denylist
remove: ["X-Only-Alpha"]
set:
  X-Upstream-Tag: "beta"
`,
		},
	}})

	const requests = 200
	var wg sync.WaitGroup
	var mismatched atomic.Int64
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			domain, tag := alphaDomain, "alpha"
			if i%2 == 1 {
				domain, tag = betaDomain, "beta"
			}
			req := h.newRequest(http.MethodGet, domain, fmt.Sprintf("/n/%d", i), nil)
			req.Header.Set("X-Only-Alpha", "a")
			req.Header.Set("X-Only-Beta", "b")
			resp, err := h.client.Do(req)
			if err != nil {
				t.Errorf("request %d: %v", i, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Served-By") != tag {
				mismatched.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if n := alphaBad.Load(); n != 0 {
		t.Errorf("alpha upstream saw %d requests carrying beta's policy", n)
	}
	if n := betaBad.Load(); n != 0 {
		t.Errorf("beta upstream saw %d requests carrying alpha's policy", n)
	}
	if n := mismatched.Load(); n != 0 {
		t.Errorf("%d of %d responses came from the wrong upstream", n, requests)
	}
}

// ---------------------------------------------------------------------------
// T-INT-19
// ---------------------------------------------------------------------------

// TestHopByHopStrippedTrailersSurvive checks the connection-scoped headers
// never reach the upstream, that the one hop-by-hop header with end-to-end
// meaning — TE: trailers — is re-added, and that upstream trailers arrive at
// the client, which only works if the access-log wrapper returns the real
// header map rather than a copy (§7.8, §10.1).
func TestHopByHopStrippedTrailersSurvive(t *testing.T) {
	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Trailer-One")
		observeHandler()(w, r)
		w.Header().Set("X-Trailer-One", "trailer-value")
	})))

	req := h.newRequest(http.MethodGet, alphaDomain, "/hop", nil)
	req.Header.Set("X-Foo", "foo-value")
	req.Header.Set("Connection", "X-Foo")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("Proxy-Authorization", "Basic Zm9vOmJhcg==")
	req.Header.Set("Te", "trailers")

	resp := h.do(req)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	defer resp.Body.Close()

	obs := decodeObservation(t, body)
	assertNoHeader(t, obs.Header, "X-Foo")
	assertNoHeader(t, obs.Header, "Keep-Alive")
	assertNoHeader(t, obs.Header, "Proxy-Authorization")
	assertNoHeader(t, obs.Header, "Connection")
	assertHeader(t, obs.Header, "Te", "trailers")

	if got := resp.Trailer.Get("X-Trailer-One"); got != "trailer-value" {
		t.Errorf("response trailer X-Trailer-One = %q, want %q (trailers: %v)", got, "trailer-value", resp.Trailer)
	}
}

// ---------------------------------------------------------------------------
// T-INT-20
// ---------------------------------------------------------------------------

// TestGzipPassthroughByteIdentical proves the proxy never re-codes a body.
// The second case is the one that matters: with Transport.DisableCompression
// false, an outbound request carrying no Accept-Encoding would have one added
// by the transport, which would then transparently decompress the reply and
// delete Content-Encoding and Content-Length (§7.1).
func TestGzipPassthroughByteIdentical(t *testing.T) {
	plain := bytes.Repeat([]byte("compress me, byte for byte. "), 512)
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(plain); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	payload := compressed.Bytes()

	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Saw-Accept-Encoding", r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		_, _ = w.Write(payload)
	})))

	check := func(t *testing.T, client *http.Client, req *http.Request, wantUpstreamAE string) {
		t.Helper()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		assertHeader(t, resp.Header, "Content-Encoding", "gzip")
		assertHeader(t, resp.Header, "X-Saw-Accept-Encoding", wantUpstreamAE)
		if !bytes.Equal(body, payload) {
			t.Errorf("body was altered in transit: got %d bytes, want %d", len(body), len(payload))
		}
	}

	t.Run("client_sends_accept_encoding", func(t *testing.T) {
		// Setting Accept-Encoding by hand suppresses net/http's transparent
		// decompression, so the client sees exactly what the proxy relayed.
		req := h.newRequest(http.MethodGet, alphaDomain, "/gz", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		check(t, h.client, req, "gzip")
	})

	t.Run("client_sends_none", func(t *testing.T) {
		client := newClient(t, &http.Transport{DisableCompression: true})
		req := h.newRequest(http.MethodGet, alphaDomain, "/gz", nil)
		check(t, client, req, "")
	})
}

// ---------------------------------------------------------------------------
// T-INT-21
// ---------------------------------------------------------------------------

// TestExpect100Continue checks the interim-response path of §7.7. Expect is
// end to end, so the upstream must see it; the client may observe one or two
// 100s (the inbound server emits its own when the body is first read, and the
// Got1xxResponse hook may relay the upstream's), which is why nothing here
// counts them.
func TestExpect100Continue(t *testing.T) {
	payload := bytes.Repeat([]byte("E"), 1<<20)
	want := sha256.Sum256(payload)

	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Saw-Expect", r.Header.Get("Expect"))
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Errorf("upstream: echo body: %v", err)
		}
	})))

	client := newClient(t, &http.Transport{ExpectContinueTimeout: 2 * time.Second})
	req := h.newRequest(http.MethodPost, alphaDomain, "/echo", bytes.NewReader(payload))
	req.Header.Set("Expect", "100-continue")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = int64(len(payload))

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	echoed, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	assertHeader(t, resp.Header, "X-Saw-Expect", "100-continue")
	if got := sha256.Sum256(echoed); got != want {
		t.Errorf("echoed %d bytes with digest %x, want %d bytes with %x",
			len(echoed), got, len(payload), want)
	}
}

// ---------------------------------------------------------------------------
// T-INT-22
// ---------------------------------------------------------------------------

// TestLogRedaction_NoSecretsInOutput is acceptance criterion 10: no secret,
// cookie or Authorization value appears in any log line. The values below are
// distinctive strings, so a single occurrence anywhere in the captured output
// is a leak.
func TestLogRedaction_NoSecretsInOutput(t *testing.T) {
	const (
		authValue   = "Bearer zzz-authorization-must-not-be-logged"
		cookieValue = "session=zzz-cookie-must-not-be-logged"
		setCookie   = "sid=zzz-set-cookie-must-not-be-logged; Path=/; HttpOnly"
		apiKey      = "zzz-api-key-must-not-be-logged"
	)

	h := newHarness(t, &fixture{Upstreams: []*upstreamFixture{{
		Name: "alpha", LocalDomain: alphaDomain,
		Cookies: "forward_request_cookies: true\npass_set_cookie: true\n",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", setCookie)
			w.WriteHeader(http.StatusOK)
		}),
	}}})

	req := h.newRequest(http.MethodGet, alphaDomain, "/secrets", nil)
	req.Header.Set("Authorization", authValue)
	req.Header.Set("Cookie", cookieValue)
	req.Header.Set("X-Api-Key", apiKey)
	resp := h.do(req)
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	resp.Body.Close()

	requestID := resp.Header.Get("X-Request-Id")
	if requestID == "" {
		t.Fatal("response carried no X-Request-Id")
	}
	// Wait for the access log line so the assertion runs against complete
	// output rather than whatever happened to be flushed.
	h.log.accessLogFor(t, requestID)

	output := h.log.String()
	for _, secret := range []string{authValue, cookieValue, setCookie, apiKey, sharedSecret} {
		if strings.Contains(output, secret) {
			t.Errorf("log output leaked %q", secret)
		}
	}
}

// ---------------------------------------------------------------------------
// T-INT-23
// ---------------------------------------------------------------------------

// waitForAddr blocks until Run has opened the listener. Server.Ready is closed
// once net.Listen has succeeded and Addr is guaranteed non-nil from then on,
// so this is a channel wait, not a poll; the deadline only turns a Run that
// never listened into a readable failure.
func waitForAddr(t *testing.T, s *server.Server) net.Addr {
	t.Helper()
	select {
	case <-s.Ready():
		return s.Addr()
	case <-time.After(failDeadline):
		t.Fatal("server never published a listen address")
		return nil
	}
}

// TestGracefulShutdown_InFlightAndWebSocket exercises §10.4 end to end: a
// request already in flight when shutdown starts is allowed to finish, while
// a hijacked WebSocket — which http.Server.Shutdown explicitly neither closes
// nor waits for — is closed by the connection tracker before Run returns.
func TestGracefulShutdown_InFlightAndWebSocket(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	wsUpstreamDone := make(chan struct{})

	f := &fixture{Upstreams: []*upstreamFixture{{
		Name: "alpha", LocalDomain: alphaDomain,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ws" {
				wsEchoHandler(t, wsUpstreamDone)(w, r)
				return
			}
			close(started)
			<-release
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "slow-but-complete")
		}),
	}}}

	cfg, err := parseFixture(t, f)
	if err != nil {
		t.Fatalf("config did not validate: %v", err)
	}
	handler, _, _ := buildStack(t, cfg)

	srvCfg := cfg.Server
	srvCfg.Listen = "127.0.0.1:0"
	const grace = 3 * time.Second
	srvCfg.ShutdownGrace = config.Duration(grace)

	srv := server.New(srvCfg, handler, nil)
	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	// runDone is separate from runErr so that the cleanup can wait for Run to
	// have returned without competing with the body of the test for the one
	// value on runErr.
	runDone := make(chan struct{})
	go func() {
		runErr <- srv.Run(ctx)
		close(runDone)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(failDeadline):
		}
	})

	addr := waitForAddr(t, srv).String()

	// An open WebSocket, hijacked on both sides.
	wsConn, wsReader := dialWebSocket(t, addr, alphaDomain, "/ws")
	wsClosed := make(chan error, 1)
	go func() {
		_, err := wsReader.Read(make([]byte, 1))
		wsClosed <- err
	}()

	// An in-flight request the upstream has not answered yet.
	client := newClient(t, nil)
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/slow", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Proxy-Auth", sharedSecret)
	req.Header.Set("X-Forwarded-Host", alphaDomain)
	req.Header.Set("X-Forwarded-Proto", "https")

	type result struct {
		status int
		body   []byte
		err    error
	}
	slow := make(chan result, 1)
	go func() {
		resp, err := client.Do(req)
		if err != nil {
			slow <- result{err: err}
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		slow <- result{status: resp.StatusCode, body: body, err: err}
	}()

	awaitClose(t, started, "the slow upstream handler to be entered")

	// SIGTERM, as Run sees it.
	cancel()
	close(release)

	got := <-slow
	if got.err != nil {
		t.Fatalf("in-flight request failed after shutdown began: %v", got.err)
	}
	if got.status != http.StatusOK || string(got.body) != "slow-but-complete" {
		t.Errorf("in-flight response = %d %q, want 200 %q", got.status, got.body, "slow-but-complete")
	}

	select {
	case <-wsClosed:
	case <-time.After(grace + failDeadline):
		t.Errorf("the hijacked WebSocket was still open %s after shutdown began", grace)
	}
	_ = wsConn.Close()
	awaitClose(t, wsUpstreamDone, "the upstream WebSocket handler to return")

	select {
	case err := <-runErr:
		if err != nil {
			t.Errorf("Run returned %v, want nil after a clean shutdown", err)
		}
	case <-time.After(grace + failDeadline):
		t.Fatalf("Run did not return within %s of shutdown", grace)
	}
}

// ---------------------------------------------------------------------------
// T-INT-24
// ---------------------------------------------------------------------------

// TestRequestIDPropagation covers §4.1: a well-formed inbound id is reused, a
// malformed or absent one is replaced, the upstream sees exactly one, and the
// upstream's own X-Request-Id on the response is overwritten with ours.
func TestRequestIDPropagation(t *testing.T) {
	h := newHarness(t, singleUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "upstream-id-that-must-be-replaced")
		observeHandler()(w, r)
	})))

	call := func(t *testing.T, inbound string, set bool) (observation, *http.Response) {
		t.Helper()
		req := h.newRequest(http.MethodGet, alphaDomain, "/id", nil)
		if set {
			req.Header.Set("X-Request-Id", inbound)
		}
		resp := h.do(req)
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		resp.Body.Close()
		return decodeObservation(t, body), resp
	}

	valid := func(t *testing.T, id string) {
		t.Helper()
		if id == "" || len(id) > 128 {
			t.Fatalf("request id %q has an impossible length", id)
		}
		for _, r := range id {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
				r == '.', r == '_', r == '-':
			default:
				t.Fatalf("request id %q contains %q, which §4.1 does not allow", id, r)
			}
		}
	}

	t.Run("valid_inbound_is_reused", func(t *testing.T) {
		const inbound = "Req.id_0123-ABC"
		obs, resp := call(t, inbound, true)
		assertHeader(t, resp.Header, "X-Request-Id", inbound)
		if got := obs.Header.Values("X-Request-Id"); len(got) != 1 || got[0] != inbound {
			t.Errorf("upstream saw X-Request-Id = %v, want exactly one %q", got, inbound)
		}
	})

	t.Run("invalid_inbound_is_replaced", func(t *testing.T) {
		const inbound = "not a valid id"
		obs, resp := call(t, inbound, true)
		got := resp.Header.Get("X-Request-Id")
		if got == inbound {
			t.Errorf("X-Request-Id = %q, want a replacement for the malformed inbound value", got)
		}
		valid(t, got)
		if up := obs.Header.Values("X-Request-Id"); len(up) != 1 || up[0] != got {
			t.Errorf("upstream saw X-Request-Id = %v, want exactly one %q", up, got)
		}
	})

	t.Run("missing_is_generated", func(t *testing.T) {
		obs, resp := call(t, "", false)
		got := resp.Header.Get("X-Request-Id")
		valid(t, got)
		if up := obs.Header.Values("X-Request-Id"); len(up) != 1 || up[0] != got {
			t.Errorf("upstream saw X-Request-Id = %v, want exactly one %q", up, got)
		}
	})

	t.Run("upstream_response_value_is_overwritten", func(t *testing.T) {
		_, resp := call(t, "", false)
		if got := resp.Header.Values("X-Request-Id"); len(got) != 1 ||
			got[0] == "upstream-id-that-must-be-replaced" {
			t.Errorf("response X-Request-Id = %v, want exactly one proxy-generated value", got)
		}
	})
}

// ---------------------------------------------------------------------------
// T-INT-25
// ---------------------------------------------------------------------------

// TestBlockedDestination_LoopbackIs502 exercises the connect-time SSRF guard.
// The target is spelled "localhost" rather than "127.0.0.1" on purpose: §8.2
// refuses to *start* with a private IP literal as a target when
// allow_private_ips is false, so an IP literal would make this a startup test
// instead of the connect-time test §14.25 asks for. With a name, validation
// passes and netguard.Control is the only thing between the proxy and the
// loopback address the name resolves to.
func TestBlockedDestination_LoopbackIs502(t *testing.T) {
	var conns atomic.Int64
	f := &fixture{
		AllowPrivateIPs:   boolPtr(false),
		ExtraDestinations: []string{"localhost"},
		Upstreams: []*upstreamFixture{{
			Name: "alpha", LocalDomain: alphaDomain,
			Handler:        observeHandler(),
			TargetHostName: "localhost",
			ConnState: func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					conns.Add(1)
				}
			},
		}},
	}

	h := newHarness(t, f)
	if h.cfg.Security.AllowPrivateIPs {
		t.Fatal("fixture did not take effect: allow_private_ips is still true")
	}

	resp, body := h.get(alphaDomain, "/blocked")
	assertErrorBody(t, resp, body, http.StatusBadGateway, proxy.CodeBlockedDestination)

	if n := conns.Load(); n != 0 {
		t.Errorf("upstream accepted %d connections, want 0: the dial must be refused before connect", n)
	}

	line := h.log.wait(t, "a warn log line naming the blocked address", func(m map[string]any) bool {
		code, _ := m["error_code"].(string)
		return code == string(proxy.CodeBlockedDestination)
	})
	if level, _ := line["level"].(string); !strings.EqualFold(level, "warn") {
		t.Errorf("blocked destination logged at %q, want warn", level)
	}
	detail, _ := line["error"].(string)
	if !strings.Contains(detail, "127.0.0.1") && !strings.Contains(detail, "::1") {
		t.Errorf("blocked destination log line does not name the IP: %q", detail)
	}
}

// ---------------------------------------------------------------------------
// T-INT-26
// ---------------------------------------------------------------------------

// TestSIGHUPReload drives the optional Phase 5 reload of §8.3 against the real
// binary, because that is where it lives: cmd/proxy owns the signal handler
// and the atomic.Pointer swap, and package main cannot be imported. The test
// builds the command, runs it against a config file it then rewrites, and
// uses the process's own JSON log as the synchronisation point — the swap
// happens before the line that reports it, so a request issued after the line
// is guaranteed to see the new router.
func TestSIGHUPReload(t *testing.T) {
	upstream := &upstreamFixture{
		Name: "alpha", LocalDomain: alphaDomain, Handler: observeHandler(),
	}
	listen := freeAddr(t)
	healthListen := freeAddr(t)

	policy := func(version string) string {
		return fmt.Sprintf("mode: denylist\nset:\n  X-Policy-Version: %q\n", version)
	}
	render := func(version string) string {
		upstream.RequestHeaders = policy(version)
		return configYAML(&fixture{
			Upstreams:    []*upstreamFixture{upstream},
			Listen:       listen,
			HealthListen: healthListen,
		})
	}

	// startUpstreams is normally called by parseFixture; here the config file
	// is written for a child process, so the upstream is started by hand.
	startUpstreams(t, &fixture{Upstreams: []*upstreamFixture{upstream}})

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	writeConfig := func(t *testing.T, body string) {
		t.Helper()
		if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	writeConfig(t, render("one"))

	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("locate module root: %v", err)
	}
	binary := filepath.Join(dir, "proxy-under-test")
	build := exec.Command("go", "build", "-o", binary, "./cmd/proxy")
	build.Dir = root
	build.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building cmd/proxy failed, so the SIGHUP reload of §8.3 cannot be exercised: %v\n%s", err, out)
	}

	sink := newLogSink()
	cmd := exec.Command(binary, "-config", configPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), secretEnvVar+"="+sharedSecret)
	cmd.Stdout = sink
	cmd.Stderr = sink
	if err := cmd.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	stopped := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		stopped <- cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(failDeadline):
			_ = cmd.Process.Kill()
		}
	})

	// Readiness is published by the child's own health listener (§10.2).
	ready := false
	for deadline := time.Now().Add(failDeadline); time.Now().Before(deadline); {
		if server.HealthCheck(healthListen, time.Second) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("proxy never became ready on %s\n--- output ---\n%s", healthListen, sink.String())
	}

	client := newClient(t, nil)
	version := func(t *testing.T) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://"+listen+"/id", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("X-Proxy-Auth", sharedSecret)
		req.Header.Set("X-Forwarded-Host", alphaDomain)
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%q)", resp.StatusCode, body)
		}
		return decodeObservation(t, body).Header.Get("X-Policy-Version")
	}

	if got := version(t); got != "one" {
		t.Fatalf("X-Policy-Version = %q before reload, want %q", got, "one")
	}

	t.Run("changed_policy_applies_to_the_next_request", func(t *testing.T) {
		writeConfig(t, render("two"))
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("SIGHUP: %v", err)
		}
		sink.wait(t, "the reload confirmation", func(m map[string]any) bool {
			msg, _ := m["msg"].(string)
			return strings.Contains(msg, "reloaded")
		})
		if got := version(t); got != "two" {
			t.Errorf("X-Policy-Version = %q after reload, want %q", got, "two")
		}
	})

	t.Run("invalid_file_keeps_the_running_policy", func(t *testing.T) {
		writeConfig(t, "server:\n  listen: \"not-an-address\"\nupstreams: {}\n")
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("SIGHUP: %v", err)
		}
		sink.wait(t, "the rejected-reload log line", func(m map[string]any) bool {
			msg, _ := m["msg"].(string)
			level, _ := m["level"].(string)
			return strings.Contains(msg, "reload rejected") && strings.EqualFold(level, "error")
		})
		if got := version(t); got != "two" {
			t.Errorf("X-Policy-Version = %q after a rejected reload, want the previous %q", got, "two")
		}
	})

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("proxy exited with %v, want a clean exit", err)
		}
	case <-time.After(failDeadline):
		t.Error("proxy did not exit after SIGTERM")
	}
}
