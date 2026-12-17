package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"

	"github.com/local/go-proxy/internal/config"
	"github.com/local/go-proxy/internal/netguard"
)

// bufferSize is the size of every buffer in the ReverseProxy BufferPool.
// ReverseProxy hands the slice it got from Get straight back to Put, so a
// fixed size keeps the pool homogeneous (§11.3).
const bufferSize = 32 * 1024

// maxResponseHeaderBytes bounds how much header a hostile or broken upstream
// can make this process buffer before the response is rejected.
const maxResponseHeaderBytes = 1 << 20

// newTransport builds the one *http.Transport an Upstream owns (spec §6). It
// is called exactly once per upstream, from NewUpstream, and the result is
// never mutated afterwards (§11.3).
//
// Three settings here are load-bearing and must not be "tidied away":
//
//   - Proxy is nil, not http.ProxyFromEnvironment. Inheriting HTTP_PROXY would
//     route every upstream request through an operator-controlled host and
//     silently bypass the dialer's SSRF guard, since the only address dialled
//     would be the proxy's.
//   - DisableCompression is true. With it false the transport appends
//     Accept-Encoding: gzip to any outbound request that lacks one — which is
//     exactly what an allowlist header policy produces — and then
//     transparently decompresses the response and deletes Content-Encoding and
//     Content-Length. That would turn byte-identical passthrough into silent
//     re-encoding (§7.1).
//   - Protocols is set explicitly. Transport.protocols() disables HTTP/2
//     whenever a custom DialContext or TLSClientConfig is present unless
//     ForceAttemptHTTP2 or Protocols says otherwise, and this transport always
//     has both. Protocols is the Go 1.24+ spelling of that opt-in.
//
// There is deliberately no overall request deadline: RoundTrip's context also
// governs the response body read, so any such deadline would truncate a
// streaming or large response. The non-streaming phase is bounded by
// DialTimeout + TLSHandshakeTimeout + ResponseHeaderTimeout instead (§6).
func newTransport(tc *config.TransportConfig, allowPrivateIPs bool) (*http.Transport, error) {
	if tc == nil {
		return nil, fmt.Errorf("proxy: nil transport config")
	}

	pool, err := caPool(tc.CABundle)
	if err != nil {
		return nil, err
	}

	// Control runs after name resolution with the concrete IP of every
	// candidate address, which is what makes it immune to the DNS-rebinding
	// TOCTOU that a resolve-then-validate check has (§9.2).
	dialer := &net.Dialer{
		Timeout: tc.DialTimeout.D(),
		Control: netguard.Control(allowPrivateIPs),
	}

	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(tc.ForceHTTP2)

	return &http.Transport{
		Proxy:       nil,
		DialContext: dialer.DialContext,
		// InsecureSkipVerify is never set, by any config key (§9.3).
		// NextProtos is left alone: http2configureTransports maintains it.
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
		TLSHandshakeTimeout:    tc.TLSHandshakeTimeout.D(),
		ResponseHeaderTimeout:  tc.ResponseHeaderTimeout.D(),
		IdleConnTimeout:        tc.IdleConnTimeout.D(),
		ExpectContinueTimeout:  tc.ExpectContinueTimeout.D(),
		MaxIdleConns:           tc.MaxIdleConns,
		MaxIdleConnsPerHost:    tc.MaxIdleConnsPerHost,
		MaxConnsPerHost:        tc.MaxConnsPerHost,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		DisableCompression:     true,
		// Keep-alives stay on: disabling them would add Connection: close to
		// every outbound request, which conflicts with upgrades (§7.5).
		DisableKeepAlives: false,
		Protocols:         protos,
	}, nil
}

// caPool returns the root pool for the upstream. An empty bundle path yields a
// nil pool, which tells crypto/tls to use the host roots.
//
// A bundle that parses to zero certificates is a startup failure rather than a
// silent fallback to the system pool: an operator who pinned a private CA and
// typo'd the file must not end up trusting the public web instead (§6).
func caPool(bundle string) (*x509.CertPool, error) {
	if bundle == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(bundle)
	if err != nil {
		return nil, fmt.Errorf("proxy: ca_bundle %q: %w", bundle, err)
	}
	// The bundle is additive: upstreams keep working against public CAs.
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("proxy: ca_bundle %q: no certificates found", bundle)
	}
	return pool, nil
}

// bufferPool is the ReverseProxy BufferPool of §7. It is the only shared
// mutable structure on the hot path.
//
// Get must return exactly bufferSize bytes: ReverseProxy calls Put with the
// slice it was handed, so a pool that returned slices of mixed length would
// stay consistent but a caller that trusted the length would not.
type bufferPool struct {
	pool sync.Pool
}

func newBufferPool() *bufferPool {
	return &bufferPool{
		pool: sync.Pool{
			New: func() any {
				b := make([]byte, bufferSize)
				return &b
			},
		},
	}
}

func (p *bufferPool) Get() []byte {
	b, ok := p.pool.Get().(*[]byte)
	if !ok || b == nil || len(*b) != bufferSize {
		return make([]byte, bufferSize)
	}
	return *b
}

func (p *bufferPool) Put(b []byte) {
	if len(b) != bufferSize {
		return
	}
	p.pool.Put(&b)
}
