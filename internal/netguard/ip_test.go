package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// mustAddr parses a literal address that the test author guarantees is valid.
func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("netip.ParseAddr(%q): %v", s, err)
	}
	return a
}

// T-NET-01: the exhaustive classification table. Every range netguard blocks
// is listed explicitly, paired where it is meaningful with an accepted
// neighbour immediately outside the range, so that an over-broad check is as
// visible a failure as a missing one.
func TestIsPublicUnicast_Table(t *testing.T) {
	cases := []struct {
		name string
		addr string
		want bool
	}{
		// --- IPv4 loopback 127.0.0.0/8 ---
		{"ipv4_loopback_127.0.0.1", "127.0.0.1", false},
		{"ipv4_loopback_127.1.2.3", "127.1.2.3", false},
		{"ipv4_loopback_top_127.255.255.254", "127.255.255.254", false},
		{"ipv4_loopback_neighbour_below_126.255.255.255", "126.255.255.255", true},
		{"ipv4_loopback_neighbour_above_128.0.0.1", "128.0.0.1", true},

		// --- IPv6 loopback ::1 ---
		{"ipv6_loopback_::1", "::1", false},

		// --- RFC 1918 10.0.0.0/8 ---
		{"rfc1918_10.0.0.0", "10.0.0.0", false},
		{"rfc1918_10.0.0.1", "10.0.0.1", false},
		{"rfc1918_10.255.255.255", "10.255.255.255", false},
		{"rfc1918_10_neighbour_below_9.255.255.255", "9.255.255.255", true},
		{"rfc1918_10_neighbour_above_11.0.0.1", "11.0.0.1", true},

		// --- RFC 1918 172.16.0.0/12 ---
		{"rfc1918_172.16.0.1", "172.16.0.1", false},
		{"rfc1918_172.20.10.5", "172.20.10.5", false},
		{"rfc1918_172.31.255.255", "172.31.255.255", false},
		{"rfc1918_172_neighbour_below_172.15.255.255", "172.15.255.255", true},
		{"rfc1918_172_neighbour_above_172.32.0.1", "172.32.0.1", true},

		// --- RFC 1918 192.168.0.0/16 ---
		{"rfc1918_192.168.0.1", "192.168.0.1", false},
		{"rfc1918_192.168.255.255", "192.168.255.255", false},
		{"rfc1918_192.168_neighbour_below_192.167.255.255", "192.167.255.255", true},
		{"rfc1918_192.168_neighbour_above_192.169.0.1", "192.169.0.1", true},

		// --- RFC 3927 link-local 169.254.0.0/16 (incl. cloud metadata) ---
		{"linklocal_169.254.0.1", "169.254.0.1", false},
		{"linklocal_cloud_metadata_169.254.169.254", "169.254.169.254", false},
		{"linklocal_169.254.255.255", "169.254.255.255", false},
		{"linklocal_neighbour_below_169.253.255.255", "169.253.255.255", true},
		{"linklocal_neighbour_above_169.255.0.1", "169.255.0.1", true},

		// --- RFC 6598 CGNAT 100.64.0.0/10 ---
		{"cgnat_100.64.0.0", "100.64.0.0", false},
		{"cgnat_100.100.1.1", "100.100.1.1", false},
		{"cgnat_100.127.255.255", "100.127.255.255", false},
		{"cgnat_neighbour_below_100.63.255.255", "100.63.255.255", true},
		{"cgnat_neighbour_above_100.128.0.0", "100.128.0.0", true},

		// --- Unspecified / "this network" 0.0.0.0/8 ---
		{"unspecified_0.0.0.0", "0.0.0.0", false},
		{"this_network_0.1.2.3", "0.1.2.3", false},
		{"this_network_0.255.255.255", "0.255.255.255", false},
		{"this_network_neighbour_above_1.0.0.1", "1.0.0.1", true},

		// --- IPv6 unspecified :: ---
		{"ipv6_unspecified_::", "::", false},

		// --- Broadcast and RFC 1112 reserved 240.0.0.0/4 ---
		{"broadcast_255.255.255.255", "255.255.255.255", false},
		{"reserved_240.0.0.1", "240.0.0.1", false},
		{"reserved_250.1.2.3", "250.1.2.3", false},

		// --- IPv4 multicast 224.0.0.0/4 ---
		{"multicast_v4_224.0.0.1", "224.0.0.1", false},
		{"multicast_v4_239.255.255.255", "239.255.255.255", false},
		{"multicast_v4_neighbour_below_223.255.255.255", "223.255.255.255", true},

		// --- IPv6 multicast ff00::/8 ---
		{"multicast_v6_interface_local_ff01::1", "ff01::1", false},
		{"multicast_v6_link_local_ff02::1", "ff02::1", false},
		{"multicast_v6_global_ff0e::1", "ff0e::1", false},
		{"multicast_v6_ff00::", "ff00::", false},
		{"multicast_v6_ffff::1", "ffff::1", false},

		// --- IPv6 ULA fc00::/7 (no accepted neighbour: fbff:: is outside 2000::/3) ---
		{"ula_fc00::1", "fc00::1", false},
		{"ula_fd00::1", "fd00::1", false},
		{"ula_fdff:ffff::1", "fdff:ffff::1", false},
		{"ula_neighbour_below_fbff::1_also_blocked", "fbff::1", false},

		// --- IPv6 link-local fe80::/10 ---
		{"ipv6_linklocal_fe80::1", "fe80::1", false},
		{"ipv6_linklocal_febf:ffff::1", "febf:ffff::1", false},

		// --- IPv6 deprecated site-local fec0::/10 (no stdlib predicate) ---
		{"ipv6_sitelocal_fec0::1", "fec0::1", false},

		// --- RFC 6890 IETF protocol assignments 192.0.0.0/24 ---
		{"ietf_protocol_192.0.0.1", "192.0.0.1", false},
		{"ietf_protocol_nat64_discovery_192.0.0.170", "192.0.0.170", false},
		{"ietf_protocol_neighbour_above_192.0.1.1", "192.0.1.1", true},

		// --- RFC 2544 benchmarking 198.18.0.0/15 ---
		{"benchmark_198.18.0.1", "198.18.0.1", false},
		{"benchmark_198.19.255.255", "198.19.255.255", false},
		{"benchmark_neighbour_below_198.17.255.255", "198.17.255.255", true},
		{"benchmark_neighbour_above_198.20.0.1", "198.20.0.1", true},

		// --- RFC 5737 documentation ranges ---
		{"doc_testnet1_192.0.2.1", "192.0.2.1", false},
		{"doc_testnet1_neighbour_above_192.0.3.1", "192.0.3.1", true},
		{"doc_testnet2_198.51.100.1", "198.51.100.1", false},
		{"doc_testnet2_neighbour_below_198.51.99.1", "198.51.99.1", true},
		{"doc_testnet3_203.0.113.1", "203.0.113.1", false},
		{"doc_testnet3_neighbour_above_203.0.114.1", "203.0.114.1", true},

		// --- RFC 7526 deprecated 6to4 relay anycast 192.88.99.0/24 ---
		{"6to4_relay_192.88.99.1", "192.88.99.1", false},
		{"6to4_relay_neighbour_above_192.88.100.1", "192.88.100.1", true},

		// --- IPv6 special-purpose ranges inside 2000::/3 ---
		{"teredo_2001::1", "2001::1", false},
		{"teredo_2001:0:ffff::1", "2001:0:ffff::1", false},
		{"teredo_neighbour_2001:1::1", "2001:1::1", true},
		{"benchmark_v6_2001:2::1", "2001:2::1", false},
		{"orchidv2_2001:20::1", "2001:20::1", false},
		{"orchidv2_2001:2f:ffff::1", "2001:2f:ffff::1", false},
		{"orchidv2_neighbour_2001:30::1", "2001:30::1", true},
		{"doc_v6_2001:db8::1", "2001:db8::1", false},
		{"doc_v6_2001:db8:ffff::1", "2001:db8:ffff::1", false},
		{"doc_v6_neighbour_below_2001:db7::1", "2001:db7::1", true},
		{"doc_v6_neighbour_above_2001:db9::1", "2001:db9::1", true},
		{"6to4_2002::1", "2002::1", false},
		{"6to4_2002:7f00:1::1", "2002:7f00:1::1", false},
		{"6to4_neighbour_above_2003::1", "2003::1", true},
		{"doc_v6_rfc9637_3fff::1", "3fff::1", false},
		{"doc_v6_rfc9637_3fff:fff::1", "3fff:fff::1", false},
		{"doc_v6_rfc9637_neighbour_above_3fff:1000::1", "3fff:1000::1", true},

		// --- IPv6 special-purpose ranges outside 2000::/3 ---
		{"discard_only_100::1", "100::1", false},
		{"srv6_sid_5f00::1", "5f00::1", false},
		{"ipv4_compatible_::7f00:1", "::7f00:1", false},
		{"ipv4_compatible_::8.8.8.8", "::8.8.8.8", false},
		{"unassigned_1000::1", "1000::1", false},
		{"unassigned_4000::1", "4000::1", false},
		{"unassigned_e000::1", "e000::1", false},

		// --- NAT64 well-known prefix 64:ff9b::/96: classify the embedded v4 ---
		{"nat64_embeds_loopback_64:ff9b::127.0.0.1", "64:ff9b::127.0.0.1", false},
		{"nat64_embeds_rfc1918_64:ff9b::10.0.0.1", "64:ff9b::10.0.0.1", false},
		{"nat64_embeds_metadata_64:ff9b::169.254.169.254", "64:ff9b::169.254.169.254", false},
		{"nat64_embeds_public_64:ff9b::8.8.8.8", "64:ff9b::8.8.8.8", true},
		{"nat64_local_use_64:ff9b:1::1", "64:ff9b:1::1", false},

		// --- Accepted: real public unicast ---
		{"public_v4_8.8.8.8", "8.8.8.8", true},
		{"public_v4_1.1.1.1", "1.1.1.1", true},
		{"public_v4_93.184.216.34", "93.184.216.34", true},
		{"public_v6_2606:4700::1111", "2606:4700::1111", true},
		{"public_v6_2001:4860:4860::8888", "2001:4860:4860::8888", true},
		{"public_v6_2a00:1450:4001:80e::200e", "2a00:1450:4001:80e::200e", true},
	}

	seen := make(map[string]bool, len(cases))
	for _, tc := range cases {
		if seen[tc.name] {
			t.Fatalf("duplicate case name %q", tc.name)
		}
		seen[tc.name] = true

		t.Run(tc.name, func(t *testing.T) {
			if got := IsPublicUnicast(mustAddr(t, tc.addr)); got != tc.want {
				t.Errorf("IsPublicUnicast(%s) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}

	// A zone means a scoped, non-global address: never public, even if the
	// address bits alone would pass.
	t.Run("zoned_link_local_fe80::1%25eth0", func(t *testing.T) {
		if IsPublicUnicast(mustAddr(t, "fe80::1%eth0")) {
			t.Error("zoned link-local address accepted")
		}
	})
	t.Run("zoned_public_address_is_rejected", func(t *testing.T) {
		if IsPublicUnicast(mustAddr(t, "2606:4700::1111%eth0")) {
			t.Error("zoned address accepted; zones imply a scoped address")
		}
	})

	// The zero Addr must fail closed rather than fall through any predicate.
	t.Run("invalid_zero_addr", func(t *testing.T) {
		if IsPublicUnicast(netip.Addr{}) {
			t.Error("invalid netip.Addr accepted")
		}
	})
}

// T-NET-02: an IPv4-mapped IPv6 address must be unmapped before
// classification, so it is judged by the IPv4 rules governing the address it
// actually denotes.
//
// What removing Unmap would actually do in this implementation: every mapped
// address, public ones included, would fall through to the IPv6 branch and be
// refused by the 2000::/3 gate. The failure is closed, not open. So the
// mapped_public cases are what pin the accept path and are what break if
// Unmap is deleted, while the mapped_* reject cases pin the classification
// path — each must be blocked by its own IPv4 range rather than by the IPv6
// gate's blanket refusal.
func TestIsPublicUnicast_IPv4MappedIPv6(t *testing.T) {
	cases := []struct {
		name string
		addr string
		want bool
	}{
		{"mapped_loopback_::ffff:127.0.0.1", "::ffff:127.0.0.1", false},
		{"mapped_rfc1918_::ffff:10.0.0.1", "::ffff:10.0.0.1", false},
		{"mapped_rfc1918_::ffff:192.168.1.1", "::ffff:192.168.1.1", false},
		{"mapped_rfc1918_::ffff:172.16.0.1", "::ffff:172.16.0.1", false},
		{"mapped_metadata_::ffff:169.254.169.254", "::ffff:169.254.169.254", false},
		{"mapped_cgnat_::ffff:100.64.0.1", "::ffff:100.64.0.1", false},
		{"mapped_unspecified_::ffff:0.0.0.0", "::ffff:0.0.0.0", false},
		{"mapped_broadcast_::ffff:255.255.255.255", "::ffff:255.255.255.255", false},
		{"mapped_multicast_::ffff:224.0.0.1", "::ffff:224.0.0.1", false},
		{"mapped_doc_::ffff:192.0.2.1", "::ffff:192.0.2.1", false},
		{"mapped_benchmark_::ffff:198.18.0.1", "::ffff:198.18.0.1", false},
		{"mapped_public_::ffff:8.8.8.8", "::ffff:8.8.8.8", true},
		{"mapped_public_::ffff:1.1.1.1", "::ffff:1.1.1.1", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := mustAddr(t, tc.addr)
			if !ip.Is4In6() {
				t.Fatalf("%s is not an IPv4-mapped IPv6 address; test is not exercising the mapped path", tc.addr)
			}
			if got := IsPublicUnicast(ip); got != tc.want {
				t.Errorf("IsPublicUnicast(%s) = %v, want %v", tc.addr, got, tc.want)
			}
			// The property that actually governs the outcome: the mapping
			// must be transparent, so classifying the mapped form agrees
			// with classifying the plain IPv4 address it denotes. That
			// equivalence is exactly what Unmap buys and exactly what breaks
			// if it is removed.
			plain := ip.Unmap()
			if !plain.Is4() {
				t.Fatalf("%s did not unmap to an IPv4 address", tc.addr)
			}
			if got, want := IsPublicUnicast(ip), IsPublicUnicast(plain); got != want {
				t.Errorf("mapping is not transparent: IsPublicUnicast(%s) = %v but IsPublicUnicast(%s) = %v",
					tc.addr, got, plain, want)
			}
		})
	}
}

// T-NET-03: a blocked address must produce an error that still satisfies
// errors.Is(err, ErrBlocked) after net wraps it in a *net.OpError, and whose
// message names the offending IP.
func TestControl_BlocksAndWraps(t *testing.T) {
	ctl := Control(false)

	t.Run("direct_error_wraps_sentinel_and_names_ip", func(t *testing.T) {
		err := ctl("tcp4", "169.254.169.254:80", nil)
		if err == nil {
			t.Fatal("Control allowed the cloud metadata address")
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("errors.Is(err, ErrBlocked) = false; err = %v", err)
		}
		if !strings.Contains(err.Error(), "169.254.169.254") {
			t.Errorf("error message %q does not name the offending IP", err)
		}
	})

	t.Run("survives_net.OpError_wrapping", func(t *testing.T) {
		inner := ctl("tcp4", "127.0.0.1:8080", nil)
		if inner == nil {
			t.Fatal("Control allowed loopback")
		}
		wrapped := error(&net.OpError{Op: "dial", Net: "tcp4", Err: inner})
		if !errors.Is(wrapped, ErrBlocked) {
			t.Errorf("errors.Is through *net.OpError = false; err = %v", wrapped)
		}
		if !strings.Contains(wrapped.Error(), "127.0.0.1") {
			t.Errorf("wrapped message %q does not name the offending IP", wrapped)
		}
	})

	// The real contract: installed on a net.Dialer, the hook must abort an
	// actual connection to a live loopback listener, and errors.Is must hold
	// on the error the dialer returns.
	t.Run("real_dialer_rejects_live_loopback_listener", func(t *testing.T) {
		addr := listenLoopback(t)
		d := &net.Dialer{Timeout: 5 * time.Second, Control: ctl}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			t.Fatal("dial to loopback succeeded; the Control hook did not fire")
		}
		var opErr *net.OpError
		if !errors.As(err, &opErr) {
			t.Errorf("dial error is not a *net.OpError: %T %v", err, err)
		} else if opErr.Op != "dial" {
			t.Errorf("OpError.Op = %q, want %q", opErr.Op, "dial")
		}
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("errors.Is(dialErr, ErrBlocked) = false; err = %v", err)
		}
		if !strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("dial error %q does not name the offending IP", err)
		}
	})

	t.Run("blocked_table_through_control", func(t *testing.T) {
		for _, addr := range []string{
			"10.0.0.1:443", "192.168.1.1:80", "172.16.0.1:80",
			"100.64.0.1:80", "0.0.0.0:80", "255.255.255.255:80",
			"224.0.0.1:80", "[::1]:80", "[::]:80", "[fc00::1]:80",
			"[fe80::1]:80", "[ff02::1]:80", "[2001:db8::1]:80",
			"[::ffff:127.0.0.1]:80", "[64:ff9b::10.0.0.1]:80",
		} {
			t.Run(addr, func(t *testing.T) {
				err := ctl("tcp", addr, nil)
				if err == nil {
					t.Fatalf("Control allowed %s", addr)
				}
				if !errors.Is(err, ErrBlocked) {
					t.Errorf("errors.Is(err, ErrBlocked) = false; err = %v", err)
				}
			})
		}
	})

	t.Run("public_addresses_are_permitted", func(t *testing.T) {
		for _, addr := range []string{
			"8.8.8.8:443", "1.1.1.1:53", "[2606:4700::1111]:443",
			"[::ffff:8.8.8.8]:443", "[64:ff9b::8.8.8.8]:443",
		} {
			t.Run(addr, func(t *testing.T) {
				if err := ctl("tcp", addr, nil); err != nil {
					t.Errorf("Control rejected public address %s: %v", addr, err)
				}
			})
		}
	})
}

// T-NET-04: allowPrivate=true permits loopback; false rejects it.
func TestControl_AllowPrivateBypass(t *testing.T) {
	addr := listenLoopback(t)

	t.Run("allow_private_true_permits_loopback_hook", func(t *testing.T) {
		if err := Control(true)("tcp", "127.0.0.1:8080", nil); err != nil {
			t.Errorf("allowPrivate=true rejected loopback: %v", err)
		}
	})

	t.Run("allow_private_false_rejects_loopback_hook", func(t *testing.T) {
		err := Control(false)("tcp", "127.0.0.1:8080", nil)
		if err == nil {
			t.Fatal("allowPrivate=false permitted loopback")
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("errors.Is(err, ErrBlocked) = false; err = %v", err)
		}
	})

	t.Run("allow_private_true_permits_private_ranges", func(t *testing.T) {
		for _, a := range []string{
			"10.0.0.1:80", "192.168.1.1:80", "172.16.0.1:80",
			"169.254.169.254:80", "[fc00::1]:80", "[::1]:80",
		} {
			t.Run(a, func(t *testing.T) {
				if err := Control(true)("tcp", a, nil); err != nil {
					t.Errorf("allowPrivate=true rejected %s: %v", a, err)
				}
			})
		}
	})

	t.Run("allow_private_true_dials_real_loopback_listener", func(t *testing.T) {
		d := &net.Dialer{Timeout: 5 * time.Second, Control: Control(true)}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatalf("allowPrivate=true blocked a real loopback dial: %v", err)
		}
		conn.Close()
	})

	t.Run("allow_private_false_blocks_real_loopback_listener", func(t *testing.T) {
		d := &net.Dialer{Timeout: 5 * time.Second, Control: Control(false)}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			t.Fatal("allowPrivate=false permitted a real loopback dial")
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("errors.Is(err, ErrBlocked) = false; err = %v", err)
		}
	})
}

// T-NET-05: anything that does not parse as host:port with a literal IP is
// rejected, never silently allowed — including when allowPrivate is true,
// because allowPrivate widens which addresses are acceptable, not whether the
// address has to be understood at all.
func TestControl_UnparseableAddress(t *testing.T) {
	addrs := []struct {
		name    string
		address string
	}{
		{"hostname_not_ip", "example.com:80"},
		{"hostname_localhost", "localhost:8080"},
		{"missing_port", "1.2.3.4"},
		{"missing_port_ipv6", "[::1]"},
		{"empty_string", ""},
		{"empty_host", ":80"},
		{"garbage", "not-an-address"},
		{"too_many_colons", "1.2.3.4:80:90"},
		{"unbracketed_ipv6", "::1:80"},
		{"trailing_junk_after_ip", "8.8.8.8x:80"},
		{"octal_looking_v4", "0177.0.0.1:80"},
		{"decimal_integer_v4", "2130706433:80"},
		{"port_only_no_host", "8080"},
		{"path_like", "http://example.com:80"},
	}

	for _, allowPrivate := range []bool{false, true} {
		name := "allowPrivate_false"
		if allowPrivate {
			name = "allowPrivate_true"
		}
		t.Run(name, func(t *testing.T) {
			ctl := Control(allowPrivate)
			for _, tc := range addrs {
				t.Run(tc.name, func(t *testing.T) {
					err := ctl("tcp", tc.address, nil)
					if err == nil {
						t.Fatalf("Control allowed unparseable address %q (allowPrivate=%v)", tc.address, allowPrivate)
					}
					if !errors.Is(err, ErrBlocked) {
						t.Errorf("errors.Is(err, ErrBlocked) = false; err = %v", err)
					}
					if !strings.Contains(err.Error(), "unparseable") {
						t.Errorf("error %q does not identify the address as unparseable", err)
					}
				})
			}
		})
	}
}

// listenLoopback starts a TCP listener on 127.0.0.1 that accepts and
// immediately closes connections, and returns its address. Nothing in this
// package's tests touches the public internet.
func listenLoopback(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	return ln.Addr().String()
}
