// Package netguard is the SSRF containment boundary of the proxy (spec §9.2).
//
// It exists because a "resolve the hostname, validate the IP, then dial the
// hostname" design is a TOCTOU hole: a hostile DNS server can answer the
// validation lookup with a public address and the dial lookup with
// 127.0.0.1 or 169.254.169.254 (DNS rebinding). [Control] is therefore
// installed as [net.Dialer.Control], which the net package invokes *after*
// resolution with the concrete remote address of every individual connection
// attempt — including each address of a multi-A/AAAA answer set and each
// retry of Happy Eyeballs. There is no window between the check and the
// connect.
//
// Every decision in this package fails closed: anything that cannot be parsed,
// is not a valid address, or is not positively recognised as public unicast is
// rejected.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// ErrBlocked is the sentinel for a destination refused by this package.
//
// Every blocking error wraps it with %w. The net package wraps the error
// returned by a dialer Control hook in a *net.OpError{Op: "dial"}, and
// http.Transport.RoundTrip returns that undecorated, so
// errors.Is(err, ErrBlocked) still holds in the proxy's ErrorHandler
// (see proxy.Classify, spec §7.6/§11.2).
var ErrBlocked error = errors.New("netguard: destination address blocked")

// blockedV4 lists IPv4 ranges that are not public unicast. IPv4 global space
// is fragmented, so it is screened with a denylist; stdlib predicates cover
// loopback, RFC 1918, link-local, multicast and unspecified, and the entries
// below are the special-purpose ranges the stdlib does not classify.
// Source: IANA IPv4 Special-Purpose Address Registry.
var blockedV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 "this network" (0.0.0.0 alone is IsUnspecified)
	netip.MustParsePrefix("10.0.0.0/8"),         // RFC 1918 (also IsPrivate)
	netip.MustParsePrefix("100.64.0.0/10"),      // RFC 6598 CGNAT / shared address space
	netip.MustParsePrefix("127.0.0.0/8"),        // RFC 1122 loopback (also IsLoopback)
	netip.MustParsePrefix("169.254.0.0/16"),     // RFC 3927 link-local, incl. 169.254.169.254 cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),      // RFC 1918 (also IsPrivate)
	netip.MustParsePrefix("192.0.0.0/24"),       // RFC 6890 IETF protocol assignments (incl. 192.0.0.170 NAT64 discovery)
	netip.MustParsePrefix("192.0.2.0/24"),       // RFC 5737 TEST-NET-1 (documentation)
	netip.MustParsePrefix("192.88.99.0/24"),     // RFC 7526 deprecated 6to4 relay anycast
	netip.MustParsePrefix("192.168.0.0/16"),     // RFC 1918 (also IsPrivate)
	netip.MustParsePrefix("198.18.0.0/15"),      // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // RFC 5737 TEST-NET-2 (documentation)
	netip.MustParsePrefix("203.0.113.0/24"),     // RFC 5737 TEST-NET-3 (documentation)
	netip.MustParsePrefix("224.0.0.0/4"),        // RFC 5771 multicast (also IsMulticast)
	netip.MustParsePrefix("240.0.0.0/4"),        // RFC 1112 reserved for future use; contains the broadcast address
	netip.MustParsePrefix("255.255.255.255/32"), // RFC 919 limited broadcast (redundant with 240/4; listed for clarity)
}

// blockedV6 lists IPv6 ranges that are not public unicast. The ranges outside
// 2000::/3 are already excluded by the v6GlobalUnicast gate below; they are
// listed anyway so the table documents itself and stays correct independently
// of that gate. Source: IANA IPv6 Special-Purpose Address Registry.
var blockedV6 = []netip.Prefix{
	netip.MustParsePrefix("::/128"),         // unspecified (also IsUnspecified)
	netip.MustParsePrefix("::1/128"),        // loopback (also IsLoopback)
	netip.MustParsePrefix("::/96"),          // RFC 4291 deprecated IPv4-compatible IPv6, e.g. ::127.0.0.1
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 local-use NAT64
	netip.MustParsePrefix("100::/64"),       // RFC 6666 discard-only
	netip.MustParsePrefix("2001::/32"),      // RFC 4380 Teredo (embeds an obfuscated IPv4 address)
	netip.MustParsePrefix("2001:2::/48"),    // RFC 5180 benchmarking
	netip.MustParsePrefix("2001:20::/28"),   // RFC 7343 ORCHIDv2
	netip.MustParsePrefix("2001:db8::/32"),  // RFC 3849 documentation
	netip.MustParsePrefix("2002::/16"),      // RFC 7526 deprecated 6to4 (embeds an IPv4 address)
	netip.MustParsePrefix("3fff::/20"),      // RFC 9637 documentation
	netip.MustParsePrefix("5f00::/16"),      // RFC 9602 SRv6 SIDs
	netip.MustParsePrefix("fc00::/7"),       // RFC 4193 unique local (also IsPrivate; verified against the stdlib)
	netip.MustParsePrefix("fe80::/10"),      // RFC 4291 link-local unicast (also IsLinkLocalUnicast)
	netip.MustParsePrefix("fec0::/10"),      // RFC 3879 deprecated site-local; no stdlib predicate covers it
	netip.MustParsePrefix("ff00::/8"),       // RFC 4291 multicast (also IsMulticast)
}

// v6GlobalUnicast is the only IPv6 block IANA has delegated for global
// unicast. Screening IPv6 with an allowlist rather than a denylist fails
// closed: every unassigned or reserved IPv6 range is unroutable on the public
// internet, so refusing it costs nothing and removes a whole class of
// "range we forgot to list" bypasses.
var v6GlobalUnicast = netip.MustParsePrefix("2000::/3")

// nat64WellKnown is the RFC 6052 well-known NAT64 prefix. It sits outside
// 2000::/3 but is genuinely reachable from IPv6-only networks, so rather than
// refusing it wholesale we extract the embedded IPv4 address and classify
// that: 64:ff9b::8.8.8.8 is allowed, 64:ff9b::127.0.0.1 is not.
var nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")

// IsPublicUnicast reports whether ip is a globally routable unicast address
// that the proxy may connect to.
//
// It rejects, at minimum: IPv4 loopback 127.0.0.0/8, IPv6 loopback ::1,
// RFC 1918 (10/8, 172.16/12, 192.168/16), link-local 169.254.0.0/16 including
// the cloud metadata address 169.254.169.254, CGNAT 100.64.0.0/10, the
// unspecified addresses 0.0.0.0 and ::, 0.0.0.0/8, the broadcast address
// 255.255.255.255 and the rest of 240.0.0.0/4, IPv4 multicast 224.0.0.0/4,
// IPv6 multicast ff00::/8, IPv6 ULA fc00::/7, IPv6 link-local fe80::/10,
// IETF protocol assignments 192.0.0.0/24, benchmarking 198.18.0.0/15 and
// 2001:2::/48, the documentation ranges 192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24, 2001:db8::/32 and 3fff::/20, and every IPv6 range outside
// 2000::/3 apart from the NAT64 well-known prefix.
//
// An IPv4-mapped IPv6 address such as ::ffff:127.0.0.1 is unmapped before any
// classification happens, so that it is judged by the IPv4 rules governing
// the address it actually denotes.
//
// Be precise about what omitting that step would do here, because it is not
// the usual story: a still-mapped address would fall through to the IPv6
// branch and be refused by the 2000::/3 gate, so ::ffff:8.8.8.8 would be
// wrongly *rejected* while ::ffff:127.0.0.1 stayed blocked. The failure is
// closed, not open. Unmap is nonetheless mandatory — it is what makes
// legitimate mapped addresses reachable, and it is what keeps the IPv4
// denylist authoritative, since netip.Prefix.Contains does not see through
// the mapping even though netip's IsLoopback/IsPrivate-style predicates do.
// Under a denylist-shaped IPv6 rule rather than the 2000::/3 allowlist,
// omitting Unmap genuinely would be an open bypass.
//
// An address carrying a zone (fe80::1%eth0) is rejected: zones only apply to
// scoped, non-global addresses. An invalid [netip.Addr] is rejected.
func IsPublicUnicast(ip netip.Addr) bool {
	return isPublicUnicast(ip, 0)
}

// isPublicUnicast carries a depth counter so the NAT64 indirection cannot
// recurse more than once, whatever a future edit to the tables does.
func isPublicUnicast(ip netip.Addr, depth int) bool {
	if depth > 1 || !ip.IsValid() {
		return false
	}

	// Must happen before anything else: see the doc comment.
	ip = ip.Unmap()

	if ip.Zone() != "" {
		return false
	}

	// Stdlib predicates, each verified against this Go version rather than
	// assumed. IsPrivate covers RFC 1918 for IPv4 *and* ULA fc00::/7 for
	// IPv6; IsMulticast covers 224.0.0.0/4 and ff00::/8; IsLinkLocalUnicast
	// covers 169.254.0.0/16 and fe80::/10; IsLoopback covers all of
	// 127.0.0.0/8 and ::1; IsUnspecified covers only 0.0.0.0 and :: exactly,
	// which is why 0.0.0.0/8 is listed in blockedV4.
	switch {
	case ip.IsLoopback(),
		ip.IsUnspecified(),
		ip.IsPrivate(),
		ip.IsLinkLocalUnicast(),
		ip.IsMulticast(),
		ip.IsInterfaceLocalMulticast(),
		ip.IsLinkLocalMulticast():
		return false
	}

	if ip.Is4() {
		return !containsAny(blockedV4, ip)
	}
	if !ip.Is6() {
		return false
	}

	if containsAny(blockedV6, ip) {
		return false
	}
	if nat64WellKnown.Contains(ip) {
		return isPublicUnicast(nat64Embedded(ip), depth+1)
	}
	return v6GlobalUnicast.Contains(ip)
}

// containsAny reports whether ip falls inside any prefix in ps.
func containsAny(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// nat64Embedded returns the IPv4 address embedded in the low 32 bits of a
// /96 NAT64 address (RFC 6052 §2.2).
func nat64Embedded(ip netip.Addr) netip.Addr {
	b := ip.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
}

// Control returns a hook for [net.Dialer.Control] that refuses connections to
// non-public addresses (spec §9.2).
//
// The net package calls the hook after resolution, once per connection
// attempt, with the concrete remote address, which is what closes the DNS
// rebinding window. Returning a non-nil error aborts that attempt; net wraps
// the error in a *net.OpError, through which errors.Is(err, ErrBlocked)
// still reports true.
//
// If allowPrivate is true the address-range check is skipped, for deployments
// whose upstreams genuinely live on a private network. An address that cannot
// be parsed is rejected either way: allowPrivate relaxes which addresses are
// acceptable, never whether the address has to be understood at all.
//
// The returned hook is stateless and safe for concurrent use.
func Control(allowPrivate bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: unparseable dial address %q", ErrBlocked, address)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: unparseable dial address %q", ErrBlocked, address)
		}
		if !allowPrivate && !IsPublicUnicast(ip) {
			return fmt.Errorf("%w: %s", ErrBlocked, ip)
		}
		return nil
	}
}
