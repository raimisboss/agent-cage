package credproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

var (
	// ErrBlockedIP is returned when an upstream hostname resolves to a private,
	// loopback, link-local, metadata, or non-public IP address.
	ErrBlockedIP = errors.New("upstream IP address blocked by SSRF policy")

	thisNetPrefix = netip.MustParsePrefix("0.0.0.0/8")
	reservedV4    = netip.MustParsePrefix("240.0.0.0/4")
	ietfProtoV4   = netip.MustParsePrefix("192.0.0.0/24")
	cgnatPrefix   = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix   = netip.MustParsePrefix("198.18.0.0/15")
	docV4Prefix1  = netip.MustParsePrefix("192.0.2.0/24")
	docV4Prefix2  = netip.MustParsePrefix("198.51.100.0/24")
	docV4Prefix3  = netip.MustParsePrefix("203.0.113.0/24")
	docV6Prefix   = netip.MustParsePrefix("2001:db8::/32")
	teredoV6      = netip.MustParsePrefix("2001::/32")
	sixToFourV6   = netip.MustParsePrefix("2002::/16")
	nat64Prefix   = netip.MustParsePrefix("64:ff9b::/96")
	discardV6     = netip.MustParsePrefix("100::/64")
)

// IsPublicIP returns true only for globally routable unicast IPs, rejecting loopback,
// RFC1918 private, link-local (including 169.254.169.254 cloud metadata), CGNAT,
// multicast, unspecified, and IPv6 ULA/link-local addresses.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, blocked := range []netip.Prefix{
		thisNetPrefix, reservedV4, ietfProtoV4,
		cgnatPrefix, benchPrefix, docV4Prefix1, docV4Prefix2, docV4Prefix3,
		docV6Prefix, teredoV6, sixToFourV6, nat64Prefix, discardV6,
	} {
		if blocked.Contains(addr) {
			return false
		}
	}
	return true
}

// safeDialContext resolves host via DNS, validates every resolved IP is publicly
// routable (preventing SSRF and DNS rebinding), and dials the validated IP directly.
func safeDialContext(ctx context.Context, network, addr string, allowLoopback bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
	}
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	if ip := net.ParseIP(host); ip != nil {
		if !allowLoopback && !IsPublicIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedIP, ip.String())
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses found for %q", host)
	}

	var allowed []net.IP
	for _, ipAddr := range ips {
		if !allowLoopback && !IsPublicIP(ipAddr.IP) {
			return nil, fmt.Errorf("%w: %s resolved to %s", ErrBlockedIP, host, ipAddr.IP.String())
		}
		allowed = append(allowed, ipAddr.IP)
	}

	var lastErr error
	for _, ip := range allowed {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
