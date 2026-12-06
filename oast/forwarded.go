package oast

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// The listener usually sits behind a local reverse proxy (TLS, the public
// name), which makes every callback look like it came from the proxy. The
// target's address is the evidence an operator needs, so a peer listed in
// ARTEX_OAST_TRUSTED_PROXIES has its X-Forwarded-For read, with the same rule
// as the console's login limit (server/login_limit.go): from the right, the
// first address that is not itself a trusted proxy. From any other peer the
// header is ignored, so a target cannot choose the address that is recorded.

// parseTrustedProxies reads a comma-separated list of CIDRs or IP addresses.
func parseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("oast: ARTEX_OAST_TRUSTED_PROXIES: %q is not a CIDR or an IP address", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// callbackPeer returns the address recorded for a callback.
func callbackPeer(r *http.Request, trusted []netip.Prefix) string {
	peer := remoteHost(r.RemoteAddr)
	addr, err := netip.ParseAddr(peer)
	if err != nil || !isTrusted(addr, trusted) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, raw := range slices.Backward(hops) {
		hop, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			break // keep the last address a trusted proxy reported
		}
		addr = hop
		if !isTrusted(addr, trusted) {
			break
		}
	}
	return addr.Unmap().WithZone("").String()
}
