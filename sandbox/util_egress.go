package sandbox

import (
	"net/netip"
	"os"
	"strings"
)

// ApplyUtilEgressFromEnv augments the policy with the global "utility egress"
// lane: where agents may fetch tools and research information, independent of
// the per-task attack scope. It reads, from the process environment:
//
//	ARTEX_UTIL_EGRESS_DOMAINS   comma-separated domain suffixes always allowed
//	ARTEX_UTIL_EGRESS_CIDRS     comma-separated IP/CIDR entries always allowed
//	ARTEX_UTIL_EGRESS_ALLOW_ALL truthy => allow ANY public host (Never and
//	                            default-denied/RFC1918/IMDS stay blocked)
//
// Both production policy construction sites call it (the egress proxy and the
// in-process WebFetch policy) so the curl/Bash lane and the WebFetch lane honor
// the same config. Invalid CIDR entries are skipped rather than failing closed.
func (p *EgressPolicy) ApplyUtilEgressFromEnv() {
	for _, d := range ParseCSV(os.Getenv("ARTEX_UTIL_EGRESS_DOMAINS")) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			continue
		}
		if p.domainSet == nil {
			p.domainSet = make(map[string]struct{})
		}
		if _, ok := p.domainSet[d]; !ok {
			p.Domains = append(p.Domains, d)
			p.domainSet[d] = struct{}{}
		}
	}
	p.domainSetLen = len(p.Domains)
	for _, raw := range ParseCSV(os.Getenv("ARTEX_UTIL_EGRESS_CIDRS")) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.IndexByte(raw, '/') >= 0 {
			if pfx, err := netip.ParsePrefix(raw); err == nil {
				p.CIDRs = append(p.CIDRs, pfx.Masked())
			}
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			p.CIDRs = append(p.CIDRs, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_UTIL_EGRESS_ALLOW_ALL"))) {
	case "1", "true", "yes", "on":
		p.AllowAll = true
	}
}
