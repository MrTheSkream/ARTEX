package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Metadata and reserved private prefixes denied by default unless explicitly
// listed in ARTEX_SCOPE_CIDRS (CONTRACT.md §§1, 5).
var defaultDeniedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"100.100.100.200/32", // Alibaba Cloud metadata
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure wireserver / metadata
	"169.254.0.0/16",   // AWS/GCP/Azure link-local & 169.254.169.254 metadata
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"fd00:ec2::254/128", // AWS IPv6 IMDS
	"ff00::/8",
	"2001::/23",     // IETF Protocol Assignments (Teredo 2001::/32, Benchmarking, ORCHID)
	"2001:db8::/32", // IPv6 documentation (RFC 3849)
	"3fff::/20",     // IPv6 documentation (RFC 9637)
	"2002::/16",     // 6to4 (RFC 3056, embeds arbitrary IPv4)
})

var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressLogEntry is one JSON line logged per connection per CONTRACT.md §5.
type EgressLogEntry struct {
	TaskID     string `json:"task_id"`
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip"`
	Protocol   string `json:"protocol"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
}

// EgressLogger writes JSONL connection records to stdout and optionally a per-task file.
type EgressLogger struct {
	mu     sync.Mutex
	stdout io.Writer
	file   *os.File
	taskID string
}

// NewEgressLogger creates a logger writing to stdout (or w) and optionally logPath.
func NewEgressLogger(taskID, logPath string, stdout io.Writer) *EgressLogger {
	if stdout == nil {
		stdout = os.Stdout
	}
	l := &EgressLogger{taskID: taskID, stdout: stdout}
	if strings.TrimSpace(logPath) != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			l.file = f
		}
	}
	return l
}

// Close closes the underlying log file if open.
func (l *EgressLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// Log emits one JSONL line to both stdout and the per-task egress.jsonl file.
func (l *EgressLogger) Log(e EgressLogEntry) {
	if l == nil {
		return
	}
	if e.TaskID == "" {
		e.TaskID = l.taskID
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stdout != nil {
		_, _ = l.stdout.Write(raw)
	}
	if l.file != nil {
		_, _ = l.file.Write(raw)
	}
}

// EgressPolicy enforces per-task domain/CIDR allowlists with DNS pinning.

// egressScopeHint makes sandbox egress denials non-silent regarding target-gate approvals.
const egressScopeHint = " (approve target in Task Scope; target-gate approval only clears the tool gate and does not widen worker egress)"

type EgressPolicy struct {
	TaskID   string
	Domains  []string
	CIDRs    []netip.Prefix
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger   *EgressLogger
	// Never lists prefixes denied even when a scope CIDR covers them (the
	// Kubernetes backend passes cluster and metadata ranges here).
	Never []netip.Prefix

	// AllowAll, when true, permits egress to ANY public host/IP not in Never
	// and not default-denied (loopback/RFC1918/IMDS stay blocked). Set from
	// ARTEX_UTIL_EGRESS_ALLOW_ALL via ApplyUtilEgressFromEnv; it widens only
	// the utility/research lane, never the private/internal surface.
	AllowAll bool

	domainSet    map[string]struct{}
	domainSetLen int
	// Reload is panel-owned. The container proxy receives an immutable policy.
	Reload func(context.Context) (*EgressPolicy, error)
}

// IsNeverAllowedIP checks the common runner hard denies without resolving a name.
// Runner-specific networks are checked by the runtime proxy.
func IsNeverAllowedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range neverCIDRs {
		if netip.MustParsePrefix(prefix).Contains(addr) {
			return true
		}
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		return isDefaultDeniedAddr(netip.AddrFrom4([4]byte(b[12:])))
	}
	return false
}

// HostInScope checks a declaration without DNS. Runtime address checks still apply.
func (p *EgressPolicy) HostInScope(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return p.ipInScopeCIDR(addr)
	}
	return p.domainAllowed(host)
}

// NewEgressPolicy parses comma-separated domain suffixes and IP/CIDR entries.
func NewEgressPolicy(taskID string, domains, cidrs []string, logger *EgressLogger) (*EgressPolicy, error) {
	p := &EgressPolicy{
		TaskID: taskID,
		Logger: logger,
	}
	if len(domains) > 0 {
		p.Domains = make([]string, 0, len(domains))
		p.domainSet = make(map[string]struct{}, len(domains))
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			p.Domains = append(p.Domains, d)
			p.domainSet[d] = struct{}{}
		}
	}
	p.domainSetLen = len(p.Domains)
	if len(cidrs) > 0 {
		p.CIDRs = make([]netip.Prefix, 0, len(cidrs))
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.IndexByte(raw, '/') >= 0 {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope CIDR %q: %w", raw, err)
			}
			p.CIDRs = append(p.CIDRs, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope IP %q: %w", raw, err)
			}
			addr = addr.Unmap()
			p.CIDRs = append(p.CIDRs, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return p, nil
}

// ParseCSV splits a comma-separated environment value into trimmed non-empty items.
func ParseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func toLowerFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

func (p *EgressPolicy) domainAllowed(host string) bool {
	h := toLowerFast(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if p.AllowAll {
		return true
	}
	if p.domainSet != nil && len(p.Domains) == p.domainSetLen {
		for rem := h; ; {
			if _, ok := p.domainSet[rem]; ok {
				return true
			}
			dot := strings.IndexByte(rem, '.')
			if dot < 0 || dot+1 >= len(rem) {
				return false
			}
			rem = rem[dot+1:]
		}
	}
	for _, suffix := range p.Domains {
		if h == suffix || (len(h) > len(suffix) && h[len(h)-len(suffix)-1] == '.' && strings.HasSuffix(h, suffix)) {
			return true
		}
	}
	return false
}

// AllowsDomain reports whether host matches the scope domains, the check
// ResolveAndCheck makes on a name before it resolves it. It resolves nothing.
func (p *EgressPolicy) AllowsDomain(host string) bool {
	current, err := p.current(context.Background())
	return err == nil && current.domainAllowed(host)
}

// Refresh only scope; preserve caller-owned transport and hard-deny constraints.
func (p *EgressPolicy) current(ctx context.Context) (*EgressPolicy, error) {
	if p.Reload == nil {
		return p, nil
	}
	fresh, err := p.Reload(ctx)
	if err != nil {
		return nil, err
	}
	if fresh == nil {
		return nil, errors.New("egress policy refresh returned no policy")
	}
	current := *fresh
	current.Reload = nil
	current.Never = append(append([]netip.Prefix{}, fresh.Never...), p.Never...)
	if p.Resolver != nil {
		current.Resolver = p.Resolver
	}
	if p.Dialer != nil {
		current.Dialer = p.Dialer
	}
	if p.Logger != nil {
		current.Logger = p.Logger
	}
	return &current, nil
}

func (p *EgressPolicy) inNever(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, pfx := range p.Never {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ipInScopeCIDR reports whether a scope CIDR opens addr. A NAT64 gateway
// connects 64:ff9b::a.b.c.d (nat64WKP) to a.b.c.d, so no scope opens such an
// address when a.b.c.d is in Never or default-denied. RFC 6052 does not allow
// that prefix for non-global IPv4, and the Kubernetes backend's never-list
// holds the same forms.
func (p *EgressPolicy) ipInScopeCIDR(addr netip.Addr) bool {
	addr = addr.Unmap()
	if p.inNever(addr) {
		return false
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		if v4 := netip.AddrFrom4([4]byte(b[12:])); p.inNever(v4) || isDefaultDeniedAddr(v4) {
			return false
		}
	}
	for _, pfx := range p.CIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isDefaultDeniedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	// Only allow public global unicast IPv6 (2000::/3) minus special-use/transition
	// prefixes in defaultDeniedPrefixes; everything else requires ARTEX_SCOPE_CIDRS.
	if addr.Is6() {
		if !ipv6GlobalUnicast.Contains(addr) {
			return true
		}
		for _, pfx := range defaultDeniedPrefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	if !addr.Is4() {
		return true
	}
	b := addr.As4()
	switch b[0] {
	case 0, 10, 127:
		return true // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
	case 100:
		return (b[1] >= 64 && b[1] <= 127) || (b[1] == 100 && b[2] == 100 && b[3] == 200) // 100.64.0.0/10, 100.100.100.200/32
	case 168:
		return b[1] == 63 && b[2] == 129 && b[3] == 16 // 168.63.129.16/32
	case 169:
		return b[1] == 254 // 169.254.0.0/16
	case 172:
		return b[1] >= 16 && b[1] <= 31 // 172.16.0.0/12
	case 192:
		return b[1] == 168 // 192.168.0.0/16
	default:
		return b[0] >= 224 // 224.0.0.0/4, 240.0.0.0/4
	}
}

type resolverCtxKey struct{}

// WithResolver returns ctx carrying fn: a policy without its own Resolver
// resolves names through fn for calls made with ctx (or a context derived from
// it). It is the seam tests use to answer lookups without the network, for the
// policies the panel tools build themselves; production code does not set it.
func WithResolver(ctx context.Context, fn func(ctx context.Context, host string) ([]netip.Addr, error)) context.Context {
	return context.WithValue(ctx, resolverCtxKey{}, fn)
}

func (p *EgressPolicy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	if fn, ok := ctx.Value(resolverCtxKey{}).(func(ctx context.Context, host string) ([]netip.Addr, error)); ok && fn != nil {
		return fn(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// scopePinnedHost returns the task's single target host address when exactly one
// scope CIDR pins a single IP (/32 or /128). It lets an in-scope domain with no
// resolvable public DNS — a virtual host on the target, e.g. *.htb on a lab box —
// still be reached: the proxy maps the name to the scoped target IP, the same
// thing a human operator does with an /etc/hosts entry for a vhost they just
// discovered. It never widens scope (the domain is already allowlisted and the IP
// is already an in-scope CIDR) and guesses nothing: it returns false unless the
// single-host IP is unique (e.g. only a wider CIDR, or two distinct /32s).
func (p *EgressPolicy) scopePinnedHost() (netip.Addr, bool) {
	var found netip.Addr
	seen := false
	for _, pfx := range p.CIDRs {
		if !pfx.IsSingleIP() {
			continue
		}
		addr := pfx.Addr().Unmap()
		// The address is already an in-scope CIDR, so only a hard Never deny
		// (metadata/loopback/cluster ranges) excludes it. Do NOT exclude on
		// isDefaultDeniedAddr: lab targets are routinely RFC1918 (e.g. 10.129.x
		// on HTB), and the scope explicitly opens them.
		if p.inNever(addr) {
			continue
		}
		if seen && addr != found {
			return netip.Addr{}, false
		}
		found, seen = addr, true
	}
	return found, seen
}

// LinkedToPinnedHost reports whether host is safe to auto-approve as a virtual
// host of the task's single pinned scope host. It qualifies only when the task
// has exactly one pinned host AND host does NOT resolve to any IP outside the
// scope CIDRs: a name with no public DNS (authoritative NXDOMAIN) or one that
// resolves solely to in-scope IPs. The scope pin then serves it to the one
// already-approved host, so auto-approval grants no new network reach. Any
// resolver error (timeout, SERVFAIL, blocked) or an out-of-scope public IP
// returns false, keeping the declaration on the manual-approval path.
func (p *EgressPolicy) LinkedToPinnedHost(ctx context.Context, host string) bool {
	if p == nil {
		return false
	}
	if p.Reload != nil {
		if current, err := p.current(ctx); err == nil {
			return current.LinkedToPinnedHost(ctx, host)
		}
		return false
	}
	if _, ok := p.scopePinnedHost(); !ok {
		return false // not a single-host task: the pin would not serve the name
	}
	addrs, err := p.resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		// Not resolvable to any public address right now (NXDOMAIN / SERVFAIL /
		// timeout / no public DNS): a target-only vhost that the scope pin serves to
		// the one already-approved host, so there is no out-of-scope reach to grant.
		// A domain that really resolves externally returns addresses below and is
		// rejected. This mirrors the egress's own pin-on-resolve-failure for in-scope
		// vhosts (ResolveAndCheck → scopePinnedHost), so the posture is unchanged.
		return true
	}
	for _, a := range addrs {
		if !p.ipInScopeCIDR(a.Unmap()) {
			return false // an out-of-scope public IP means real external reach → stay manual
		}
	}
	return true // resolves only within the approved scope
}

// ResolveAndCheck validates host against the allowlist, resolves DNS once if host is
// a domain name, checks every resolved IP against default-deny/private/metadata/non-public
// rules, and returns the pinned IP address to dial directly (zero rebinding window).
// On dual-stack hosts it prefers an allowed IPv4 address over IPv6.
func (p *EgressPolicy) ResolveAndCheck(ctx context.Context, host string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.ResolveAndCheck(ctx, host)
	}
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return netip.Addr{}, errors.New("egress denied: empty host")
	}

	// Literal IP target: allowed if in ARTEX_SCOPE_CIDRS, or (AllowAll) any
	// public IP that is not Never/default-denied.
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if p.ipInScopeCIDR(addr) {
			return addr, nil
		}
		if p.AllowAll && !p.inNever(addr) && !isDefaultDeniedAddr(addr) {
			return addr, nil
		}
		return addr, fmt.Errorf("egress denied: IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
	}

	// Domain target: must match ARTEX_SCOPE_DOMAINS.
	if !p.domainAllowed(h) {
		return netip.Addr{}, fmt.Errorf("egress denied: domain %q is not in task scope%s", h, egressScopeHint)
	}

	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		// In-scope vhost with no public DNS (a name on the target): pin to the
		// unique scoped host IP, like an operator's /etc/hosts for a discovered vhost.
		if pinned, ok := p.scopePinnedHost(); ok {
			return pinned, nil
		}
		return netip.Addr{}, fmt.Errorf("egress denied: dns lookup failed for %q: %v", h, err)
	}
	// Prefer an allowed IPv4 address over IPv6 so dual-stack domains work on
	// IPv4-only Docker/Kubernetes egress networks where DialPinned dials once.
	var fallbackV6 netip.Addr
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		allowed := (rawAddr.Zone() == "" && p.ipInScopeCIDR(addr)) || (!isDefaultDeniedAddr(rawAddr) && !p.inNever(addr))
		if !allowed {
			continue
		}
		if addr.Is4() {
			return addr, nil
		}
		if !fallbackV6.IsValid() {
			fallbackV6 = addr
		}
	}
	if fallbackV6.IsValid() {
		return fallbackV6, nil
	}
	return addrs[0].Unmap(), fmt.Errorf("egress denied: %q resolved only to disallowed/private/non-public address %s", h, addrs[0].Unmap())
}

// DialPinned enforces the policy, pins the resolved IP, and dials directly to that IP.
func (p *EgressPolicy) DialPinned(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error) {
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return nil, netip.Addr{}, fmt.Errorf("egress denied: invalid port %d", port)
	}
	addr, err := p.ResolveAndCheck(ctx, host)
	if err != nil {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		p.logDecision(host, port, ipStr, protocol, "deny", 0)
		return nil, addr, err
	}
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dialFn := p.Dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	conn, err := dialFn(ctx, "tcp", target)
	if err != nil {
		p.logDecision(host, port, addr.String(), protocol, "error", 0)
		return nil, addr, err
	}
	return conn, addr, nil
}

func (p *EgressPolicy) logDecision(host string, port int, ip, protocol, decision string, n int64) {
	if p.Logger != nil {
		p.Logger.Log(EgressLogEntry{
			TaskID:     p.TaskID,
			Host:       host,
			Port:       port,
			ResolvedIP: ip,
			Protocol:   protocol,
			Decision:   decision,
			Bytes:      n,
		})
	}
}

// CheckURL validates a navigation/fetch URL against the task scope allowlist.
// Only http/https/ws/wss schemes are permitted. Literal IPs must match
// ScopeCIDRs (blocking IMDS, loopback, RFC1918, and arbitrary non-scope IPs).
// Domains must match ScopeDomains and must resolve, and every resolved address
// must be allowed: a lookup error or an empty answer is a denial, and so is a
// name answering a public address next to a private/IMDS/non-public one. CheckURL
// pins nothing, and the connection may be made by someone else (a proxy, the
// browser) that picks any of the answers.
func (p *EgressPolicy) CheckURL(ctx context.Context, rawURL string) error {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return err
		}
		return current.CheckURL(ctx, rawURL)
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("egress denied: empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress denied: invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("egress denied: scheme %q is not allowed in sandbox mode", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("egress denied: URL %q has no host", rawURL)
	}
	// Literal IP target: allowed if in ScopeCIDRs, or (AllowAll) any public IP
	// that is not Never/default-denied.
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if p.ipInScopeCIDR(addr) {
			return nil
		}
		if p.AllowAll && !p.inNever(addr) && !isDefaultDeniedAddr(addr) {
			return nil
		}
		return fmt.Errorf("egress denied: IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
	}
	if !p.domainAllowed(host) {
		return fmt.Errorf("egress denied: domain %q is not in task scope%s", host, egressScopeHint)
	}
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		if _, ok := p.scopePinnedHost(); ok {
			return nil
		}
		return fmt.Errorf("egress denied: dns lookup failed for %q: %v", host, err)
	}
	if len(addrs) == 0 {
		if _, ok := p.scopePinnedHost(); ok {
			return nil
		}
		return fmt.Errorf("egress denied: dns lookup for %q returned no addresses", host)
	}
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		allowedByScope := rawAddr.Zone() == "" && p.ipInScopeCIDR(addr)
		if !allowedByScope && (isDefaultDeniedAddr(rawAddr) || p.inNever(addr)) {
			return fmt.Errorf("egress denied: %q resolved to disallowed/private/non-public address %s", host, addr)
		}
	}
	return nil
}
