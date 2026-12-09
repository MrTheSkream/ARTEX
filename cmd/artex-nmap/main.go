// Command artex-nmap is installed as /usr/local/bin/nmap in the task worker
// image (Dockerfile.worker), ahead of the stock /usr/bin/nmap on the worker
// PATH. The worker has no default route: its only way out is the task egress
// proxy, which applies the task scope, the never-list and the audit log. Stock
// nmap ignores ALL_PROXY, so its connect scan fails with net-unreach and an
// open port reads "filtered" (#1060).
//
// This command runs the TCP connect scan itself, one SOCKS5 CONNECT through
// the task proxy named by ALL_PROXY per target and port, so the proxy still
// decides every connection. A port is open only when the proxy reports the
// connection made. The proxy answers the same refusal for an out-of-scope or
// denylisted address and for a closed, filtered or unreachable port, so every
// other port is reported inconclusive, never closed or filtered. Raw SYN, UDP,
// ICMP and other raw-packet modes are refused: the worker cannot send raw
// packets. A run is bounded in connections, in flight, per probe and in total.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxProbes       = 1024 // connections through the proxy per run
	defaultInFlight = 16
	defaultTopPorts = 1000
	listThreshold   = 25 // inconclusive ports listed one by one up to this count
	stateOpen       = "open"
	stateUnknown    = "inconclusive"
)

// Test seams.
var (
	probeTimeout = 10 * time.Second
	scanBudget   = 5 * time.Minute
	servicesPath = "/usr/share/nmap/nmap-services"
)

const supportedHelp = "Supported: -sT -sV -Pn -n -6 -p <ports> -oN <file> -oX <file> --open --reason -v -d -T<0-5> --max-rate <n> --max-retries <n> --unprivileged, and IP address or host name targets."

const bypassNote = "Do not run /usr/bin/nmap instead: the worker has no direct route, so its filtered or net-unreach results are inconclusive, not evidence."

// rawModes are the nmap options that need raw packets or ICMP.
var rawModes = map[string]string{
	"-sS": "raw TCP SYN scan", "-sU": "UDP scan", "-sA": "TCP ACK scan", "-sW": "TCP window scan",
	"-sM": "TCP Maimon scan", "-sN": "TCP null scan", "-sF": "TCP FIN scan", "-sX": "TCP Xmas scan",
	"-sY": "SCTP INIT scan", "-sZ": "SCTP COOKIE-ECHO scan", "-sO": "IP protocol scan", "-sI": "idle scan",
	"-sn": "ping scan (ICMP/ARP)", "-sP": "ping scan (ICMP/ARP)",
	"-PE": "ICMP echo ping", "-PP": "ICMP timestamp ping", "-PM": "ICMP netmask ping", "-PO": "IP protocol ping",
	"-PU": "UDP ping", "-PY": "SCTP ping", "-PS": "TCP SYN ping", "-PA": "TCP ACK ping", "-PR": "ARP ping",
	"-O": "OS detection", "-A": "aggressive scan (OS detection, traceroute)", "--traceroute": "traceroute",
	"--privileged": "raw-socket mode", "--send-eth": "raw ethernet frames", "--send-ip": "raw IP packets",
}

type options struct {
	args        []string
	ports       []int
	targets     []string
	xmlPath     string
	normalPath  string
	openOnly    bool
	inFlight    int
	maxRate     float64
	versionScan bool
}

type result struct {
	target  string
	port    int
	state   string
	reason  string
	proxy   bool // a TCP connection to the proxy was made
	product string
	version string
	extra   string
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "-V" || args[0] == "--version" {
		fmt.Fprintf(stdout, "nmap (ARTEX task-proxy TCP connect scan)\nRuns TCP connect scans through the task egress proxy (ALL_PROXY).\n%s\n%s\n", supportedHelp, bypassNote)
		return 0
	}
	services, top := loadServices(servicesPath)
	opts, err := parseArgs(args, top)
	if err != nil {
		fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): %v\nNothing was scanned.\n", err)
		return 1
	}
	proxy, err := proxyAddr(getenv)
	if err != nil {
		msg := fmt.Sprintf("no task proxy path: %v. No target was reached, so this scan is INCONCLUSIVE: it is not evidence that any port is closed or filtered or that no port is open. %s", err, bypassNote)
		fmt.Fprintf(stdout, "nmap (ARTEX task-proxy scan): %s\n", msg)
		return 1
	}

	start := time.Now()
	results := scan(proxy, opts)
	if opts.versionScan {
		detectVersions(proxy, opts, results)
	}
	reachedProxy := false
	for _, r := range results {
		reachedProxy = reachedProxy || r.proxy
	}
	normal := renderNormal(proxy, opts, results, services, time.Since(start), reachedProxy)
	if opts.xmlPath != "-" {
		_, _ = io.WriteString(stdout, normal)
	}
	if opts.normalPath != "" && opts.normalPath != "-" {
		if err := os.WriteFile(opts.normalPath, []byte(normal), 0o644); err != nil {
			fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): write %s: %v\n", opts.normalPath, err)
		}
	}
	if opts.xmlPath != "" {
		raw := renderXML(opts, results, services)
		if opts.xmlPath == "-" {
			_, _ = stdout.Write(raw)
		} else if err := os.WriteFile(opts.xmlPath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): write %s: %v\n", opts.xmlPath, err)
		}
	}
	if !reachedProxy {
		if opts.xmlPath == "-" {
			fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): the task proxy %s was not reached; the result is INCONCLUSIVE.\n", proxy)
		}
		return 1
	}
	return 0
}

func unsupported(opt string) error {
	what, ok := rawModes[opt]
	if !ok && len(opt) > 3 && (strings.HasPrefix(opt, "-P") || strings.HasPrefix(opt, "-s")) {
		what, ok = rawModes[opt[:3]]
	}
	if ok {
		return fmt.Errorf("%s (%s) is unsupported in the task worker: it needs raw packets or ICMP, and the worker has no raw-socket capability and no direct route. Raw SYN, UDP, ICMP and other raw-packet scans are unsupported; a TCP connect scan (-sT) runs through the task proxy. %s", opt, what, bypassNote)
	}
	return fmt.Errorf("option %s is not supported by the task-proxy scan. %s %s", opt, supportedHelp, bypassNote)
}

func parseArgs(args []string, top []int) (*options, error) {
	o := &options{args: args, inFlight: defaultInFlight}
	portsSet := false
	value := func(i *int, opt, attached string) (string, error) {
		if attached != "" {
			return attached, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("option %s needs a value", opt)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			if err := checkTarget(a); err != nil {
				return nil, err
			}
			o.targets = append(o.targets, a)
			continue
		}
		name, attached, _ := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") {
			name, attached = a, ""
		}
		switch {
		case name == "-sT" || name == "-Pn" || name == "-n" || name == "--open" || name == "--reason" ||
			name == "--unprivileged" || name == "-6" || strings.Trim(name, "-v") == "" || strings.Trim(name, "-d") == "":
			o.openOnly = o.openOnly || name == "--open"
		case name == "-sV":
			o.versionScan = true
		case name == "--version-light" || name == "--version-all" || name == "--version-trace":
			// accepted as no-ops: the banner-grab depth is fixed for the task-proxy scan
		case name == "--version-intensity":
			if _, err := value(&i, name, attached); err != nil {
				return nil, err
			}
		case name == "--max-retries":
			v, err := value(&i, name, attached)
			if err != nil {
				return nil, err
			}
			if n, err := strconv.Atoi(v); err != nil || n < 0 {
				return nil, fmt.Errorf("invalid --max-retries %q", v)
			}
		case name == "--max-rate":
			v, err := value(&i, name, attached)
			if err != nil {
				return nil, err
			}
			r, err := strconv.ParseFloat(v, 64)
			if err != nil || r <= 0 || r > 1e6 {
				return nil, fmt.Errorf("invalid --max-rate %q", v)
			}
			o.maxRate = r
		case strings.HasPrefix(name, "-T"):
			v, err := value(&i, "-T", strings.TrimPrefix(name, "-T"))
			if err != nil {
				return nil, err
			}
			level := map[string]int{"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "paranoid": 0, "sneaky": 1,
				"polite": 2, "normal": 3, "aggressive": 4, "insane": 5}
			n, ok := level[strings.ToLower(v)]
			if !ok {
				return nil, fmt.Errorf("invalid timing template -T%s", v)
			}
			o.inFlight = defaultInFlight
			if n <= 2 {
				o.inFlight = 1
			}
		case strings.HasPrefix(name, "-p"):
			v, err := value(&i, "-p", strings.TrimPrefix(name, "-p"))
			if err != nil {
				return nil, err
			}
			if o.ports, err = parsePorts(v); err != nil {
				return nil, err
			}
			portsSet = true
		case strings.HasPrefix(name, "-oX") || strings.HasPrefix(name, "-oN"):
			v, err := value(&i, name[:3], name[3:])
			if err != nil {
				return nil, err
			}
			if name[:3] == "-oX" {
				o.xmlPath = v
			} else {
				o.normalPath = v
			}
		default:
			return nil, unsupported(name)
		}
	}
	if len(o.targets) == 0 {
		return nil, errors.New("no target given")
	}
	if !portsSet {
		if len(top) == 0 {
			return nil, fmt.Errorf("no port list: give the ports with -p (at most %d connections per run)", maxProbes)
		}
		o.ports = append([]int(nil), top...)
		sort.Ints(o.ports)
	}
	o.targets = dedupe(o.targets)
	if n := len(o.targets) * len(o.ports); n > maxProbes {
		return nil, fmt.Errorf("the scan would open %d connections through the task proxy; the limit is %d per run: scan fewer ports or targets per run", n, maxProbes)
	}
	return o, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// checkTarget accepts one IP address or host name. Ranges, CIDR blocks and
// wildcards are refused rather than guessed.
func checkTarget(t string) error {
	if _, err := netip.ParseAddr(t); err == nil && !strings.Contains(t, "%") {
		return nil
	}
	letter := false
	for _, c := range t {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_':
		default:
			return fmt.Errorf("target %q is not supported by the task-proxy scan: give single IP addresses or host names, not ranges, CIDR blocks or wildcards", t)
		}
	}
	if !letter || len(t) > 253 || strings.HasPrefix(t, "-") {
		return fmt.Errorf("target %q is not supported by the task-proxy scan: give single IP addresses or host names, not ranges, CIDR blocks or wildcards", t)
	}
	return nil
}

func parsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if p, ok := strings.CutPrefix(part, "T:"); ok {
			part = p
		} else if len(part) > 1 && part[1] == ':' {
			return nil, fmt.Errorf("port spec %q is unsupported in the task worker: only TCP ports scan through the task proxy (UDP and SCTP need raw packets)", part)
		}
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		if isRange && lo == "" {
			lo = "1"
		}
		if isRange && hi == "" {
			hi = "65535"
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("invalid port spec %q: use numbers and ranges such as 22,80,8000-8100", part)
		}
		if b-a >= maxProbes {
			return nil, fmt.Errorf("port range %q is more than %d ports; the limit is %d connections per run", part, maxProbes, maxProbes)
		}
		for p := a; p <= b; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out, nil
}

// loadServices reads tcp service names and the most frequent tcp ports from
// nmap's own services file, when the image has it.
func loadServices(path string) (map[int]string, []int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	type entry struct {
		port int
		freq float64
	}
	names := map[int]string{}
	var all []entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		ps, ok := strings.CutSuffix(fields[1], "/tcp")
		port, err := strconv.Atoi(ps)
		if !ok || err != nil || port < 1 || port > 65535 {
			continue
		}
		freq, _ := strconv.ParseFloat(fields[2], 64)
		if _, dup := names[port]; !dup {
			names[port] = fields[0]
			all = append(all, entry{port, freq})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].freq > all[j].freq })
	var top []int
	for i := 0; i < len(all) && i < defaultTopPorts; i++ {
		top = append(top, all[i].port)
	}
	return names, top
}

func proxyAddr(getenv func(string) string) (string, error) {
	raw := strings.TrimSpace(getenv("ALL_PROXY"))
	if raw == "" {
		raw = strings.TrimSpace(getenv("all_proxy"))
	}
	if raw == "" {
		return "", errors.New("ALL_PROXY is not set")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("ALL_PROXY is not a socks5h://host:port address")
	}
	if s := strings.ToLower(u.Scheme); s != "socks5h" && s != "socks5" {
		return "", fmt.Errorf("ALL_PROXY scheme %q is not socks5h", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func scan(proxy string, o *options) []result {
	var jobs []result
	for _, t := range o.targets {
		for _, p := range o.ports {
			jobs = append(jobs, result{target: t, port: p, state: stateUnknown, reason: "not-scanned"})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanBudget)
	defer cancel()
	var interval time.Duration
	if o.maxRate > 0 {
		interval = time.Duration(float64(time.Second) / o.maxRate)
	}
	sem := make(chan struct{}, o.inFlight)
	var wg sync.WaitGroup
	next := time.Now()
	for i := range jobs {
		if interval > 0 {
			if d := time.Until(next); d > 0 {
				select {
				case <-time.After(d):
				case <-ctx.Done():
				}
			}
			next = time.Now().Add(interval)
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(r *result) {
			defer wg.Done()
			defer func() { <-sem }()
			r.state, r.reason, r.proxy = probe(ctx, proxy, r.target, r.port)
		}(&jobs[i])
	}
	wg.Wait()
	return jobs
}

// probe makes one SOCKS5 CONNECT through the proxy (RFC 1928, no
// authentication). Only a success reply means the target port accepted.
func probe(ctx context.Context, proxy, target string, port int) (state, reason string, reached bool) {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(pctx, "tcp", proxy)
	if err != nil {
		if ctx.Err() != nil {
			return stateUnknown, "time-limit", false
		}
		if pctx.Err() != nil {
			return stateUnknown, "proxy-timeout", false
		}
		return stateUnknown, "proxy-unreachable", false
	}
	defer c.Close()
	if dl, ok := pctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	fail := func(err error) (string, string, bool) {
		var ne net.Error
		switch {
		case ctx.Err() != nil:
			return stateUnknown, "time-limit", true
		case errors.As(err, &ne) && ne.Timeout():
			return stateUnknown, "proxy-timeout", true
		}
		return stateUnknown, "proxy-error", true
	}
	req := []byte{0x05, 0x01, 0x00}
	if a, err := netip.ParseAddr(target); err == nil && a.Is4() {
		b := a.As4()
		req = append(req, 0x01)
		req = append(req, b[:]...)
	} else if err == nil {
		b := a.As16()
		req = append(req, 0x04)
		req = append(req, b[:]...)
	} else {
		req = append(req, 0x03, byte(len(target)))
		req = append(req, target...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	buf := make([]byte, 4)
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		return stateUnknown, "proxy-error", true
	}
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 {
		return stateUnknown, "proxy-error", true
	}
	if buf[1] != 0x00 {
		return stateUnknown, "proxy-refused", true
	}
	return stateOpen, "proxy-connect", true
}

// --- service/version detection (-sV): a light banner grab over the task proxy.
// It reuses the same SOCKS5 CONNECT path as probe(), so the proxy still decides
// every connection and no raw packets are sent. Only ports already found open
// are probed, bounded by scanBudget.

var tlsVPorts = map[int]bool{443: true, 465: true, 563: true, 636: true, 989: true, 990: true, 993: true, 995: true, 4443: true, 8443: true, 9443: true, 10443: true}
var httpVPorts = map[int]bool{80: true, 280: true, 443: true, 591: true, 593: true, 981: true, 3000: true, 5000: true, 8000: true, 8008: true, 8080: true, 8081: true, 8088: true, 8443: true, 8888: true, 9000: true, 9080: true, 9443: true, 4443: true, 10443: true}

// socksConnect performs one SOCKS5 (RFC 1928, no-auth) CONNECT through the proxy
// and returns the live connection positioned at the start of the target's own
// bytes (the bound-address reply is drained first).
func socksConnect(ctx context.Context, proxy, target string, port int) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	req := []byte{0x05, 0x01, 0x00}
	if a, err := netip.ParseAddr(target); err == nil && a.Is4() {
		b := a.As4()
		req = append(req, 0x01)
		req = append(req, b[:]...)
	} else if err == nil {
		b := a.As16()
		req = append(req, 0x04)
		req = append(req, b[:]...)
	} else {
		req = append(req, 0x03, byte(len(target)))
		req = append(req, target...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	buf := make([]byte, 4)
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		c.Close()
		return nil, err
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		c.Close()
		return nil, errors.New("proxy requires authentication")
	}
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		c.Close()
		return nil, err
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		c.Close()
		return nil, errors.New("proxy refused the connection")
	}
	switch buf[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, c, 4+2)
	case 0x04:
		_, _ = io.CopyN(io.Discard, c, 16+2)
	case 0x03:
		ln := make([]byte, 1)
		if _, err := io.ReadFull(c, ln); err != nil {
			c.Close()
			return nil, err
		}
		_, _ = io.CopyN(io.Discard, c, int64(ln[0])+2)
	default:
		c.Close()
		return nil, errors.New("proxy returned an unknown address type")
	}
	return c, nil
}

// grabVersion collects a banner from one open port: the service's own greeting
// if it speaks first, otherwise the response to a minimal HTTP GET. TLS ports
// are wrapped first and the certificate common name is recorded.
func grabVersion(ctx context.Context, proxy, target string, port int) ([]byte, string) {
	gctx, cancel := context.WithTimeout(ctx, 3*probeTimeout)
	defer cancel()
	raw, err := socksConnect(gctx, proxy, target, port)
	if err != nil {
		return nil, ""
	}
	defer raw.Close()
	var conn net.Conn = raw
	tlsInfo := ""
	if tlsVPorts[port] {
		sni := target
		if _, e := netip.ParseAddr(target); e == nil {
			sni = ""
		}
		tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: sni, MinVersion: tls.VersionTLS10})
		hctx, hcancel := context.WithTimeout(gctx, probeTimeout)
		herr := tc.HandshakeContext(hctx)
		hcancel()
		if herr != nil {
			return nil, ""
		}
		if cs := tc.ConnectionState(); len(cs.PeerCertificates) > 0 {
			if cn := cs.PeerCertificates[0].Subject.CommonName; cn != "" {
				tlsInfo = "TLS:" + cn
			}
		}
		conn = tc
	}
	readAll := func(d time.Duration) []byte {
		_ = conn.SetReadDeadline(time.Now().Add(d))
		out := make([]byte, 0, 4096)
		tmp := make([]byte, 2048)
		for len(out) < 8192 {
			n, err := conn.Read(tmp)
			if n > 0 {
				out = append(out, tmp[:n]...)
			}
			if err != nil {
				break
			}
		}
		return out
	}
	banner := readAll(3 * time.Second)
	if len(banner) == 0 && (httpVPorts[port] || tlsVPorts[port]) {
		fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", target)
		banner = readAll(probeTimeout)
	}
	return banner, tlsInfo
}

func detectVersions(proxy string, o *options, results []result) {
	ctx, cancel := context.WithTimeout(context.Background(), scanBudget)
	defer cancel()
	sem := make(chan struct{}, o.inFlight)
	var wg sync.WaitGroup
	for i := range results {
		if results[i].state != stateOpen {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(r *result) {
			defer wg.Done()
			defer func() { <-sem }()
			banner, tlsInfo := grabVersion(ctx, proxy, r.target, r.port)
			r.product, r.version, r.extra = fingerprint(r.port, banner, tlsInfo)
		}(&results[i])
	}
	wg.Wait()
}

var reHTTPServer = regexp.MustCompile(`(?im)^server:\s*(.+?)\s*$`)
var reTitle = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

func addExtra(extra *string, s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	if *extra == "" {
		*extra = s
	} else {
		*extra += "; " + s
	}
}

// fingerprint maps a banner to (product, version, extra) for a few well-known
// text protocols; an unknown banner yields its first printable line as product.
func fingerprint(port int, banner []byte, tlsInfo string) (product, version, extra string) {
	extra = tlsInfo
	if len(banner) == 0 {
		return "", "", extra
	}
	s := string(banner)
	firstLine := s
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		firstLine = s[:i]
	}
	firstLine = strings.TrimSpace(firstLine)
	switch {
	case strings.HasPrefix(s, "SSH-"):
		if _, after, ok := strings.Cut(strings.TrimPrefix(firstLine, "SSH-"), "-"); ok {
			parts := strings.SplitN(after, " ", 2)
			if p, v, ok := strings.Cut(parts[0], "_"); ok {
				product, version = p, v
			} else {
				product = parts[0]
			}
			if len(parts) > 1 {
				addExtra(&extra, strings.TrimSpace(parts[1]))
			}
		}
		return
	case strings.HasPrefix(s, "HTTP/"):
		if m := reHTTPServer.FindStringSubmatch(s); m != nil {
			product = strings.TrimSpace(m[1])
		} else {
			product = "http"
		}
		if m := reTitle.FindStringSubmatch(s); m != nil && m[1] != "" {
			t := strings.Join(strings.Fields(m[1]), " ")
			if len(t) > 60 {
				t = t[:60]
			}
			addExtra(&extra, "title: "+t)
		}
		return
	case port == 3306 && len(banner) > 6:
		if j := bytes.IndexByte(banner[5:], 0); j > 0 {
			product, version = "MySQL", strings.TrimSpace(string(banner[5:5+j]))
		}
		return
	case strings.HasPrefix(firstLine, "220 ") && (port == 21 || strings.Contains(strings.ToUpper(s), "FTP")):
		product, version = "ftp", strings.TrimSpace(strings.TrimPrefix(firstLine, "220 "))
		return
	case strings.HasPrefix(firstLine, "220") && strings.Contains(strings.ToUpper(firstLine), "SMTP"):
		product = "smtp"
		addExtra(&extra, firstLine)
		return
	case strings.HasPrefix(firstLine, "+OK"):
		product = "pop3"
		addExtra(&extra, firstLine)
		return
	case strings.HasPrefix(firstLine, "* OK"):
		product = "imap"
		addExtra(&extra, firstLine)
		return
	case strings.HasPrefix(firstLine, "-ERR") || strings.Contains(s, "redis_version:"):
		product = "redis"
		if k := strings.Index(s, "redis_version:"); k >= 0 {
			rest := s[k+len("redis_version:"):]
			if e := strings.IndexAny(rest, "\r\n"); e >= 0 {
				version = strings.TrimSpace(rest[:e])
			}
		}
		return
	}
	printable := strings.Map(func(r rune) rune {
		if r >= 0x20 && r < 0x7f {
			return r
		}
		return -1
	}, firstLine)
	if len(printable) > 60 {
		printable = printable[:60]
	}
	product = strings.TrimSpace(printable)
	return
}

func serviceName(services map[int]string, port int) string {
	if s := services[port]; s != "" {
		return s
	}
	return "unknown"
}

const inconclusiveNote = "INCONCLUSIVE: these ports got no connection through the task proxy. The proxy refuses an out-of-scope or denylisted address, a closed port, a filtered port and an unreachable host alike, so they are unknown, not closed or filtered."

func renderNormal(proxy string, o *options, results []result, services map[int]string, took time.Duration, reachedProxy bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Starting nmap (ARTEX task-proxy TCP connect scan) through the task proxy %s\n", proxy)
	hostsOpen := 0
	for _, t := range o.targets {
		var open, unknown []result
		for _, r := range results {
			if r.target != t {
				continue
			}
			if r.state == stateOpen {
				open = append(open, r)
			} else {
				unknown = append(unknown, r)
			}
		}
		fmt.Fprintf(&b, "Nmap scan report for %s\n", t)
		listed := open
		if !o.openOnly && len(unknown) <= listThreshold {
			listed = results[:0:0]
			for _, r := range results {
				if r.target == t {
					listed = append(listed, r)
				}
			}
		}
		if len(listed) < len(open)+len(unknown) && len(unknown) > 0 {
			counts := map[string]int{}
			for _, r := range unknown {
				counts[r.reason]++
			}
			var parts []string
			for reason, n := range counts {
				parts = append(parts, fmt.Sprintf("%d %s", n, reason))
			}
			sort.Strings(parts)
			fmt.Fprintf(&b, "Not shown: %d inconclusive tcp ports (%s)\n", len(unknown), strings.Join(parts, ", "))
		}
		if len(listed) > 0 {
			col4 := "REASON"
			if o.versionScan {
				col4 = "VERSION"
			}
			fmt.Fprintf(&b, "%-9s %-12s %-15s %s\n", "PORT", "STATE", "SERVICE", col4)
			for _, r := range listed {
				last := r.reason
				if o.versionScan {
					last = strings.TrimSpace(r.product + " " + r.version + " " + r.extra)
				}
				fmt.Fprintf(&b, "%-9s %-12s %-15s %s\n", strconv.Itoa(r.port)+"/tcp", r.state, serviceName(services, r.port), last)
			}
		}
		if len(unknown) > 0 {
			fmt.Fprintf(&b, "%d port(s) %s\n", len(unknown), inconclusiveNote)
		}
		if len(open) == 0 {
			fmt.Fprintf(&b, "No port of %s was reached as open through the task proxy. This scan is INCONCLUSIVE for %s: it is not evidence that the host is down or that its ports are closed or filtered.\n", t, t)
		} else {
			hostsOpen++
		}
		b.WriteString("\n")
	}
	if !reachedProxy {
		fmt.Fprintf(&b, "The task proxy %s was not reached: no target was reached and the whole scan is INCONCLUSIVE. %s\n", proxy, bypassNote)
	}
	fmt.Fprintf(&b, "Scan done: %d address(es), %d with an open port, %d port(s) each, in %.2f seconds\n", len(o.targets), hostsOpen, len(o.ports), took.Seconds())
	return b.String()
}

type xState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type xPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    xState `xml:"state"`
	Service  struct {
		Name      string `xml:"name,attr"`
		Product   string `xml:"product,attr,omitempty"`
		Version   string `xml:"version,attr,omitempty"`
		ExtraInfo string `xml:"extrainfo,attr,omitempty"`
		Method    string `xml:"method,attr"`
	} `xml:"service"`
}

type xAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type xHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xHost struct {
	Status    xState      `xml:"status"`
	Address   *xAddr      `xml:"address,omitempty"`
	Hostnames []xHostname `xml:"hostnames>hostname"`
	Ports     []xPort     `xml:"ports>port"`
}

type xRun struct {
	XMLName  xml.Name `xml:"nmaprun"`
	Scanner  string   `xml:"scanner,attr"`
	Args     string   `xml:"args,attr"`
	Version  string   `xml:"version,attr"`
	ScanInfo struct {
		Type     string `xml:"type,attr"`
		Protocol string `xml:"protocol,attr"`
	} `xml:"scaninfo"`
	Hosts []xHost `xml:"host"`
}

// renderXML writes nmap-style XML that ingest_scan_output reads. A host is
// "up" only when one of its ports was reached as open; a host with no open
// port carries status "unknown", so ingestion records no "0 open ports" fact
// for it. A host name target has no address: the proxy resolved it.
func renderXML(o *options, results []result, services map[int]string) []byte {
	run := xRun{Scanner: "artex-nmap", Args: strings.Join(append([]string{"nmap"}, o.args...), " "), Version: "task-proxy-connect"}
	run.ScanInfo.Type, run.ScanInfo.Protocol = "connect", "tcp"
	for _, t := range o.targets {
		h := xHost{Status: xState{State: "unknown", Reason: "no-port-reached"}}
		if a, err := netip.ParseAddr(t); err == nil {
			typ := "ipv4"
			if a.Is6() {
				typ = "ipv6"
			}
			h.Address = &xAddr{Addr: a.String(), AddrType: typ}
		} else {
			h.Hostnames = []xHostname{{Name: t, Type: "user"}}
		}
		for _, r := range results {
			if r.target != t {
				continue
			}
			p := xPort{Protocol: "tcp", PortID: r.port, State: xState{State: r.state, Reason: r.reason}}
			p.Service.Name, p.Service.Method = serviceName(services, r.port), "table"
			if o.versionScan && (r.product != "" || r.version != "") {
				p.Service.Product, p.Service.Version, p.Service.ExtraInfo, p.Service.Method = r.product, r.version, r.extra, "probe"
			}
			if r.state == stateOpen {
				h.Status = xState{State: "up", Reason: "proxy-connect"}
			}
			h.Ports = append(h.Ports, p)
		}
		run.Hosts = append(run.Hosts, h)
	}
	raw, _ := xml.MarshalIndent(run, "", " ")
	return append(append([]byte(xml.Header), raw...), '\n')
}
