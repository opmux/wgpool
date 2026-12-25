package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"wgpool/internal/dns"
	"wgpool/internal/netns"
	"wgpool/internal/wgconf"
)

const (
	NSPrefix = "wgpool_"
)

var ifNameRe = regexp.MustCompile(`^wgp[0-9]+$`)

// Tools holds validated paths to ip-full and wg binaries.
type Tools struct {
	IP string
	WG string
}

// FindTools verifies ip and wg exist on PATH.
func FindTools() (*Tools, error) {
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		return nil, fmt.Errorf("ip binary not found: %w", err)
	}
	wgPath, err := exec.LookPath("wg")
	if err != nil {
		return nil, fmt.Errorf("wg binary not found: %w", err)
	}
	return &Tools{IP: ipPath, WG: wgPath}, nil
}

// VerifyDirectWANRoute checks that traffic marked with fwmark strictly egresses
// wanDev (e.g. eth1) and never falls back to proton0, tun0, or unreachable.
func VerifyDirectWANRoute(ipBin, targetIP string, fwmark uint32, wanDev string) error {
	markArg := fmt.Sprintf("0x%x", fwmark)
	cmd := exec.Command(ipBin, "-4", "route", "get", targetIP, "mark", markArg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("route check for %s mark %s failed: %v (%s)",
			targetIP, markArg, err, strings.TrimSpace(string(out)))
	}
	dev, src, ok := parseRouteGet(string(out))
	if !ok {
		return fmt.Errorf("unexpected `ip route get` output: %s", strings.TrimSpace(string(out)))
	}
	if dev != wanDev {
		return fmt.Errorf("REFUSING to route via %q (expected %q) for %s mark %s: %s",
			dev, wanDev, targetIP, markArg, strings.TrimSpace(string(out)))
	}
	// Double-check source-based policy routing (e.g. rule 1082) also stays on wanDev.
	if src != "" {
		cmd2 := exec.Command(ipBin, "-4", "route", "get", targetIP, "from", src, "mark", markArg)
		out2, err2 := cmd2.CombinedOutput()
		if err2 != nil {
			return fmt.Errorf("source route check from %s failed: %v (%s)",
				src, err2, strings.TrimSpace(string(out2)))
		}
		dev2, _, ok2 := parseRouteGet(string(out2))
		if !ok2 || dev2 != wanDev {
			return fmt.Errorf("REFUSING source route from %s via %q (expected %q): %s",
				src, dev2, wanDev, strings.TrimSpace(string(out2)))
		}
	}
	return nil
}

func parseRouteGet(s string) (dev string, src string, ok bool) {
	fields := strings.Fields(s)
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "unreachable", "prohibit", "blackhole":
			return "", "", false
		case "dev":
			if i+1 < len(fields) {
				dev = fields[i+1]
			}
		case "src":
			if i+1 < len(fields) {
				src = fields[i+1]
			}
		}
	}
	return dev, src, dev != ""
}

// CleanupStale removes any leftover wgpool_* namespaces and wgp* WireGuard links
// from prior crashes. It never touches proton0, tun0, or unrelated interfaces.
func CleanupStale(tools *Tools) {
	if out, err := exec.Command(tools.IP, "netns", "list").CombinedOutput(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			ns := fields[0]
			if strings.HasPrefix(ns, NSPrefix) {
				if err := exec.Command(tools.IP, "netns", "del", ns).Run(); err != nil {
					log.Printf("cleanup: failed to delete netns %s: %v", ns, err)
				} else {
					log.Printf("cleanup: removed stale netns %s", ns)
				}
			}
		}
	}

	if out, err := exec.Command(tools.IP, "-o", "link", "show", "type", "wireguard").CombinedOutput(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) < 2 {
				continue
			}
			name := strings.TrimSpace(parts[1])
			if idx := strings.IndexByte(name, '@'); idx >= 0 {
				name = name[:idx]
			}
			if ifNameRe.MatchString(name) {
				if err := exec.Command(tools.IP, "link", "del", "dev", name).Run(); err != nil {
					log.Printf("cleanup: failed to delete stale link %s: %v", name, err)
				} else {
					log.Printf("cleanup: removed stale link %s", name)
				}
			}
		}
	}
}

// Options configures runtime behavior for a tunnel instance.
type Options struct {
	Tools       *Tools
	Dialer      *netns.Dialer
	FwMark      uint32
	WanDev      string
	DNSIP       net.IP
	DNSPort     int
	DNSTimeout  time.Duration
	DialTimeout time.Duration
}

// Tunnel manages one WireGuard interface isolated inside its own Linux network namespace.
type Tunnel struct {
	Cfg    *wgconf.Config
	NSName string
	IfName string
	opts   Options

	mu          sync.Mutex
	up          bool
	nsFd        int
	endpointIP  string
	lastUsed    time.Time
}

// New creates a lazy Tunnel descriptor (no netns/interface is created until first use).
func New(cfg *wgconf.Config, nsName, ifName string, opts Options) *Tunnel {
	return &Tunnel{
		Cfg:    cfg,
		NSName: nsName,
		IfName: ifName,
		opts:   opts,
		nsFd:   -1,
	}
}

// IsUp reports whether the namespace and WireGuard interface are currently active.
func (t *Tunnel) IsUp() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.up
}

func (t *Tunnel) ensureUp(ctx context.Context) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.up && t.nsFd >= 0 {
		t.lastUsed = time.Now()
		return t.nsFd, nil
	}
	if err := t.createLocked(ctx); err != nil {
		t.destroyLocked()
		return -1, err
	}
	t.up = true
	t.lastUsed = time.Now()
	return t.nsFd, nil
}

func (t *Tunnel) createLocked(ctx context.Context) error {
	// Resolve Endpoint hostname directly over WAN (SO_MARK = FwMark) if needed.
	epIP := t.Cfg.EndpointHost
	if !t.Cfg.EndpointIsIPv4 {
		// Ensure DNS server itself routes straight out WAN before bootstrapping.
		if err := VerifyDirectWANRoute(t.opts.Tools.IP, t.opts.DNSIP.String(), t.opts.FwMark, t.opts.WanDev); err != nil {
			return fmt.Errorf("endpoint DNS WAN guard: %w", err)
		}
		dctx, cancel := context.WithTimeout(ctx, t.opts.DNSTimeout)
		defer cancel()
		dialMarked := func(_ context.Context, network string, ip net.IP, port int) (net.Conn, error) {
			if network != "udp" {
				return nil, errors.New("bootstrap endpoint DNS supports UDP only")
			}
			return netns.DialMarkedUDP(ip, port, t.opts.FwMark)
		}
		resolved, err := dns.ResolveIPv4(dctx, dialMarked, t.opts.DNSIP, t.opts.DNSPort, t.Cfg.EndpointHost)
		if err != nil {
			return fmt.Errorf("resolve endpoint %q via WAN: %w", t.Cfg.EndpointHost, err)
		}
		epIP = resolved.String()
	}

	// Verify this exact endpoint IP egresses strictly out wanDev (never proton0).
	if err := VerifyDirectWANRoute(t.opts.Tools.IP, epIP, t.opts.FwMark, t.opts.WanDev); err != nil {
		return err
	}

	if err := os.MkdirAll("/var/run/netns", 0755); err != nil {
		return err
	}

	// Best-effort cleanup of any colliding name before creating.
	_ = exec.Command(t.opts.Tools.IP, "netns", "del", t.NSName).Run()
	_ = exec.Command(t.opts.Tools.IP, "link", "del", "dev", t.IfName).Run()

	// 1. Create WireGuard interface in ROOT netns (so outer encrypted UDP socket lives in root).
	if err := runCmd(t.opts.Tools.IP, "link", "add", "dev", t.IfName, "type", "wireguard"); err != nil {
		return fmt.Errorf("create wg link %s: %w", t.IfName, err)
	}

	// 2. Write sanitized config (0600, FwMark forced) and load via `wg setconf`, then wipe immediately.
	tmpFile, err := os.CreateTemp("/tmp", "wgpool-*.conf")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	rendered := t.Cfg.RenderWGSetconf(epIP, t.opts.FwMark)
	if _, err := tmpFile.WriteString(rendered); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := runCmd(t.opts.Tools.WG, "setconf", t.IfName, tmpPath); err != nil {
		return fmt.Errorf("wg setconf %s: %w", t.IfName, err)
	}

	// 3. Create empty isolated network namespace and move wg interface inside it.
	if err := runCmd(t.opts.Tools.IP, "netns", "add", t.NSName); err != nil {
		return fmt.Errorf("create netns %s: %w", t.NSName, err)
	}
	if err := runCmd(t.opts.Tools.IP, "link", "set", "dev", t.IfName, "netns", t.NSName); err != nil {
		return fmt.Errorf("move %s to netns %s: %w", t.IfName, t.NSName, err)
	}

	// 4. Disable IPv6 completely inside the namespace (prevents link-local/ULA leaks).
	disableScript := fmt.Sprintf(
		"echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 && "+
			"echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6 && "+
			"echo 1 > /proc/sys/net/ipv6/conf/%s/disable_ipv6",
		t.IfName,
	)
	if err := runCmd(t.opts.Tools.IP, "netns", "exec", t.NSName, "sh", "-c", disableScript); err != nil {
		return fmt.Errorf("disable ipv6 in %s: %w", t.NSName, err)
	}

	// 5. Bring up loopback + WireGuard interface and set default IPv4 route strictly to wg.
	if err := runCmd(t.opts.Tools.IP, "-n", t.NSName, "link", "set", "dev", "lo", "up"); err != nil {
		return err
	}
	if err := runCmd(t.opts.Tools.IP, "-n", t.NSName, "addr", "replace", t.Cfg.AddressCIDR, "dev", t.IfName); err != nil {
		return err
	}
	if err := runCmd(t.opts.Tools.IP, "-n", t.NSName, "link", "set", "mtu", fmt.Sprintf("%d", t.Cfg.MTU), "dev", t.IfName); err != nil {
		return err
	}
	if err := runCmd(t.opts.Tools.IP, "-n", t.NSName, "link", "set", "dev", t.IfName, "up"); err != nil {
		return err
	}
	if err := runCmd(t.opts.Tools.IP, "-n", t.NSName, "route", "replace", "default", "dev", t.IfName); err != nil {
		return err
	}

	fd, err := netns.OpenNetNS(t.NSName)
	if err != nil {
		return err
	}
	t.nsFd = fd
	t.endpointIP = epIP
	log.Printf("tunnel up: %s (%s -> %s:%d, fwmark=0x%x via %s)",
		t.Cfg.Name, t.NSName, epIP, t.Cfg.EndpointPort, t.opts.FwMark, t.opts.WanDev)
	return nil
}

// Destroy tears down the namespace and WireGuard interface cleanly.
func (t *Tunnel) Destroy() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.destroyLocked()
}

func (t *Tunnel) destroyLocked() {
	if t.nsFd >= 0 {
		_ = syscall.Close(t.nsFd)
		t.nsFd = -1
	}
	_ = exec.Command(t.opts.Tools.IP, "netns", "del", t.NSName).Run()
	_ = exec.Command(t.opts.Tools.IP, "link", "del", "dev", t.IfName).Run()
	t.up = false
}

// Touch updates the tunnel's last-used timestamp to defer idle teardown.
func (t *Tunnel) Touch() {
	t.mu.Lock()
	t.lastUsed = time.Now()
	t.mu.Unlock()
}

// DestroyIfIdle tears down the namespace if it is currently up and has been
// idle for at least maxIdle. Returns true if it was destroyed.
func (t *Tunnel) DestroyIfIdle(maxIdle time.Duration) bool {
	if maxIdle <= 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.up {
		return false
	}
	if time.Since(t.lastUsed) < maxIdle {
		return false
	}
	ns := t.NSName
	name := t.Cfg.Name
	t.destroyLocked()
	log.Printf("tunnel idle-cleanup: %s (%s removed after %s idle)", name, ns, maxIdle)
	return true
}

// ResolveAndDial resolves target (if domain) strictly inside this tunnel's namespace
// via DNSIP:DNSPort, then opens a TCP connection to the resulting IPv4 inside the same namespace.
func (t *Tunnel) ResolveAndDial(ctx context.Context, host string, port int, isIPv4 bool) (net.Conn, error) {
	nsFd, err := t.ensureUp(ctx)
	if err != nil {
		return nil, err
	}

	var targetIP net.IP
	if isIPv4 {
		targetIP = net.ParseIP(host).To4()
		if targetIP == nil {
			return nil, errors.New("invalid IPv4 literal")
		}
	} else {
		dctx, cancel := context.WithTimeout(ctx, t.opts.DNSTimeout)
		defer cancel()
		dialInNS := func(c context.Context, network string, ip net.IP, p int) (net.Conn, error) {
			if network == "tcp" {
				return t.opts.Dialer.DialTCP(c, nsFd, ip, p)
			}
			return t.opts.Dialer.DialUDP(c, nsFd, ip, p)
		}
		targetIP, err = dns.ResolveIPv4(dctx, dialInNS, t.opts.DNSIP, t.opts.DNSPort, host)
		if err != nil {
			return nil, err
		}
	}

	cctx, cancel := context.WithTimeout(ctx, t.opts.DialTimeout)
	defer cancel()
	return t.opts.Dialer.DialTCP(cctx, nsFd, targetIP, port)
}

func runCmd(name string, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("%s %s: %v (%s)", name, strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}
