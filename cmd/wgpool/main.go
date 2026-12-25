package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"wgpool/internal/ctl"
	"wgpool/internal/netns"
	"wgpool/internal/pool"
	"wgpool/internal/socks5"
	"wgpool/internal/tunnel"
	"wgpool/internal/wgconf"
)

const (
	defaultDir    = "/etc/wgpool"
	defaultBind   = "127.0.0.1"
	defaultSock   = "/var/run/wgpool.sock"
	defaultDNS    = "9.9.9.9:53"
	defaultFwMark = "0x20000"
	defaultMode   = pool.ModeSticky
)

var version = "dev"

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "--version":
		fmt.Printf("wgpool %s\n", version)
	case "serve":
		if err := cmdServe(os.Args[2:]); err != nil {
			log.Fatalf("wgpool serve: %v", err)
		}
	case "status":
		if err := cmdStatus(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "pool":
		if err := cmdPool(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "rotate":
		if err := cmdRotate(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "reset":
		if err := cmdReset(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "check":
		if err := cmdCheck(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  wgpool serve  [flags]         Run daemon
  wgpool status [--sock PATH]   Show summary of all proxy ports
  wgpool pool   <port>          Show per-.conf status for a port
  wgpool rotate <port>          Switch sticky pin to the next healthy config
  wgpool reset  [port]          Clear cooldowns (one port or all)
  wgpool check  [port]          Validate /etc/wgpool configs offline
  wgpool --version              Show version
`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dir := fs.String("dir", defaultDir, "Base directory containing <port>/*.conf")
	bind := fs.String("bind", defaultBind, "IPv4 bind address (never falls back to 0.0.0.0)")
	sock := fs.String("sock", defaultSock, "Control Unix socket path")
	dnsAddr := fs.String("dns", defaultDNS, "In-tunnel IPv4 DNS server (host:port)")
	fwmarkStr := fs.String("fwmark", defaultFwMark, "Outer WireGuard fwmark (hex or dec)")
	wanDev := fs.String("wan-dev", "", "Expected direct WAN egress device (required)")
	mode := fs.String("mode", defaultMode, "Selection mode: sticky or round-robin")
	dialTimeout := fs.Duration("dial-timeout", 8*time.Second, "Per-tunnel TCP dial timeout")
	dnsTimeout := fs.Duration("dns-timeout", 6*time.Second, "Per-tunnel DNS lookup timeout")
	cooldown := fs.Duration("cooldown", 2*time.Minute, "Base cooldown after tunnel failure (escalates 2m->10m->30m)")
	maxRetries := fs.Int("max-retries", 8, "Max failover attempts per connection")
	idleTimeout := fs.Duration("idle-timeout", 5*time.Minute, "Tear down unpinned idle tunnels after this duration (0 = disable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *wanDev == "" {
		return fmt.Errorf("--wan-dev is required")
	}

	if *mode != pool.ModeSticky && *mode != pool.ModeRoundRobin {
		return fmt.Errorf("invalid --mode %q (must be %q or %q)", *mode, pool.ModeSticky, pool.ModeRoundRobin)
	}

	if err := checkConfigDir(*dir); err != nil {
		return err
	}

	bindIP := net.ParseIP(*bind).To4()
	if bindIP == nil || bindIP.IsUnspecified() {
		return fmt.Errorf("bind address %q must be a specific IPv4 address (refusing wildcard)", *bind)
	}

	dnsHost, dnsPortStr, err := net.SplitHostPort(*dnsAddr)
	if err != nil {
		return fmt.Errorf("invalid --dns %q: %w", *dnsAddr, err)
	}
	dnsIP := net.ParseIP(dnsHost).To4()
	if dnsIP == nil {
		return fmt.Errorf("--dns must use an IPv4 literal, got %q", dnsHost)
	}
	dnsPort, err := strconv.Atoi(dnsPortStr)
	if err != nil || dnsPort < 1 || dnsPort > 65535 {
		return fmt.Errorf("invalid --dns port %q", dnsPortStr)
	}

	fwmark64, err := strconv.ParseUint(*fwmarkStr, 0, 32)
	if err != nil || fwmark64 == 0 {
		return fmt.Errorf("invalid --fwmark %q (must be non-zero)", *fwmarkStr)
	}
	fwmark := uint32(fwmark64)

	tools, err := tunnel.FindTools()
	if err != nil {
		return err
	}

	// Verify pbr_wan route guard BEFORE touching any namespace or accepting clients.
	if err := tunnel.VerifyDirectWANRoute(tools.IP, dnsIP.String(), fwmark, *wanDev); err != nil {
		return fmt.Errorf("startup direct-WAN guard failed: %w", err)
	}
	log.Printf("direct-WAN guard OK: mark 0x%x -> %s (checked %s)", fwmark, *wanDev, dnsIP.String())

	// Remove any stale wgpool_* namespaces/links from prior hard crashes.
	tunnel.CleanupStale(tools)

	dialer, err := netns.NewDialer(4)
	if err != nil {
		return err
	}

	tunOpts := tunnel.Options{
		Tools:       tools,
		Dialer:      dialer,
		FwMark:      fwmark,
		WanDev:      *wanDev,
		DNSIP:       dnsIP,
		DNSPort:     dnsPort,
		DNSTimeout:  *dnsTimeout,
		DialTimeout: *dialTimeout,
	}

	pools, err := loadPools(*dir, bindIP.String(), tunOpts, *mode, *cooldown, *maxRetries)
	if err != nil {
		return err
	}
	validTotal := 0
	for _, p := range pools {
		validTotal += p.ValidCount()
	}
	if validTotal == 0 {
		return fmt.Errorf("no valid .conf files found under %s", *dir)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ctlLn, err := ctl.Serve(*sock, func() []*pool.Pool { return pools })
	if err != nil {
		return fmt.Errorf("start control socket %s: %w", *sock, err)
	}
	defer func() {
		_ = ctlLn.Close()
		_ = os.Remove(*sock)
	}()

	listeningCount := 0
	for _, p := range pools {
		if p.ValidCount() == 0 {
			p.ListenErr = "no valid .conf files"
			log.Printf("WARN: port %d skipped (no valid .conf files)", p.Port)
			continue
		}
		ln, err := net.Listen("tcp4", p.BindAddr)
		if err != nil {
			p.ListenErr = err.Error()
			log.Printf("ERROR: port %d failed to bind %s: %v", p.Port, p.BindAddr, err)
			continue
		}
		p.Listening = true
		listeningCount++
		srv := &socks5.Server{Pool: p}
		go srv.Serve(ctx, ln)
		log.Printf("listening on %s (%d valid configs, lazy netns, mode=%s)", p.BindAddr, p.ValidCount(), p.Mode)
	}
	log.Printf("wgpool ready: %d/%d ports active (bind=%s, mode=%s, dns=%s, fwmark=0x%x, idle-timeout=%s)",
		listeningCount, len(pools), bindIP.String(), *mode, *dnsAddr, fwmark, *idleTimeout)

	if *idleTimeout > 0 {
		interval := 30 * time.Second
		if *idleTimeout/4 < interval {
			interval = *idleTimeout / 4
		}
		if interval < 5*time.Second {
			interval = 5 * time.Second
		}
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					for _, p := range pools {
						p.ReapIdle(*idleTimeout)
					}
				}
			}
		}()
	}

	<-ctx.Done()
	log.Printf("shutting down: removing wgpool_* namespaces...")
	for _, p := range pools {
		p.Close()
	}
	return nil
}

func checkConfigDir(baseDir string) error {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return fmt.Errorf("config directory %s: %w", baseDir, err)
	}
	portDirs := 0
	confFiles := 0
	var emptyPortDirs []string
	var badPortDirs []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		port, err := strconv.Atoi(e.Name())
		if err != nil || port < 1 || port > 65535 {
			badPortDirs = append(badPortDirs, e.Name())
			continue
		}
		portDirs++
		files, _ := filepath.Glob(filepath.Join(baseDir, e.Name(), "*.conf"))
		if len(files) == 0 {
			emptyPortDirs = append(emptyPortDirs, e.Name())
		}
		confFiles += len(files)
	}
	if portDirs == 0 {
		if len(badPortDirs) > 0 {
			return fmt.Errorf("invalid port directory name(s) under %s: %s (directory name must be a port number 1-65535, e.g. %s/2080/*.conf)",
				baseDir, strings.Join(badPortDirs, ", "), baseDir)
		}
		return fmt.Errorf("no port directories found in %s (expected %s/<port>/*.conf)", baseDir, baseDir)
	}
	if confFiles == 0 {
		if len(emptyPortDirs) == 1 {
			portDir := filepath.Join(baseDir, emptyPortDirs[0])
			return fmt.Errorf("port directory %s has no .conf files (expected %s/*.conf)", portDir, portDir)
		}
		return fmt.Errorf("port directories under %s have no .conf files: %s (expected <port>/*.conf in each)",
			baseDir, strings.Join(emptyPortDirs, ", "))
	}
	return nil
}

func loadPools(baseDir, bindIP string, tunOpts tunnel.Options, mode string, cooldown time.Duration, maxRetries int) ([]*pool.Pool, error) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", baseDir, err)
	}

	type portEntry struct {
		port int
		path string
	}
	var ports []portEntry
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		port, err := strconv.Atoi(e.Name())
		if err != nil || port < 1 || port > 65535 {
			log.Printf("ignoring non-port directory %q: directory name must be a port number 1-65535", e.Name())
			continue
		}
		ports = append(ports, portEntry{port: port, path: filepath.Join(baseDir, e.Name())})
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].port < ports[j].port })

	var pools []*pool.Pool
	globalIdx := 0
	for _, pe := range ports {
		files, err := filepath.Glob(filepath.Join(pe.path, "*.conf"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)

		peers := make([]*pool.Peer, 0, len(files))
		for i, f := range files {
			name := filepath.Base(f)
			peer := &pool.Peer{Name: name}
			cfg, err := wgconf.ParseFile(f, name)
			if err != nil {
				peer.SetInvalid(err)
				log.Printf("WARN: port %d invalid config %s: %v", pe.port, name, err)
			} else {
				nsName := fmt.Sprintf("%s%d_%02d", tunnel.NSPrefix, pe.port, i)
				ifName := fmt.Sprintf("wgp%d", globalIdx)
				globalIdx++
				peer.Tunnel = tunnel.New(cfg, nsName, ifName, tunOpts)
			}
			peers = append(peers, peer)
		}

		bindAddr := fmt.Sprintf("%s:%d", bindIP, pe.port)
		pools = append(pools, pool.New(pe.port, bindAddr, peers, mode, cooldown, maxRetries))
	}
	return pools, nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	sock := fs.String("sock", defaultSock, "Control Unix socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := ctl.Call(*sock, ctl.Request{Action: "status"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	if len(resp.Pools) == 0 {
		fmt.Println("no port directories loaded")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tMODE\tPINNED\tLISTEN\tTOTAL\tUP\tIDLE\tCD\tBAD\tACTIVE\tOK\tFAIL\tERROR")
	for _, p := range resp.Pools {
		listen := "yes"
		if !p.Listening {
			listen = "no"
		}
		pinned := p.StickyConf
		if pinned == "" {
			pinned = "-"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n",
			p.Port, p.Mode, pinned, listen, p.Total, p.Up, p.Idle, p.Cooldown, p.Invalid,
			p.Active, p.Success, p.Fail, p.Error)
	}
	return tw.Flush()
}

func cmdPool(args []string) error {
	fs := flag.NewFlagSet("pool", flag.ContinueOnError)
	sock := fs.String("sock", defaultSock, "Control Unix socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: wgpool pool <port>")
	}
	port, err := strconv.Atoi(fs.Arg(0))
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q", fs.Arg(0))
	}
	resp, err := ctl.Call(*sock, ctl.Request{Action: "pool", Port: port})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	p := resp.Pools[0]
	fmt.Printf("Port %d (%s) mode=%s pinned=%s listening=%v total=%d up=%d idle=%d cooldown=%d invalid=%d\n",
		p.Port, p.Bind, p.Mode, p.StickyConf, p.Listening, p.Total, p.Up, p.Idle, p.Cooldown, p.Invalid)
	if p.Error != "" {
		fmt.Printf("Error: %s\n", p.Error)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "CONF\tSTATE\tACTIVE\tOK\tFAIL\tLAST_ERROR")
	for _, peer := range p.Peers {
		state := peer.State
		if peer.State == "cooldown" {
			state = fmt.Sprintf("cooldown(%ds)", peer.CooldownSecs)
		}
		if peer.Sticky {
			state += "*"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%s\n",
			peer.Name, state, peer.Active, peer.Success, peer.Fail, peer.LastErr)
	}
	return tw.Flush()
}

func cmdRotate(args []string) error {
	fs := flag.NewFlagSet("rotate", flag.ContinueOnError)
	sock := fs.String("sock", defaultSock, "Control Unix socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: wgpool rotate <port>")
	}
	port, err := strconv.Atoi(fs.Arg(0))
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q", fs.Arg(0))
	}
	resp, err := ctl.Call(*sock, ctl.Request{Action: "rotate", Port: port})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	fmt.Println(resp.Message)
	return nil
}

func cmdReset(args []string) error {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	sock := fs.String("sock", defaultSock, "Control Unix socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	port := 0
	if fs.NArg() > 0 {
		p, err := strconv.Atoi(fs.Arg(0))
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid port %q", fs.Arg(0))
		}
		port = p
	}
	resp, err := ctl.Call(*sock, ctl.Request{Action: "reset", Port: port})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	if port == 0 {
		fmt.Println("cooldowns cleared for all ports")
	} else {
		fmt.Printf("cooldowns cleared for port %d\n", port)
	}
	return nil
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	dir := fs.String("dir", defaultDir, "Base directory containing <port>/*.conf")
	if err := fs.Parse(args); err != nil {
		return err
	}
	filterPort := ""
	if fs.NArg() > 0 {
		p, err := strconv.Atoi(fs.Arg(0))
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid port %q", fs.Arg(0))
		}
		filterPort = strconv.Itoa(p)
	}

	entries, err := os.ReadDir(*dir)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	badTotal := 0
	okTotal := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if filterPort != "" && e.Name() != filterPort {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		files, _ := filepath.Glob(filepath.Join(*dir, e.Name(), "*.conf"))
		sort.Strings(files)
		okCount, badCount := 0, 0
		var errs []string
		for _, f := range files {
			if _, err := wgconf.ParseFile(f, filepath.Base(f)); err != nil {
				badCount++
				badTotal++
				errs = append(errs, fmt.Sprintf("  BAD  %s: %v", filepath.Base(f), err))
			} else {
				okCount++
				okTotal++
			}
		}
		fmt.Printf("port %s: %d ok, %d bad\n", e.Name(), okCount, badCount)
		for _, line := range errs {
			fmt.Println(line)
		}
	}
	if okTotal == 0 && badTotal == 0 {
		fmt.Println("no port directories found")
		return nil
	}
	if badTotal > 0 {
		return fmt.Errorf("%d invalid config(s) found", badTotal)
	}
	fmt.Println(strings.TrimSpace(fmt.Sprintf("all %d config(s) valid", okTotal)))
	return nil
}
