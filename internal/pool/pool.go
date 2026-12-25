package pool

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"wgpool/internal/dns"
	"wgpool/internal/tunnel"
)

const (
	ModeSticky     = "sticky"
	ModeRoundRobin = "round-robin"
)

var (
	// ErrAllDown indicates no usable tunnel exists (all invalid or in cooldown).
	ErrAllDown = errors.New("all tunnels in pool are unavailable")
	// ErrRemoteRefused indicates the destination host returned TCP RST (tunnel is healthy).
	ErrRemoteRefused = errors.New("remote host refused connection")
	// ErrBadTarget indicates a domain lookup failure caused by the target name (not the tunnel).
	ErrBadTarget = errors.New("target domain cannot be resolved to IPv4")
)

// Peer wraps a single WireGuard tunnel with circuit-breaker state and counters.
type Peer struct {
	Name    string
	Invalid bool
	Tunnel  *tunnel.Tunnel

	mu            sync.Mutex
	cooldownUntil time.Time
	consecFails   int
	lastErr       string

	Active  atomic.Int64
	Success atomic.Uint64
	Fail    atomic.Uint64
}

// PeerSnapshot is a JSON-serializable view of a peer for the CLI helper.
type PeerSnapshot struct {
	Name         string `json:"name"`
	State        string `json:"state"`
	Sticky       bool   `json:"sticky,omitempty"`
	CooldownSecs int    `json:"cooldown_secs"`
	Active       int64  `json:"active"`
	Success      uint64 `json:"success"`
	Fail         uint64 `json:"fail"`
	LastErr      string `json:"last_err,omitempty"`
}

// PoolSnapshot is a JSON-serializable summary of one proxy port.
type PoolSnapshot struct {
	Port       int            `json:"port"`
	Bind       string         `json:"bind"`
	Mode       string         `json:"mode"`
	StickyConf string         `json:"sticky_conf,omitempty"`
	Listening  bool           `json:"listening"`
	Error      string         `json:"error,omitempty"`
	Total      int            `json:"total"`
	Up         int            `json:"up"`
	Idle       int            `json:"idle"`
	Cooldown   int            `json:"cooldown"`
	Invalid    int            `json:"invalid"`
	Active     int64          `json:"active"`
	Success    uint64         `json:"success"`
	Fail       uint64         `json:"fail"`
	Peers      []PeerSnapshot `json:"peers,omitempty"`
}

// Pool manages peer selection and failover for a single proxy port.
type Pool struct {
	Port       int
	BindAddr   string
	Mode       string
	Listening  bool
	ListenErr  string
	Cooldown   time.Duration
	MaxRetries int

	peers     []*Peer
	cursorMu  sync.Mutex
	activeIdx int // -1 until first sticky selection
	cursor    int
}

// New constructs a Pool from valid and invalid peers.
func New(port int, bindAddr string, peers []*Peer, mode string, cooldown time.Duration, maxRetries int) *Pool {
	if mode != ModeRoundRobin {
		mode = ModeSticky
	}
	if maxRetries < 1 {
		maxRetries = 1
	}
	return &Pool{
		Port:       port,
		BindAddr:   bindAddr,
		Mode:       mode,
		peers:      peers,
		Cooldown:   cooldown,
		MaxRetries: maxRetries,
		activeIdx:  -1,
	}
}

// ValidCount returns the number of parseable configs in the pool.
func (p *Pool) ValidCount() int {
	n := 0
	for _, peer := range p.peers {
		if !peer.Invalid {
			n++
		}
	}
	return n
}

func (p *Pool) nextCandidate(now time.Time, triedMask []bool) (int, bool) {
	n := len(p.peers)
	p.cursorMu.Lock()
	defer p.cursorMu.Unlock()

	if p.Mode == ModeSticky {
		// Stay pinned to the current healthy peer until it enters cooldown or fails.
		if p.activeIdx >= 0 && p.activeIdx < n && !triedMask[p.activeIdx] {
			peer := p.peers[p.activeIdx]
			if !peer.Invalid && peer.Tunnel != nil && !peer.inCooldown(now) {
				return p.activeIdx, true
			}
		}
		start := 0
		if p.activeIdx >= 0 {
			start = (p.activeIdx + 1) % n
		}
		for offset := 0; offset < n; offset++ {
			idx := (start + offset) % n
			if triedMask[idx] {
				continue
			}
			peer := p.peers[idx]
			if peer.Invalid || peer.Tunnel == nil || peer.inCooldown(now) {
				continue
			}
			if p.activeIdx != idx {
				if p.activeIdx >= 0 && p.activeIdx < n {
					log.Printf("port %d: failover %s -> %s", p.Port, p.peers[p.activeIdx].Name, peer.Name)
				} else {
					log.Printf("port %d: pinned to %s", p.Port, peer.Name)
				}
				p.activeIdx = idx
			}
			return idx, true
		}
		return -1, false
	}

	// round-robin mode
	for offset := 0; offset < n; offset++ {
		idx := (p.cursor + offset) % n
		if triedMask[idx] {
			continue
		}
		peer := p.peers[idx]
		if peer.Invalid || peer.Tunnel == nil || peer.inCooldown(now) {
			continue
		}
		p.cursor = (idx + 1) % n
		return idx, true
	}
	return -1, false
}

// Rotate moves the sticky pin to the next healthy peer without marking the old peer failed.
func (p *Pool) Rotate() (string, error) {
	if p.Mode != ModeSticky {
		return "", errors.New("rotate is only available in sticky mode")
	}
	n := len(p.peers)
	if n == 0 {
		return "", ErrAllDown
	}
	now := time.Now()
	p.cursorMu.Lock()
	defer p.cursorMu.Unlock()

	cur := p.activeIdx
	start := 0
	if cur >= 0 {
		start = (cur + 1) % n
	}
	for offset := 0; offset < n; offset++ {
		idx := (start + offset) % n
		if idx == cur {
			continue
		}
		peer := p.peers[idx]
		if peer.Invalid || peer.Tunnel == nil || peer.inCooldown(now) {
			continue
		}
		p.activeIdx = idx
		log.Printf("port %d: manually rotated to %s", p.Port, peer.Name)
		return peer.Name, nil
	}
	return "", errors.New("no other healthy peer available to rotate to")
}

// Dial selects a peer according to Mode and fails over up to MaxRetries on
// tunnel/DNS transport failures. It NEVER falls back to direct WAN.
func (p *Pool) Dial(ctx context.Context, host string, port int, isIPv4 bool) (net.Conn, *Peer, error) {
	n := len(p.peers)
	if n == 0 {
		return nil, nil, ErrAllDown
	}

	triedMask := make([]bool, n)
	tried := 0
	var lastErr error

	for tried < p.MaxRetries {
		idx, ok := p.nextCandidate(time.Now(), triedMask)
		if !ok {
			break
		}
		triedMask[idx] = true
		tried++
		peer := p.peers[idx]

		conn, err := peer.Tunnel.ResolveAndDial(ctx, host, port, isIPv4)
		if err == nil {
			peer.markSuccess()
			return conn, peer, nil
		}

		// Target domain errors (NXDOMAIN / IPv6-only) do NOT blame or ban the VPN tunnel.
		if errors.Is(err, dns.ErrNXDomain) || errors.Is(err, dns.ErrNoIPv4) {
			return nil, nil, fmt.Errorf("%w: %v", ErrBadTarget, err)
		}
		// Remote TCP RST means the tunnel itself worked cleanly; return immediately.
		if errors.Is(err, syscall.ECONNREFUSED) {
			peer.markSuccess()
			return nil, nil, ErrRemoteRefused
		}

		cd := peer.markFail(err, p.Cooldown)
		lastErr = err
		log.Printf("port %d: peer %s failed (%v), cooldown %s", p.Port, peer.Name, err, cd)
	}

	if tried == 0 {
		return nil, nil, ErrAllDown
	}
	if lastErr != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrAllDown, lastErr)
	}
	return nil, nil, ErrAllDown
}

// ResetCooldowns clears cooldown state, backoff count, and last error on all peers.
func (p *Pool) ResetCooldowns() {
	for _, peer := range p.peers {
		if peer.Invalid {
			continue
		}
		peer.mu.Lock()
		peer.cooldownUntil = time.Time{}
		peer.consecFails = 0
		peer.lastErr = ""
		peer.mu.Unlock()
	}
}

// Close destroys all active tunnel namespaces in this pool.
func (p *Pool) Close() {
	for _, peer := range p.peers {
		if peer.Tunnel != nil {
			peer.Tunnel.Destroy()
		}
	}
}

// ReapIdle tears down namespaces for unpinned tunnels that have been idle
// longer than maxIdle with zero active connections. In sticky mode, the
// currently pinned peer is always kept warm.
func (p *Pool) ReapIdle(maxIdle time.Duration) int {
	if maxIdle <= 0 {
		return 0
	}
	p.cursorMu.Lock()
	pinnedIdx := -1
	if p.Mode == ModeSticky {
		pinnedIdx = p.activeIdx
	}
	p.cursorMu.Unlock()

	removed := 0
	for i, peer := range p.peers {
		if i == pinnedIdx || peer.Tunnel == nil {
			continue
		}
		if peer.Active.Load() > 0 {
			peer.Tunnel.Touch()
			continue
		}
		if peer.Tunnel.DestroyIfIdle(maxIdle) {
			removed++
		}
	}
	return removed
}

// Snapshot returns current metrics for CLI inspection.
func (p *Pool) Snapshot(includePeers bool) PoolSnapshot {
	now := time.Now()
	p.cursorMu.Lock()
	activeIdx := p.activeIdx
	p.cursorMu.Unlock()

	s := PoolSnapshot{
		Port:      p.Port,
		Bind:      p.BindAddr,
		Mode:      p.Mode,
		Listening: p.Listening,
		Error:     p.ListenErr,
		Total:     len(p.peers),
	}
	if p.Mode == ModeSticky && activeIdx >= 0 && activeIdx < len(p.peers) {
		s.StickyConf = p.peers[activeIdx].Name
	}
	if includePeers {
		s.Peers = make([]PeerSnapshot, 0, len(p.peers))
	}
	for i, peer := range p.peers {
		ps := peer.snapshot(now, p.Mode == ModeSticky && i == activeIdx)
		switch ps.State {
		case "up":
			s.Up++
		case "idle":
			s.Idle++
		case "cooldown":
			s.Cooldown++
		case "invalid":
			s.Invalid++
		}
		s.Active += ps.Active
		s.Success += ps.Success
		s.Fail += ps.Fail
		if includePeers {
			s.Peers = append(s.Peers, ps)
		}
	}
	return s
}

func (p *Peer) inCooldown(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return now.Before(p.cooldownUntil)
}

func (p *Peer) markSuccess() {
	p.Success.Add(1)
	p.mu.Lock()
	p.cooldownUntil = time.Time{}
	p.consecFails = 0
	p.lastErr = ""
	p.mu.Unlock()
}

func (p *Peer) markFail(err error, baseCooldown time.Duration) time.Duration {
	p.Fail.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	// Prevent concurrent requests from multiplying backoff during one outage.
	if !now.Before(p.cooldownUntil) {
		p.consecFails++
	}
	cd := baseCooldown
	switch {
	case p.consecFails == 2:
		cd = baseCooldown * 5
	case p.consecFails >= 3:
		cd = baseCooldown * 15
	}
	if cd > 30*time.Minute && baseCooldown <= 30*time.Minute {
		cd = 30 * time.Minute
	}
	p.cooldownUntil = now.Add(cd)
	p.lastErr = err.Error()
	return cd
}

// SetInvalid records a parse failure for display in `wgpool status` / `wgpool pool`.
func (p *Peer) SetInvalid(err error) {
	p.Invalid = true
	p.mu.Lock()
	p.lastErr = err.Error()
	p.mu.Unlock()
}

func (p *Peer) snapshot(now time.Time, isSticky bool) PeerSnapshot {
	p.mu.Lock()
	cdUntil := p.cooldownUntil
	lastErr := p.lastErr
	p.mu.Unlock()

	ps := PeerSnapshot{
		Name:    p.Name,
		Sticky:  isSticky,
		Active:  p.Active.Load(),
		Success: p.Success.Load(),
		Fail:    p.Fail.Load(),
		LastErr: lastErr,
	}
	switch {
	case p.Invalid:
		ps.State = "invalid"
	case now.Before(cdUntil):
		ps.State = "cooldown"
		ps.CooldownSecs = int(time.Until(cdUntil).Seconds()) + 1
	case p.Tunnel != nil && p.Tunnel.IsUp():
		ps.State = "up"
	default:
		ps.State = "idle"
	}
	return ps
}
