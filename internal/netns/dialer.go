package netns

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"
)

const cloneNewNet = 0x40000000

type sockReq struct {
	nsFd    int
	sockTyp int
	sa      syscall.SockaddrInet4
	resp    chan sockResp
}

type sockResp struct {
	fd  int
	err error
}

// Dialer creates TCP/UDP sockets strictly inside named Linux network namespaces
// using a small pool of pinned OS threads. Each setns critical section performs
// only socket() + non-blocking connect() and immediately switches back to rootNS.
type Dialer struct {
	rootFd int
	reqs   chan sockReq
}

// NewDialer opens the current (root) network namespace handle and launches
// pinned worker OS threads. Call only from the root namespace at startup.
func NewDialer(workers int) (*Dialer, error) {
	if workers < 1 {
		workers = 4
	}
	rootFd, err := syscall.Open("/proc/self/ns/net", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open root netns: %w", err)
	}
	d := &Dialer{
		rootFd: rootFd,
		reqs:   make(chan sockReq, workers*8),
	}
	for i := 0; i < workers; i++ {
		go d.worker()
	}
	return d, nil
}

func (d *Dialer) worker() {
	runtime.LockOSThread()
	// Never unlock: this OS thread belongs exclusively to setns work.
	for req := range d.reqs {
		fd, err := d.openSocketInNS(req.nsFd, req.sockTyp, &req.sa)
		req.resp <- sockResp{fd: fd, err: err}
	}
}

func setns(fd int) error {
	_, _, errno := syscall.Syscall(sysSetns, uintptr(fd), cloneNewNet, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func (d *Dialer) openSocketInNS(nsFd int, sockTyp int, sa *syscall.SockaddrInet4) (int, error) {
	if err := setns(nsFd); err != nil {
		return -1, fmt.Errorf("setns target: %w", err)
	}
	// Guarantee we return to the root namespace or abort immediately so no thread
	// can ever silently execute in the wrong namespace.
	defer func() {
		if err := setns(d.rootFd); err != nil {
			log.Fatalf("FATAL: failed to restore root netns: %v", err)
		}
	}()

	fd, err := syscall.Socket(syscall.AF_INET, sockTyp|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("socket: %w", err)
	}
	if err := syscall.Connect(fd, sa); err != nil && !errors.Is(err, syscall.EINPROGRESS) {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// OpenNetNS opens a named network namespace created by `ip netns add`.
func OpenNetNS(name string) (int, error) {
	path := "/var/run/netns/" + name
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open netns %s: %w", path, err)
	}
	return fd, nil
}

// DialTCP opens a TCP connection strictly inside nsFd to an IPv4 address.
func (d *Dialer) DialTCP(ctx context.Context, nsFd int, ip net.IP, port int) (net.Conn, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, errors.New("IPv4 address required")
	}
	var sa syscall.SockaddrInet4
	sa.Port = port
	copy(sa.Addr[:], ip4)

	respCh := make(chan sockResp, 1)
	select {
	case d.reqs <- sockReq{nsFd: nsFd, sockTyp: syscall.SOCK_STREAM, sa: sa, resp: respCh}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	var resp sockResp
	select {
	case resp = <-respCh:
	case <-ctx.Done():
		// Drain late fd to avoid leaking it if the worker already created it.
		go func() {
			if r := <-respCh; r.err == nil && r.fd >= 0 {
				_ = syscall.Close(r.fd)
			}
		}()
		return nil, ctx.Err()
	}
	if resp.err != nil {
		return nil, resp.err
	}

	if err := waitConnect(ctx, resp.fd); err != nil {
		_ = syscall.Close(resp.fd)
		return nil, err
	}
	return wrapConn(resp.fd)
}

// DialUDP opens a connected UDP socket strictly inside nsFd to an IPv4 address.
func (d *Dialer) DialUDP(ctx context.Context, nsFd int, ip net.IP, port int) (net.Conn, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, errors.New("IPv4 address required")
	}
	var sa syscall.SockaddrInet4
	sa.Port = port
	copy(sa.Addr[:], ip4)

	respCh := make(chan sockResp, 1)
	select {
	case d.reqs <- sockReq{nsFd: nsFd, sockTyp: syscall.SOCK_DGRAM, sa: sa, resp: respCh}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	var resp sockResp
	select {
	case resp = <-respCh:
	case <-ctx.Done():
		go func() {
			if r := <-respCh; r.err == nil && r.fd >= 0 {
				_ = syscall.Close(r.fd)
			}
		}()
		return nil, ctx.Err()
	}
	if resp.err != nil {
		return nil, resp.err
	}
	return wrapConn(resp.fd)
}

// DialMarkedUDP opens a connected UDP socket in the ROOT namespace explicitly
// marked with SO_MARK (used ONLY for bootstrapping WireGuard Endpoint hostnames
// directly via pbr_wan / eth1, bypassing proton0).
func DialMarkedUDP(ip net.IP, port int, fwmark uint32) (net.Conn, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, errors.New("IPv4 address required")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(fwmark)); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("setsockopt SO_MARK=0x%x: %w", fwmark, err)
	}
	var sa syscall.SockaddrInet4
	sa.Port = port
	copy(sa.Addr[:], ip4)
	if err := syscall.Connect(fd, &sa); err != nil && !errors.Is(err, syscall.EINPROGRESS) {
		_ = syscall.Close(fd)
		return nil, err
	}
	return wrapConn(fd)
}

func waitConnect(ctx context.Context, fd int) error {
	epfd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	defer syscall.Close(epfd)

	ev := syscall.EpollEvent{
		Events: syscall.EPOLLOUT | syscall.EPOLLERR | syscall.EPOLLHUP,
		Fd:     int32(fd),
	}
	if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, fd, &ev); err != nil {
		return err
	}

	var events [1]syscall.EpollEvent
	for {
		msec := 250
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				return context.DeadlineExceeded
			}
			ms := int(rem.Milliseconds())
			if ms < 1 {
				ms = 1
			}
			if ms < msec {
				msec = ms
			}
		}
		n, err := syscall.EpollWait(epfd, events[:], msec)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n > 0 {
			soErr, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
			if err != nil {
				return err
			}
			if soErr != 0 {
				return syscall.Errno(soErr)
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

func wrapConn(fd int) (net.Conn, error) {
	f := os.NewFile(uintptr(fd), "wgpool-sock")
	if f == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("os.NewFile returned nil")
	}
	// net.FileConn dups the fd, so always close the original *os.File.
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return conn, nil
}
