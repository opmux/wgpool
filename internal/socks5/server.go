package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"wgpool/internal/pool"
)

const (
	ver5 = 0x05

	authNone         = 0x00
	authNoAcceptable = 0xff

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded            = 0x00
	repGeneralFailure       = 0x01
	repHostUnreachable      = 0x04
	repConnectionRefused    = 0x05
	repCommandNotSupported  = 0x07
	repAddressNotSupported  = 0x08
)

// Server implements a minimal, no-auth, IPv4 TCP-only SOCKS5 proxy backed strictly by a Pool.
// There is NO direct net.Dial call path anywhere in this package.
type Server struct {
	Pool *pool.Pool
}

// Serve accepts incoming SOCKS5 connections until ctx is canceled or ln closes.
func (s *Server) Serve(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Greeting & auth negotiation (No Auth only).
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != ver5 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == authNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = client.Write([]byte{ver5, authNoAcceptable})
		return
	}
	if _, err := client.Write([]byte{ver5, authNone}); err != nil {
		return
	}

	// 2. Request header.
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != ver5 {
		return
	}
	if req[1] != cmdConnect {
		sendReply(client, repCommandNotSupported)
		return
	}

	var (
		host   string
		isIPv4 bool
	)
	switch req[3] {
	case atypIPv4:
		var ipBuf [4]byte
		if _, err := io.ReadFull(client, ipBuf[:]); err != nil {
			return
		}
		host = net.IP(ipBuf[:]).String()
		isIPv4 = true
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(client, lenBuf[:]); err != nil {
			return
		}
		dBuf := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(client, dBuf); err != nil {
			return
		}
		d := string(dBuf)
		if ip := net.ParseIP(d); ip != nil {
			ip4 := ip.To4()
			if ip4 == nil {
				sendReply(client, repAddressNotSupported)
				return
			}
			host = ip4.String()
			isIPv4 = true
		} else {
			host = d
			isIPv4 = false
		}
	case atypIPv6:
		sendReply(client, repAddressNotSupported)
		return
	default:
		sendReply(client, repAddressNotSupported)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if port == 0 {
		sendReply(client, repGeneralFailure)
		return
	}

	// 3. Dial strictly through the WireGuard pool (fail closed if all fail).
	upstream, peer, err := s.Pool.Dial(ctx, host, port, isIPv4)
	if err != nil {
		switch {
		case errors.Is(err, pool.ErrRemoteRefused):
			sendReply(client, repConnectionRefused)
		default:
			sendReply(client, repHostUnreachable)
		}
		return
	}
	defer upstream.Close()
	peer.Active.Add(1)
	defer func() {
		if peer.Tunnel != nil {
			peer.Tunnel.Touch()
		}
		peer.Active.Add(-1)
	}()

	if err := sendReply(client, repSucceeded); err != nil {
		return
	}

	// Clear handshake deadline for active relay.
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	relay(client, upstream)
}

func sendReply(w io.Writer, rep byte) error {
	_, err := w.Write([]byte{ver5, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copyHalf(b, a)
	go copyHalf(a, b)
	wg.Wait()
}
