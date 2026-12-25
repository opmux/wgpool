package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

var (
	// ErrNXDomain indicates the DNS server answered that the domain does not exist.
	ErrNXDomain = errors.New("domain does not exist (NXDOMAIN)")
	// ErrNoIPv4 indicates the DNS server answered cleanly but returned no IPv4 A record.
	ErrNoIPv4 = errors.New("no IPv4 A record found")
)

// DialFunc opens a UDP or TCP connection to the DNS server IP:port inside the target scope.
type DialFunc func(ctx context.Context, network string, ip net.IP, port int) (net.Conn, error)

// ResolveIPv4 queries A records only using UDP first, falling back to TCP on truncation.
func ResolveIPv4(ctx context.Context, dial DialFunc, dnsIP net.IP, dnsPort int, domain string) (net.IP, error) {
	query, id, err := buildAQuery(domain)
	if err != nil {
		return nil, err
	}

	resp, err := queryUDP(ctx, dial, dnsIP, dnsPort, query)
	if err != nil {
		return nil, err
	}
	if len(resp) >= 4 && binary.BigEndian.Uint16(resp[2:4])&0x0200 != 0 {
		// TC (truncated) bit set: retry over TCP inside the same scope.
		resp, err = queryTCP(ctx, dial, dnsIP, dnsPort, query)
		if err != nil {
			return nil, err
		}
	}
	return parseAResponse(resp, id)
}

func queryUDP(ctx context.Context, dial DialFunc, dnsIP net.IP, dnsPort int, query []byte) ([]byte, error) {
	conn, err := dial(ctx, "udp", dnsIP, dnsPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	overallDL, ok := ctx.Deadline()
	if !ok {
		overallDL = time.Now().Add(6 * time.Second)
	}

	buf := make([]byte, 2048)
	const retryInterval = 1500 * time.Millisecond
	var lastErr error

	for {
		rem := time.Until(overallDL)
		if rem <= 0 {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, context.DeadlineExceeded
		}
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}

		wait := retryInterval
		if rem < wait {
			wait = rem
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		n, err := conn.Read(buf)
		if err == nil {
			return buf[:n], nil
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			lastErr = err
			continue
		}
		return nil, err
	}
}

func queryTCP(ctx context.Context, dial DialFunc, dnsIP net.IP, dnsPort int, query []byte) ([]byte, error) {
	conn, err := dial(ctx, "tcp", dnsIP, dnsPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	pkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(query)))
	copy(pkt[2:], query)
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, errors.New("short DNS TCP response")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func buildAQuery(domain string) ([]byte, uint16, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" || len(domain) > 253 {
		return nil, 0, fmt.Errorf("invalid domain %q", domain)
	}
	var idBuf [2]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idBuf[:])

	buf := make([]byte, 12, 12+len(domain)+6)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1

	labels := strings.Split(domain, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, 0, fmt.Errorf("invalid domain label in %q", domain)
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0)    // root terminator
	buf = append(buf, 0, 1) // QTYPE = A
	buf = append(buf, 0, 1) // QCLASS = IN
	return buf, id, nil
}

func parseAResponse(msg []byte, expectedID uint16) (net.IP, error) {
	if len(msg) < 12 {
		return nil, errors.New("DNS response too short")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	if id != expectedID {
		return nil, errors.New("DNS transaction ID mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, errors.New("DNS message is not a response")
	}
	rcode := flags & 0x000f
	if rcode == 3 {
		return nil, ErrNXDomain
	}
	if rcode != 0 {
		return nil, fmt.Errorf("DNS error rcode=%d", rcode)
	}

	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	var err error
	for i := 0; i < qdCount; i++ {
		off, err = skipName(msg, off)
		if err != nil {
			return nil, err
		}
		if off+4 > len(msg) {
			return nil, errors.New("truncated DNS question")
		}
		off += 4
	}

	for i := 0; i < anCount; i++ {
		off, err = skipName(msg, off)
		if err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, errors.New("truncated DNS answer")
		}
		qtype := binary.BigEndian.Uint16(msg[off : off+2])
		qclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, errors.New("truncated DNS rdata")
		}
		if qtype == 1 && qclass == 1 && rdlen == 4 {
			ip := make(net.IP, 4)
			copy(ip, msg[off:off+4])
			return ip, nil
		}
		off += rdlen
	}
	return nil, ErrNoIPv4
}

func skipName(msg []byte, off int) (int, error) {
	for steps := 0; steps < 64; steps++ {
		if off >= len(msg) {
			return 0, errors.New("truncated DNS name")
		}
		b := msg[off]
		if b == 0 {
			return off + 1, nil
		}
		if b&0xc0 == 0xc0 {
			if off+2 > len(msg) {
				return 0, errors.New("truncated DNS pointer")
			}
			return off + 2, nil
		}
		if b&0xc0 != 0 {
			return 0, errors.New("invalid DNS label length")
		}
		off += 1 + int(b)
	}
	return 0, errors.New("DNS name compression limit exceeded")
}
