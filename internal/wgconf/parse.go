package wgconf

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	DefaultMTU = 1420
	MinMTU     = 576
	MaxMTU     = 1500
)

// Config holds the sanitized, IPv4-only WireGuard parameters parsed from a .conf file.
// wg-quick directives (Table, DNS, PreUp, PostUp, PreDown, PostDown, SaveConfig) are
// intentionally ignored and never executed.
type Config struct {
	Path                string
	Name                string
	PrivateKey          string
	AddressCIDR         string // IPv4 CIDR, e.g. 10.2.0.2/32
	MTU                 int
	PublicKey           string
	PresharedKey        string
	EndpointHost        string // IPv4 literal or hostname
	EndpointPort        int
	EndpointIsIPv4      bool
	PersistentKeepalive int // 0 = disabled
}

// ParseFile reads and strictly validates a single WireGuard .conf file.
func ParseFile(path string, baseName string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	cfg := &Config{
		Path: path,
		Name: baseName,
		MTU:  DefaultMTU,
	}

	section := ""
	peerCount := 0
	ifaceCount := 0

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "interface":
				ifaceCount++
				if ifaceCount > 1 {
					return nil, fmt.Errorf("line %d: multiple [Interface] sections", lineNo)
				}
				section = "interface"
			case "peer":
				peerCount++
				if peerCount > 1 {
					return nil, fmt.Errorf("line %d: multiple [Peer] sections not supported", lineNo)
				}
				section = "peer"
			default:
				return nil, fmt.Errorf("line %d: unknown section [%s]", lineNo, sec)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				if err := validateKey(val); err != nil {
					return nil, fmt.Errorf("line %d: invalid PrivateKey: %w", lineNo, err)
				}
				cfg.PrivateKey = val
			case "address":
				cidr, err := extractIPv4CIDR(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Address: %w", lineNo, err)
				}
				cfg.AddressCIDR = cidr
			case "mtu":
				mtu, err := strconv.Atoi(val)
				if err != nil || mtu < MinMTU || mtu > MaxMTU {
					return nil, fmt.Errorf("line %d: invalid MTU %q (must be %d-%d)", lineNo, val, MinMTU, MaxMTU)
				}
				cfg.MTU = mtu
			case "dns", "table", "listenport", "fwmark", "saveconfig",
				"preup", "postup", "predown", "postdown":
				// Explicitly ignored: FwMark is forced to 0x20000, DNS is in-tunnel 9.9.9.9,
				// ListenPort is ephemeral, and shell hooks are never executed.
			default:
				// Ignore unknown optional keys gracefully.
			}
		case "peer":
			switch key {
			case "publickey":
				if err := validateKey(val); err != nil {
					return nil, fmt.Errorf("line %d: invalid PublicKey: %w", lineNo, err)
				}
				cfg.PublicKey = val
			case "presharedkey":
				if val != "" {
					if err := validateKey(val); err != nil {
						return nil, fmt.Errorf("line %d: invalid PresharedKey: %w", lineNo, err)
					}
					cfg.PresharedKey = val
				}
			case "endpoint":
				host, port, isIPv4, err := parseEndpoint(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Endpoint %q: %w", lineNo, val, err)
				}
				cfg.EndpointHost = host
				cfg.EndpointPort = port
				cfg.EndpointIsIPv4 = isIPv4
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") || val == "" {
					cfg.PersistentKeepalive = 0
				} else {
					ka, err := strconv.Atoi(val)
					if err != nil || ka < 0 || ka > 65535 {
						return nil, fmt.Errorf("line %d: invalid PersistentKeepalive %q", lineNo, val)
					}
					cfg.PersistentKeepalive = ka
				}
			case "allowedips":
				// Ignored: tunnel namespace always routes 0.0.0.0/0 (IPv4 only).
			default:
				// Ignore unknown optional keys.
			}
		default:
			return nil, fmt.Errorf("line %d: key %q outside section", lineNo, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	if cfg.PrivateKey == "" {
		return nil, errors.New("missing [Interface] PrivateKey")
	}
	if cfg.AddressCIDR == "" {
		return nil, errors.New("missing IPv4 [Interface] Address")
	}
	if cfg.PublicKey == "" {
		return nil, errors.New("missing [Peer] PublicKey")
	}
	if cfg.EndpointHost == "" || cfg.EndpointPort == 0 {
		return nil, errors.New("missing [Peer] Endpoint")
	}
	return cfg, nil
}

// RenderWGSetconf outputs a minimal config safe for `wg setconf`, forcing FwMark
// and AllowedIPs = 0.0.0.0/0 with zero wg-quick keys.
func (c *Config) RenderWGSetconf(endpointIPv4 string, fwmark uint32) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	fmt.Fprintf(&b, "FwMark = 0x%x\n", fwmark)
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.PublicKey)
	if c.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", c.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s:%d\n", endpointIPv4, c.EndpointPort)
	b.WriteString("AllowedIPs = 0.0.0.0/0\n")
	if c.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.PersistentKeepalive)
	}
	return b.String()
}

func validateKey(k string) error {
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return err
	}
	if len(raw) != 32 {
		return fmt.Errorf("expected 32-byte key, got %d bytes", len(raw))
	}
	return nil
}

func extractIPv4CIDR(raw string) (string, error) {
	parts := strings.Split(raw, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, ":") {
			// Skip IPv6 entries from dual-stack provider configs.
			continue
		}
		if !strings.Contains(p, "/") {
			ip := net.ParseIP(p).To4()
			if ip == nil {
				return "", fmt.Errorf("invalid IPv4 address %q", p)
			}
			return ip.String() + "/32", nil
		}
		ip, ipNet, err := net.ParseCIDR(p)
		if err != nil {
			return "", err
		}
		if ip.To4() == nil {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		return fmt.Sprintf("%s/%d", ip.To4().String(), ones), nil
	}
	return "", errors.New("no IPv4 address found")
}

func parseEndpoint(raw string) (host string, port int, isIPv4 bool, err error) {
	h, pStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, false, err
	}
	h = strings.TrimSpace(h)
	if h == "" {
		return "", 0, false, errors.New("empty host")
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, false, fmt.Errorf("invalid port %q", pStr)
	}
	if ip := net.ParseIP(h); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return "", 0, false, errors.New("IPv6 endpoint not supported (IPv4 only)")
		}
		return ip4.String(), p, true, nil
	}
	return h, p, false, nil
}
