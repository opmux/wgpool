package ctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"wgpool/internal/pool"
)

// Request is sent from CLI client to daemon over the root-only Unix socket.
type Request struct {
	Action string `json:"action"` // status, pool, reset, rotate
	Port   int    `json:"port,omitempty"`
}

// Response is returned from daemon to CLI client.
type Response struct {
	OK      bool                `json:"ok"`
	Error   string              `json:"error,omitempty"`
	Message string              `json:"message,omitempty"`
	Pools   []pool.PoolSnapshot `json:"pools,omitempty"`
}

// Serve listens on sockPath (chmod 0600) and dispatches control requests.
func Serve(sockPath string, getPools func() []*pool.Pool) (net.Listener, error) {
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			go handleConn(c, getPools)
		}
	}()
	return ln, nil
}

func handleConn(c net.Conn, getPools func() []*pool.Pool) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	var req Request
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		_ = json.NewEncoder(c).Encode(Response{OK: false, Error: err.Error()})
		return
	}

	pools := getPools()
	switch req.Action {
	case "status":
		snaps := make([]pool.PoolSnapshot, 0, len(pools))
		for _, p := range pools {
			snaps = append(snaps, p.Snapshot(false))
		}
		_ = json.NewEncoder(c).Encode(Response{OK: true, Pools: snaps})

	case "pool":
		for _, p := range pools {
			if p.Port == req.Port {
				_ = json.NewEncoder(c).Encode(Response{OK: true, Pools: []pool.PoolSnapshot{p.Snapshot(true)}})
				return
			}
		}
		_ = json.NewEncoder(c).Encode(Response{OK: false, Error: fmt.Sprintf("port %d not found", req.Port)})

	case "rotate":
		for _, p := range pools {
			if p.Port == req.Port {
				name, err := p.Rotate()
				if err != nil {
					_ = json.NewEncoder(c).Encode(Response{OK: false, Error: err.Error()})
					return
				}
				_ = json.NewEncoder(c).Encode(Response{OK: true, Message: fmt.Sprintf("port %d rotated to %s", p.Port, name)})
				return
			}
		}
		_ = json.NewEncoder(c).Encode(Response{OK: false, Error: fmt.Sprintf("port %d not found", req.Port)})

	case "reset":
		found := false
		for _, p := range pools {
			if req.Port == 0 || p.Port == req.Port {
				p.ResetCooldowns()
				found = true
			}
		}
		if req.Port != 0 && !found {
			_ = json.NewEncoder(c).Encode(Response{OK: false, Error: fmt.Sprintf("port %d not found", req.Port)})
			return
		}
		_ = json.NewEncoder(c).Encode(Response{OK: true})

	default:
		_ = json.NewEncoder(c).Encode(Response{OK: false, Error: "unknown action"})
	}
}

// Call sends one control request to the running daemon.
func Call(sockPath string, req Request) (*Response, error) {
	c, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("cannot connect to %s (is wgpool serve running? start it with: wgpool serve --wan-dev <iface>): %w", sockPath, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
