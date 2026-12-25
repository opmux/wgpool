# wgpool

Lightweight multi-port SOCKS5 proxy pool for OpenWrt (and Linux), backed by **kernel WireGuard** and isolated **Linux network namespaces**. Zero external Go dependencies.

Each directory under `/etc/wgpool/<port>/` containing `*.conf` files becomes a live SOCKS5 proxy port on restart.

## Features
- **Zero-leak kill switch:** Each tunnel runs in its own `netns` containing only `lo` and its WireGuard interface (IPv4 only, IPv6 disabled, in-tunnel DNS). If all configs fail, connections are rejected—never leaked.
- **No IP collisions:** Overlapping `Address =` values (e.g., `10.2.0.2/32`) across hundreds of configs never collide.
- **Direct-to-WAN guard:** Forces a configurable `FwMark` on outer WireGuard UDP sockets and verifies egress goes via `--wan-dev` before bringing up any tunnel (prevents accidental double-VPN).
- **Sticky failover or round-robin:** Pins each port to one healthy exit IP (`--mode sticky`, default) with automatic failover, escalating cooldowns (`2m → 10m → 30m`), and on-demand rotation.
- **Low RAM footprint:** Lazy namespace creation + automatic cleanup of unpinned idle tunnels (`--idle-timeout`).
- **Safe `.conf` parsing:** Strips `wg-quick` directives and never executes `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks.

## Requirements
- Linux / OpenWrt with `ip-full` (`ip netns`), `wireguard-tools` (`wg`), `wireguard` kernel module, and `CONFIG_NET_NS`.
- A policy-routing rule sending `--fwmark` (default `0x20000`) directly out `--wan-dev` (default `eth1`).
- Go 1.22+ on your build machine (zero module downloads).

## Build
```sh
# Example: OpenWrt x86/generic (i386_pentium4). Swap GOARCH for amd64, arm64, or arm.
GOOS=linux GOARCH=386 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o wgpool ./cmd/wgpool
```

## Deploy on OpenWrt
1. Copy the binary and init script (edit flags in `/etc/init.d/wgpool` to match your router's bind IP, `fwmark`, and WAN interface):
   ```sh
   scp wgpool root@<router>:/usr/bin/wgpool
   scp openwrt/wgpool.init root@<router>:/etc/init.d/wgpool
   ssh root@<router> 'chmod 755 /usr/bin/wgpool /etc/init.d/wgpool && mkdir -p /etc/wgpool'
   ```
2. Add WireGuard configs in port-named directories:
   ```text
   /etc/wgpool/2080/*.conf
   /etc/wgpool/2081/*.conf
   ```
3. Allow TCP to your proxy ports **on your LAN/guest firewall zone only** (never on `wan`). Example for `fw4` zone `guest`:
   ```sh
   uci add firewall rule
   uci set firewall.@rule[-1].name='Allow-WGPool-Guest'
   uci set firewall.@rule[-1].src='guest'
   uci set firewall.@rule[-1].proto='tcp'
   uci set firewall.@rule[-1].dest_port='2080-2083'
   uci set firewall.@rule[-1].target='ACCEPT'
   uci commit firewall && /etc/init.d/firewall reload
   ```
4. Validate and start:
   ```sh
   wgpool check
   /etc/init.d/wgpool enable
   /etc/init.d/wgpool start
   ```

## CLI Usage
```sh
wgpool status              # Overview of all ports and pinned configs
wgpool pool <port>         # Per-.conf state, cooldowns, counters, last error
wgpool rotate <port>       # Switch sticky pin to the next healthy config
wgpool reset [port]        # Clear cooldowns (one port or all)
wgpool check [port]        # Validate configs on disk before restarting
```
Add a new `/etc/wgpool/<port>/*.conf` directory, update your firewall rule, and run `/etc/init.d/wgpool restart` to bring up the new port.

## Key Flags (`wgpool serve`)
| Flag | Default | Description |
|---|---|---|
| `--dir` | `/etc/wgpool` | Base directory containing `<port>/*.conf` |
| `--bind` | `192.168.2.1` | Specific IPv4 bind address (refuses `0.0.0.0`) |
| `--mode` | `sticky` | `sticky` (failover) or `round-robin` |
| `--dns` | `9.9.9.9:53` | In-tunnel IPv4 DNS server |
| `--fwmark` | `0x20000` | Outer WireGuard `fwmark` for direct-WAN routing |
| `--wan-dev` | `eth1` | Expected direct-WAN egress interface |
| `--dial-timeout` | `8s` | Per-tunnel TCP dial timeout |
| `--dns-timeout` | `6s` | Per-tunnel DNS timeout (retries UDP every `1.5s`) |
| `--cooldown` | `2m` | Base cooldown after failure (`2m → 10m → 30m`) |
| `--max-retries` | `8` | Max failover attempts per connection |
| `--idle-timeout` | `5m` | Tear down unpinned idle tunnels (`0` = disable) |

## Limitations
- SOCKS5 **TCP `CONNECT` only**, **IPv4 only**, **no authentication** (intended for trusted local/LAN binds).
- Single `[Peer]` section per `.conf` file.
