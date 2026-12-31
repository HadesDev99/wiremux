# wiremux

[![CI](https://github.com/HadesDev99/wiremux/actions/workflows/ci.yml/badge.svg)](https://github.com/HadesDev99/wiremux/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/HadesDev99/wiremux)](https://github.com/HadesDev99/wiremux/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.91+](https://img.shields.io/badge/rust-1.91%2B-orange.svg)](https://www.rust-lang.org/)

**WireGuard Multiplexer**: a single cross-platform Rust binary (`~1.0 MB` on macOS, `~1.6 MB` static musl on Linux) plus an optional native Tauri v2 Desktop app (`~3.7 MB`) that turns hundreds of overlapping WireGuard `.conf` files (even when every config shares the exact same `Address = 10.2.0.2/32`) into authenticated dual-protocol HTTP and SOCKS5 proxy ports.

Every port speaks **HTTP CONNECT, plain HTTP, and SOCKS5 simultaneously** with constant-time authentication, post-DNS SSRF filtering, and an **embedded single-file Web UI dashboard** compiled directly into the binary.

## Choose Your Mode

| Deployment Scenario | Command / Artifact | Engine | Privileges | OS Support |
| --- | --- | --- | --- | --- |
| **Linux VPS (KVM / Bare Metal)** | `wiremux up --ufw` (`--mode auto`) | Linux `wireguard.ko` + Rust `epoll` | `root` for setup, unprivileged `wiremux` daemon | Ubuntu, Debian, Alpine, Rocky, Arch (kernel >= 5.6) |
| **Restricted VPS (OpenVZ / LXC / Docker)** | `wiremux up --mode userspace` | In-process `boringtun` + `smoltcp` | Zero kernel modules, zero `wmux*` interfaces | Any Linux container or VPS |
| **Workstation CLI + Web UI** | `wiremux run --confs ./confs --web 127.0.0.1:18080` | In-process `boringtun` + `smoltcp` | Zero root/Admin, zero TUN adapters | macOS, Windows, Linux |
| **Native Desktop App** | WireMux Desktop (`.dmg` / Windows installer) | Thin Tauri v2 shell over `wiremux` library | Zero root/Admin, Menu Bar / System Tray | macOS 12+, Windows 10/11 |

## Measured Production Benchmarks

Measured live on a 2 vCPU / 2 GB RAM Ubuntu 24.04 VPS (Linux kernel `6.8`) and Apple Silicon macOS (native, no Docker, no root):

| Metric | Go `wireproxy` (1 proc/tunnel) | `wiremux` Linux Kernel Mode | `wiremux` Userspace Mode (`boringtun` + `smoltcp`) |
| --- | --- | --- | --- |
| Binary size & runtime deps | ~15 MB Go binary | **`1.6 MB` static musl** (0 Python, 0 glibc) | **`1.0 MB` macOS / `1.6 MB` Linux** (0 TUN, 0 root) |
| 100 tunnels RAM (`RSS` / `Private_Dirty`) | ~1,300 MiB | **`1.21 MiB` / `268 KB`** (3 threads) | **`5.23 MiB` / `4.00 MiB`** (3 threads) |
| 500 tunnels RAM (`RSS` / `Private_Dirty`) | ~6,400 MiB | **`1.65 MiB` / `720 KB`** (3 threads) | **`20.91 MiB` / `19.68 MiB`** (3 threads) |
| Native macOS 100 tunnels + Web UI | ~1,300 MiB | N/A (Linux only) | **`6.08 MiB` RSS** (0 new `utun` interfaces) |
| Scale `100` / `500` tunnels | Restarts processes | `0.39 s` / `1.34 s` (0 drops) | **`0.16 s` / `0.44 s`** (0 drops) |
| OpenVZ / LXC / macOS / Windows support | Yes | Requires `wireguard.ko` + root | **Yes (100% userspace, zero root)** |

## Architecture

```text
Client (HTTP CONNECT / HTTP / SOCKS5 + Basic or RFC 1929 Auth)
   |
   v
wiremux proxy engine (Rust + tokio, post-DNS SSRF guard, embedded Web UI)
   |
   +--> [Linux Kernel Mode] binds 100.96.x.y -> ip rule (pref 19999 O(1) bypass)
   |                        -> wmux<slot> (wireguard.ko) + grouped WIREMUX_SNAT + TCPMSS clamp
   |
   +--> [Userspace Mode]    isolated smoltcp TCP/IP stack -> boringtun WireGuard
                            -> host UDP socket (0 TUN devices, 0 root privileges)
   |
   v
Remote VPN Peer -> Public Exit IP
```

Key architectural guarantees:

* **Zero overlapping IP collisions**: 500 configs sharing `Address = 10.2.0.2/32` work side by side. Kernel mode assigns unique internal source IPs (`100.96.0.1` to `100.96.3.250`) with 1 grouped `WIREMUX_SNAT` rule; userspace mode gives each tunnel its own isolated in-memory `smoltcp` network stack.
* **Sticky port allocation**: `port_map.json` keys each slot by `SHA-256(PrivateKey)`. Removing or adding `.conf` files never shifts ports of existing active tunnels.
* **True zero-downtime `SIGHUP` hot reload**: scaling tunnels reconciles only added, changed, or removed listeners in memory while keeping untouched sockets and active connections alive.
* **One shared UI across Web and Desktop**: `ui/index.html` is compiled directly into `wiremux` (`include_str!`) with zero Node or CDN dependencies. Both `--web` and the Tauri v2 Desktop app serve the exact same interface.
* **Built-in Surfshark and Proton VPN account management**: In managed `run` and Desktop modes, sign in directly via your locally installed Chrome, Chromium, Brave, or Microsoft Edge browser to manage accounts, track subscription expiry, route logins through optional proxies, sync keys, and generate WireGuard `.conf` batches by country without extra TLS dependencies.

## Installation & Quick Start

Download prebuilt binaries and desktop installers from the GitHub Releases page, and verify checksums against `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### 1. macOS & Windows Desktop App

1. Download the macOS `.dmg` or Windows `-setup.exe` installer from Releases.
2. Launch **WireMux** (the app runs in the macOS Menu Bar or Windows System Tray when closed).
3. Drag and drop WireGuard `.conf` files into the dashboard, click **Start Tunnels**, and copy your HTTP, SOCKS5, Named, or Raw proxy list in one click.

> **Unsigned binary note**: Release binaries are currently unsigned. On macOS, right-click the app and choose **Open** (or allow it in **System Settings > Privacy & Security**). On Windows, click **More info > Run anyway** in SmartScreen if prompted.

### 2. macOS, Windows, or Linux CLI + Embedded Web UI (Zero Root)

```bash
# Start interactive Web UI dashboard (creates ./confs if missing, supports drag-and-drop import)
wiremux run --confs ./confs --web 127.0.0.1:18080

# Headless CLI mode exporting proxy lists to ./out
wiremux run --confs ./confs --start-port 10000 --listen-host 127.0.0.1 --export-dir ./out
```

When `--web` is enabled without `--web-token`, the dashboard is protected by HTTP Basic Auth using the generated or configured `--user` and `--pass`.

### 3. Linux VPS (1-Command Deploy from Workstation)

Requirements: any Linux VPS (Ubuntu, Debian, Alpine, Rocky, Arch) with SSH root access. Docker (or native Rust on matching Linux arch) compiles and caches the static musl binary once locally.

1. Place your WireGuard `.conf` files in a local folder (see [examples/sample-01.conf.example](examples/sample-01.conf.example)).
2. Open TCP ports `10000` to `10499` in your cloud provider firewall if enabled.
3. Deploy:

```bash
chmod +x deploy.sh
./deploy.sh root@203.0.113.10 ~/.ssh/id_ed25519 ./my-confs
```

`deploy.sh` installs `/usr/local/bin/wiremux`, syncs `.conf` files atomically (`0600`), brings up tunnels, probes exit IPs, and saves three local lists (`0600`):

* `proxies_url.txt`: `http://user:pass@host:port` (swap scheme to `socks5://` anytime; every port speaks both).
* `proxies_named.txt`: `name|http://user:pass@host:port`.
* `proxies_raw.txt`: `host:port:user:pass`.

### 4. Manual Linux VPS Setup (Prebuilt Static Binary)

```bash
chmod +x wiremux-linux-x86_64
sudo ./wiremux-linux-x86_64 install
sudo cp ./my-confs/*.conf /etc/wiremux/confs/
sudo chmod 600 /etc/wiremux/confs/*.conf

# Bring up tunnels (auto selects kernel WireGuard, or falls back to userspace if wireguard.ko is absent)
sudo wiremux up --ufw
```

## Production Operations Guide

### Accessing the VPS Web UI Safely

Keep the VPS Web UI bound to loopback (`127.0.0.1:18080`) so credentials never traverse plain HTTP over the public internet:

```bash
# On the VPS: enable loopback Web UI (persisted across reboots in /etc/wiremux/settings.env)
sudo wiremux up --web 127.0.0.1:18080

# From your workstation: open an encrypted SSH port forward
ssh -N -L 18080:127.0.0.1:18080 root@203.0.113.10
```

Then open `http://127.0.0.1:18080` in your local browser and sign in with the credentials from `/etc/wiremux/credentials.env`. If you want public HTTPS access, place Caddy or Nginx with TLS in front of `127.0.0.1:18080`.

### Scaling & Zero-Downtime Rotation

Add or remove `.conf` files in `/etc/wiremux/confs/` (or your local folder when using `deploy.sh`) and rerun `wiremux up`:

* Prefix filenames by VPN batch (`acc01_01.conf` to `acc01_10.conf`) so rotating an expired batch is one `rm` command.
* Rotate proxy passwords anytime with `sudo wiremux up --new-password`.
* Restrict client source IPs at the proxy layer with `sudo wiremux up --allow-ip 198.51.100.5,203.0.113.0/24` (clear later with `--clear-allow-ip`).

### Monitoring, Logs & Teardown

```bash
# Human-readable health, active mode, handshake count, and RSS memory
sudo wiremux status

# Structured JSON output for Prometheus/custom monitoring (add --probe for live exit IPs)
sudo wiremux status --json
sudo wiremux status --json --probe

# Live daemon logs
sudo journalctl -u wiremuxd -f

# Stop proxy daemon and cleanly remove all wmux* interfaces, policy rules, and iptables chains
sudo wiremux down

# Full uninstall (add --purge to also delete /etc/wiremux configs and credentials)
sudo wiremux uninstall
```

## CLI Reference

### Cross-Platform `run`

```text
wiremux run [options]
  --confs DIR            Folder containing WireGuard .conf files (defaults to ./confs with --web)
  --start-port PORT      Base listening TCP port (default: 10000)
  --listen-host IP       Local bind IPv4 address (default: 127.0.0.1)
  --public-host HOST     Host written into exported proxy URLs (default: listen-host)
  --user NAME            Proxy username (default: auto-generated)
  --pass SECRET          Proxy password (default: auto-generated)
  --allow-ip CIDR        Restrict client IPv4/CIDR (repeatable or comma-separated)
  --keepalive SECONDS    Override PersistentKeepalive (0 = on-demand, -1 = keep .conf)
  --socks5               Export socks5:// URLs instead of http://
  --export-dir DIR       Write proxies_{url,named,raw}.txt and port_map.json to DIR
  --web IP:PORT          Enable embedded Web UI dashboard (e.g. 127.0.0.1:18080)
  --web-token SECRET     Use bearer/query token auth for Web UI instead of Basic Auth
```

### Linux VPS `up` (Persisted in `/etc/wiremux/settings.env`)

```text
wiremux [--state-dir DIR] up [options]
  --mode auto|kernel|userspace  Select kernel WireGuard or zero-interface userspace mode
  --start-port PORT             Base listening TCP port (default: 10000)
  --listen-host IP              Listening bind IPv4 address (default: 0.0.0.0)
  --public-host HOST            Override public IPv4/hostname in exported proxy lists
  --web IP:PORT                 Enable embedded Web UI inside wiremux serve
  --no-web                      Disable persisted Web UI
  --socks5 / --http             Choose socks5:// or http:// prefix in exported URLs
  --new-password                Rotate proxy credentials
  --allow-ip CIDR               Restrict proxy and Web UI access to IPv4/CIDR
  --clear-allow-ip              Remove persisted --allow-ip restriction
  --keepalive SECONDS           Override PersistentKeepalive (0 = on-demand, -1 = keep .conf)
  --ufw                         Allow wiremux TCP port range in UFW
```

## Embedded Web UI API

All `/api/*` endpoints require either HTTP Basic Auth (`Authorization: Basic ...`) or `X-Wiremux-Token: <token>` when `--web-token` / Desktop mode is active. All `POST` endpoints additionally require `X-Wiremux-Action: 1`.

| Method & Path | Availability | Description |
| --- | --- | --- |
| `GET /` | All modes | Serves the embedded single-file Web UI dashboard |
| `GET /api/status` | All modes | Returns JSON state, mode, active connections, config filenames, and live tunnel telemetry |
| `POST /api/probe` | All modes | Probes exit IP via pure-Rust HTTP check (`{}` for all tunnels or `{"port":10000}` for one) |
| `POST /api/config` | Managed (`run` / Desktop) | Updates `confs_dir`, `start_port`, `listen_host`, `public_host`, `keepalive`, `user`, `pass` |
| `POST /api/start`, `/api/stop`, `/api/reload` | Managed (`run` / Desktop) | Starts, stops, or reloads userspace WireGuard tunnels |
| `POST /api/upload`, `/api/delete` | Managed (`run` / Desktop) | Validates and imports (`<= 64 KB`) or removes a `.conf` file by strict basename |
| `GET/POST/PATCH/DELETE /api/vpn/*` | Managed (`run` / Desktop) | Surfshark and Proton VPN account login, sync, batch `.conf` generation, metadata update, and deletion |

## Troubleshooting

* **Container VPS reports missing `wireguard.ko`**: `wiremux up` automatically falls back to `--mode userspace` (`boringtun` + `smoltcp`) with zero kernel interfaces. You can also set it explicitly with `wiremux up --mode userspace`.
* **External proxy connections time out on a VPS**: check both your cloud provider Web Firewall (e.g. Hetzner Cloud, AWS Security Group, Linode Firewall) and host UFW (`wiremux up --ufw`) to ensure TCP ports `10000` to `10499` are open, and outbound UDP is allowed to your VPN peer ports.
* **Cloudflare WARP endpoint times out in userspace**: prefer the concrete IPv4 endpoint from WARP registration (`162.159.192.x:2408` or `:4500`) rather than a dual-stack hostname if your ISP blocks or throttles specific UDP ports.
* **500+ tunnels file descriptor limits**: Linux systemd unit `wiremuxd.service` sets `LimitNOFILE=65535` automatically. On macOS/Linux interactive `wiremux run` with hundreds of tunnels, ensure `ulimit -n` is at least `8192`.

## Security & Privacy

* **Authentication & SSRF guard**: Constant-time credential checking (`407` HTTP / `RFC 1929` SOCKS5), CSPRNG secrets (`0600`), post-DNS blocking of private/loopback/CGNAT/metadata IPv4 ranges, and stripping of `Proxy-Authorization` headers on plain HTTP.
* **Privilege isolation**: Only Linux orchestration (`install`, `up`, `down`, `uninstall`) requires `root`. The `wiremux serve` daemon runs unprivileged (`User=wiremux`, `NoNewPrivileges=true`, `ProtectSystem=strict`), and its attached Web UI is strictly read-only.
* **IPv4-only routing**: Tunnels route `0.0.0.0/0` only to prevent accidental IPv6 traffic leaks.

See [SECURITY.md](SECURITY.md) for vulnerability disclosure and full security guarantees.

## Building from Source & Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [desktop/README.md](desktop/README.md), and [docs/RELEASE.md](docs/RELEASE.md) for development, desktop packaging, and release procedures.

```bash
# Core CLI + Web UI (MSRV Rust 1.91+)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## License

MIT. See [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).
