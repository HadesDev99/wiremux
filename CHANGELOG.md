# Changelog

All notable changes to `wiremux` are documented in this file.

## [2.1.3] (2027-01-02)

### Changed

* **Redesigned VPN country selector UI/UX**: Replaced the flat 24-chip list, preset row, and separate ISO input with a 2-tier toggle (`Global Auto` vs `Select Countries`), localized country names via native `Intl.DisplayNames` with cross-platform monospace ISO badges (no Windows emoji glitches), accent-insensitive cross-region search with Vietnamese and English aliases, compact auto-layout for small accounts such as Proton Free, scroll-position preservation on toggle, 1-click region select/deselect, and inline custom ISO addition for new accounts before login.
* **Modal i18n polish**: Kept VPN modal title, count label, and hint synchronized when switching languages while open, and sanitized synced `available_countries` entries to valid unique 2-letter ISO codes.

## [2.1.2] (2027-01-02)

### Added

* **Live per-account country sync (`available_countries`)**: Fetches and persists each account's actual eligible countries on login, Sync, and config generation (exact provider and exact Proton Free/Plus tier), dynamically filters country chips and region presets in the `+ Gen` modal, adds an expandable full country list for accounts with 24+ countries, and validates custom ISO codes against that account's available list.

## [2.1.1] (2027-01-02)

### Added

* **Worldwide VPN country selection (100+ countries)**: Adds `Global (All)` auto-spread (`"ALL"`) across every eligible Surfshark and Proton VPN country (prioritizing lowest load and score, including Proton Free tier regions), region presets for Asia, Europe, Americas, and Popular, 24 curated worldwide country chips (`US, CA, MX, BR, GB, DE, NL, FR, CH, SE, NO, PL, ES, IT, JP, SG, KR, HK, TW, VN, TH, IN, AU, AE`), and a free-form ISO-3166 alpha-2 code input so users can pick any country offered by their provider.

## [2.1.0] (2026-12-31)

### Added

* **Built-in Surfshark and Proton VPN account management**: Adds a dedicated VPN Accounts tab in the embedded Web UI and Desktop app with in-app Chrome, Chromium, Brave, or Microsoft Edge CDP login, persistent browser profiles (`0700`), batch WireGuard `.conf` generation by country, subscription expiry tracking with manual overrides, per-account proxy routing, background sync, and optional remote key revocation on delete.
* **Pure-Rust CDP driver and local proxy relay**: Ships an RFC 6455 WebSocket CDP client (`src/cdp.rs`), local authenticated HTTP/SOCKS5 proxy relay, and pure-Rust X25519/Ed25519 key derivation (`src/vpn.rs`) with zero external TLS or WebSocket crate dependencies.

## [2.0.3] (2026-12-27)

### Fixed

* **Windows UDP burst stability in userspace tunnels**: Enlarges OS UDP socket receive/send buffers (`SO_RCVBUF`/`SO_SNDBUF`) to 4 MiB via `socket2` (best-effort) in `UserspaceTunnel` so multi-stream uploads on Windows do not overflow the ~64 KiB default UDP buffer and trigger packet drops or TCP retransmit stalls.
* **Release workflow test gate**: Adds a cross-platform `verify` job (`ubuntu-latest`, `macos-latest`, `windows-latest`) running `cargo fmt`, `cargo clippy`, and `cargo test --locked` as a required gate before `publish` in `.github/workflows/release.yml`.

## [2.0.2] (2026-12-27)

### Fixed

* **Userspace TCP socket lifecycle & high-concurrency stability**: Guards `Write`/`Shutdown`/`DropStream` commands with monotonic `conn_id` checks to prevent `SocketHandle` ABA reuse races, retains closing handles until `smoltcp` completes teardown so `SocketSet` never leaks under churn, and widens userspace TCP buffers (`256 KiB` RX/TX) and per-tunnel socket capacity (`1024`) with concurrent upload and churn integration tests.
* **DNS resilience & WireGuard handshake recovery**: Extends DNS cache TTL to 300s with 30-minute stale-entry fallback on transient upstream DNS lookup failures, bounds per-tick UDP/command batching cleanly, and initiates a proactive WireGuard handshake on `update_timers` errors when `PersistentKeepalive` is configured.
* **Multi-file `.conf` upload & `wg syncconf` keepalive clearing**: Snapshots `FileList` before clearing file inputs in the Web UI and emits `PersistentKeepalive = 0` so `wg syncconf` properly disables keepalive on existing peers.

### Added

* **Shared `PrivateKey` across distinct WireGuard endpoints**: Permits configs sharing the same `PrivateKey` when connecting to distinct endpoints (for example Surfshark or Mullvad multi-server profiles).
* **Web UI upgrades**: Adopts a crisp light-minimal default theme with dark mode toggle, adds tunnel search, Probed Only filter, Clear All, Keepalive selector, Reload banner, and VI/EN language toggle.

## [2.0.1] (2026-12-25)

### Added

* **Bounded upload backpressure in userspace engine**: Enforces a per-stream 512 KiB in-flight TX ceiling (`Semaphore` + async waker) in `UserspaceStream` so large uploads over slow VPN links never cause unbounded memory growth.
* **In-tunnel UDP DNS resolution (`tunnel_dns true`)**: Adds a zero-dependency RFC 1035 IPv4 `A`-record resolver running over `smoltcp` UDP (`1.1.1.1:53` or `[Interface] DNS`) inside each userspace tunnel with automatic cold-tunnel retry and SSRF destination filtering.
* **Cross-platform embedded sidecar controls (`no_auth true`, `watch_stdin true`)**: Allows local sidecar integrations on macOS, Windows, and Linux to run unauthenticated loopback ports (while still requiring credentials whenever Web UI is enabled), hot-reload or restart single ports via `stdin` (`reload` / `restart <port>`), and exit cleanly on parent stdin EOF with zero orphan processes.

## [2.0.0] (2026-12-25)

### Added

* **Cross-platform userspace WireGuard engine (`boringtun` + `smoltcp`)**: Multiplexes hundreds of overlapping `10.2.0.2/32` WireGuard configs inside one single Rust process with zero OS TUN interfaces and zero root/Admin privileges on macOS, Windows, and Linux (including Docker, OpenVZ, and LXC VPSes without `wireguard.ko`).
* **Dual-mode Linux VPS orchestration (`--mode auto|kernel|userspace`)**: Automatically uses ultra-light Linux kernel WireGuard when `wireguard.ko` is available and seamlessly falls back to userspace mode on restricted container VPSes.
* **Cross-platform `wiremux run` command**: Runs any folder of `.conf` files directly on macOS, Windows, or Linux without root or systemd (`wiremux run --confs ./confs --web 127.0.0.1:18080`).
* **Embedded single-file Web UI dashboard & pure-Rust JSON API (`--web`)**: Compiled directly into the `wiremux` binary with zero Node/CDN dependencies. Supports drag-and-drop `.conf` import/removal, Start/Stop/Reload, live handshake and traffic counters, pure-Rust Exit IP probing, and 1-click HTTP/SOCKS5/Named/Raw proxy export across all 3 operating systems.
* **Native macOS & Windows Desktop app (`desktop/src-tauri`)**: Thin Tauri v2 wrapper linking the `wiremux` Rust library directly (zero sidecar binaries), rendering the exact same embedded Web UI with per-launch session token authentication, Menu Bar / System Tray background operation, and single-instance protection.
* **Cross-platform CI & Release workflows**: Automated formatting, Clippy, tests, and release builds for Linux (`x86_64`/`aarch64` static musl), macOS (`arm64`/`x86_64` CLI + `.dmg`), and Windows (`x86_64` CLI + NSIS installer) with `SHA256SUMS`.
* **Production documentation**: Added operational guide, Web UI API reference, troubleshooting, [CONTRIBUTING.md](CONTRIBUTING.md), [desktop/README.md](desktop/README.md), and [docs/RELEASE.md](docs/RELEASE.md).

## [1.0.0] (2026-12-25)

### Added

* **Single static Pure Rust binary (`wiremux`)**: Combines the WireGuard kernel orchestrator CLI (`install`, `up`, `status`, `down`, `uninstall`) and embedded async HTTP/SOCKS5 proxy engine (`wiremux serve`) into one ~1.1 MB musl binary with zero Python, `3proxy`, or glibc runtime dependencies.
* **Reboot-persistent `up` settings (`settings.env`)**: Flags such as `--start-port`, `--allow-ip`, `--keepalive`, `--socks5`, and `--public-host` are automatically persisted (`0600`) and restored across VPS reboots (`systemd`), with `--clear-allow-ip` and `--http` reset flags.
* **Instant kernel health & JSON monitoring (`wiremux status --json`)**: Reads `wg show all dump` and `/proc/<pid>/smaps_rollup` directly to report per-tunnel handshake age, `rx_bytes`, `tx_bytes`, RSS/Private_Dirty RAM, and optional `--probe` exit IPs in milliseconds.
* **Live dynamic `max_conns` on `SIGHUP`**: Atomic lock-free connection accounting updates `max_conns` immediately when scaling tunnels up or down without restarting the proxy daemon.
* **Open-source maintenance hygiene**: Added `SECURITY.md`, `CHANGELOG.md`, `cargo fmt --check`, and `cargo clippy --all-targets -- -D warnings` in GitHub Actions CI.
