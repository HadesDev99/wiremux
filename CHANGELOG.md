# Changelog

All notable changes to `wiremux` are documented in this file.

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
