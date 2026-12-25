# Contributing to wiremux

Thank you for contributing to `wiremux`. Keep changes focused, minimal, well-tested, and free of unnecessary dependencies.

## Repository Layout

```text
src/
  lib.rs         Public library surface shared by CLI and Desktop app
  main.rs        Cross-platform CLI entrypoint (`run`, `serve`, Linux systemd subcommands)
  config.rs      WireGuard .conf parser, SHA-256 sticky slot allocator, config builders
  proxy.rs       Async dual-protocol HTTP/SOCKS5 proxy engine, SSRF filter, SIGHUP reloader
  userspace.rs   In-process boringtun + smoltcp WireGuard tunnel actor (zero TUN, zero root)
  web.rs         Zero-dependency HTTP/1.1 embedded Web UI and JSON control/telemetry API
  kernel.rs      Linux kernel WireGuard, policy routing, grouped iptables, and systemd manager
ui/
  index.html     Single-file embedded Web UI dashboard (shared by Web and Desktop)
desktop/
  src-tauri/     Thin Tauri v2 Desktop shell for macOS and Windows (links `wiremux` crate directly)
deploy.sh        One-command Docker static musl build + SSH deploy helper for Linux VPSes
examples/        Sanitized sample WireGuard configuration
.github/         CI matrix (Linux, macOS, Windows), Release workflow, Dependabot
```

## Prerequisites

* **Core CLI + Web UI**: Rust `1.91+` (`rustup component add rustfmt clippy`).
* **Desktop App (optional)**: Node.js (`npx --yes @tauri-apps/cli@2`) or Tauri CLI v2 (`cargo install tauri-cli --version "^2" --locked`) on macOS or Windows.
* **Linux static cross-compile from macOS (optional)**: Docker Desktop.

## Local Verification Checklist

Run these checks before opening a pull request:

```bash
# Core crate
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
bash -n deploy.sh

# Desktop crate (macOS / Windows)
cd desktop/src-tauri
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
```

## Design Principles

* **100% Pure Rust**: Do not introduce Python, Node build steps, or external proxy sidecar binaries.
* **Minimal dependency surface**: Keep root `Cargo.toml` lean so static musl binaries stay small and compile quickly.
* **Security boundaries first**: Preserve constant-time auth checks, post-DNS SSRF validation, `0600` secret file permissions, CSRF guards (`X-Wiremux-Action: 1`), and unprivileged `wiremuxd.service` isolation.
* **Single shared UI**: Update `ui/index.html` once so both `--web` and the Tauri Desktop app stay in sync.
