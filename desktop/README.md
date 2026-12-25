# WireMux Desktop (macOS & Windows)

Thin native Tauri v2 desktop wrapper around the `wiremux` Rust library and its embedded Web UI dashboard (`ui/index.html`).

## Architecture

* **Zero sidecar binaries**: links `wiremux` directly as a Rust crate (`wiremux = { path = "../.." }`). No external `wireproxy`, Python, or Node runtime is bundled.
* **Single shared UI**: binds the embedded WireMux Web UI on `127.0.0.1:<ephemeral>` protected by a per-launch CSPRNG session token (`getrandom`) and opens the native system WebView directly to it.
* **Background tray operation**: closing the window hides WireMux to the macOS Menu Bar or Windows System Tray while keeping all active userspace WireGuard tunnels running. Choosing **Quit WireMux** cleanly tears down every tunnel before exiting.
* **Persistent local config**: stores user settings (`desktop.env`, mode `0600` on Unix) and imported `.conf` files in the standard OS application data directory (`~/Library/Application Support/dev.wiremux.desktop/` on macOS, `%APPDATA%\dev.wiremux.desktop\` on Windows).

## Prerequisites

* Rust toolchain (`1.91+`)
* Tauri CLI v2 (`cargo install tauri-cli --version "^2" --locked`)
* macOS: Xcode Command Line Tools (`xcode-select --install`)
* Windows: Visual Studio Build Tools (C++ workload) + WebView2 Runtime (preinstalled on Windows 10/11)

## Local Development & Packaging

```bash
cd desktop/src-tauri

# Formatting and Clippy lints
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Build standalone release executable (~3.7 MB on macOS)
cargo build --release --locked

# Build distributable installer (.dmg on macOS, NSIS -setup.exe on Windows)
npx --yes @tauri-apps/cli@2 build --bundles dmg -- --locked    # macOS
npx --yes @tauri-apps/cli@2 build --bundles nsis -- --locked   # Windows
```

## Signing Notice

Automated GitHub Releases currently produce unsigned binaries. On macOS, right-click the app and select **Open** on first launch; on Windows, select **More info > Run anyway** in SmartScreen if prompted.
