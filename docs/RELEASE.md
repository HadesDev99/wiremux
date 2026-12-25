# Release Checklist

Use this checklist before tagging and publishing a new `wiremux` release.

## 1. Bump Versions Consistently

Update the version number in all three manifests and document changes in [CHANGELOG.md](../CHANGELOG.md):

1. `Cargo.toml` (`[package].version`)
2. `desktop/src-tauri/Cargo.toml` (`[package].version`)
3. `desktop/src-tauri/tauri.conf.json` (`version`)
4. `CHANGELOG.md` (add dated release section)

Refresh lockfiles if needed:

```bash
cargo update --workspace
(cd desktop/src-tauri && cargo update --workspace)
```

## 2. Run Pre-Release Quality & Hygiene Checks

```bash
# Formatting, lints, unit/integration tests, and locked release builds
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
bash -n deploy.sh

# Desktop crate verification (on macOS or Windows)
(cd desktop/src-tauri && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo build --release --locked)
```

Verify repository hygiene:

* `git status` shows no stray `.conf`, `credentials.env`, `settings.env`, or `proxies_*.txt` files.
* No private server IP addresses, SSH keys, or personal paths exist anywhere in tracked files.

## 3. Tag and Publish via GitHub Actions

Push `main` and create an annotated semver tag matching `v*`:

```bash
git tag -a v2.0.0 -m "wiremux v2.0.0"
git push origin main --tags
```

GitHub Actions (`.github/workflows/release.yml`) automatically builds and attaches:

* `wiremux-linux-x86_64` (static musl)
* `wiremux-linux-aarch64` (static musl)
* `wiremux-macos-arm64`
* `wiremux-macos-x86_64`
* `wiremux-windows-x86_64.exe`
* macOS Desktop `.dmg` installer
* Windows Desktop NSIS `-setup.exe` installer
* `SHA256SUMS` covering every release artifact

## 4. Post-Release Smoke Verification

1. Confirm all `build-cli`, `build-desktop`, and `publish` jobs succeeded on GitHub Actions.
2. Download one Linux binary and `SHA256SUMS`, verify `sha256sum -c SHA256SUMS --ignore-missing`, and confirm `./wiremux-linux-x86_64 --version` prints the exact tagged version.
