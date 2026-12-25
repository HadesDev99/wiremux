#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <root@vps_ip> <ssh_key_path> [local_confs_dir]" >&2
  exit 2
fi

TARGET="$1"
SSH_KEY="$2"
CONFS_DIR="${3:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DIST_DIR="$SCRIPT_DIR/dist"
SSH_OPTS=(-i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)

REMOTE_ARCH="$(ssh "${SSH_OPTS[@]}" "$TARGET" 'uname -m')"
case "$REMOTE_ARCH" in
  x86_64|amd64)
    RUST_ARCH="x86_64"
    DOCKER_PLATFORM="linux/amd64"
    ;;
  aarch64|arm64)
    RUST_ARCH="aarch64"
    DOCKER_PLATFORM="linux/arm64"
    ;;
  *)
    echo "Unsupported remote architecture: $REMOTE_ARCH" >&2
    exit 1
    ;;
esac

BIN_PATH="$DIST_DIR/wiremux-linux-$RUST_ARCH"
mkdir -p "$DIST_DIR"

needs_build=0
if [ ! -f "$BIN_PATH" ] || [ "$SCRIPT_DIR/Cargo.toml" -nt "$BIN_PATH" ]; then
  needs_build=1
else
  for f in "$SCRIPT_DIR"/src/*.rs "$SCRIPT_DIR"/ui/*; do
    if [ -f "$f" ] && [ "$f" -nt "$BIN_PATH" ]; then
      needs_build=1
      break
    fi
  done
fi

if [ "$needs_build" -eq 1 ]; then
  echo "[1/4] Building single static Rust wiremux binary for linux/$RUST_ARCH..."
  HOST_OS="$(uname -s)"
  HOST_ARCH="$(uname -m)"
  if [ "$HOST_OS" = "Linux" ] && [ "$HOST_ARCH" = "$RUST_ARCH" ] && command -v cargo >/dev/null 2>&1; then
    (cd "$SCRIPT_DIR" && cargo build --release --locked)
    cp "$SCRIPT_DIR/target/release/wiremux" "$BIN_PATH"
  elif command -v docker >/dev/null 2>&1; then
    docker run --rm --platform "$DOCKER_PLATFORM" \
      -v "$SCRIPT_DIR:/src" \
      -v "wiremux-cargo-cache:/usr/local/cargo/registry" \
      -w /src \
      rust:1-alpine \
      sh -eu -c "
        apk add --no-cache musl-dev gcc >/dev/null
        RUSTFLAGS='-C target-feature=+crt-static' cargo build --release --locked --target ${RUST_ARCH}-unknown-linux-musl
        cp /src/target/${RUST_ARCH}-unknown-linux-musl/release/wiremux /src/dist/wiremux-linux-${RUST_ARCH}
      "
  else
    echo "Error: need Docker (or native Linux cargo on $RUST_ARCH) to build wiremux." >&2
    exit 1
  fi
  chmod 755 "$BIN_PATH"
else
  echo "[1/4] Reusing cached static wiremux ($BIN_PATH)."
fi

echo "[2/4] Uploading single static wiremux binary to $TARGET..."
scp -q "${SSH_OPTS[@]}" "$BIN_PATH" "$TARGET:/tmp/wiremux"
ssh "${SSH_OPTS[@]}" "$TARGET" 'chmod 755 /tmp/wiremux && /tmp/wiremux install && rm -f /tmp/wiremux'

if [ -n "$CONFS_DIR" ]; then
  if [ ! -d "$CONFS_DIR" ]; then
    echo "Error: confs directory not found: $CONFS_DIR" >&2
    exit 1
  fi
  echo "[3/4] Syncing .conf files from $CONFS_DIR..."
  TAR_EXTRA=()
  if [ "$(uname -s)" = "Darwin" ]; then
    TAR_EXTRA=(--no-mac-metadata --no-xattrs)
  fi
  (cd "$CONFS_DIR" && COPYFILE_DISABLE=1 tar "${TAR_EXTRA[@]}" -c ./*.conf) | ssh "${SSH_OPTS[@]}" "$TARGET" 'set -euo pipefail
    mkdir -p /etc/wiremux/confs && chmod 700 /etc/wiremux/confs
    STAGE=$(mktemp -d /etc/wiremux/.stage-XXXXXX)
    trap "rm -rf \"$STAGE\"" EXIT
    chmod 700 "$STAGE"
    tar -x -C "$STAGE"
    chmod 600 "$STAGE"/*.conf
    rm -f /etc/wiremux/confs/*.conf
    mv "$STAGE"/*.conf /etc/wiremux/confs/
    /usr/local/bin/wiremux up --ufw
    /usr/local/bin/wiremux status --probe
  '

  echo "[4/4] Downloading generated proxy lists to $SCRIPT_DIR..."
  scp -q "${SSH_OPTS[@]}" "$TARGET:/etc/wiremux/proxies_url.txt" "$SCRIPT_DIR/proxies_url.txt"
  scp -q "${SSH_OPTS[@]}" "$TARGET:/etc/wiremux/proxies_named.txt" "$SCRIPT_DIR/proxies_named.txt"
  scp -q "${SSH_OPTS[@]}" "$TARGET:/etc/wiremux/proxies_raw.txt" "$SCRIPT_DIR/proxies_raw.txt"
  chmod 600 "$SCRIPT_DIR/proxies_url.txt" "$SCRIPT_DIR/proxies_named.txt" "$SCRIPT_DIR/proxies_raw.txt"
  echo "Done. Exported lists saved to: $SCRIPT_DIR/proxies_{url,named,raw}.txt"
else
  echo "[3/4] Install complete (no confs dir supplied yet)."
  echo "Next: rerun with a folder of .conf files to bring up tunnels."
fi
