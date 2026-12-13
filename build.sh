#!/usr/bin/env bash
# Build the Peckboard public API plugin as a WebAssembly component and
# pack it with manifest.json.
#
# Output: dist/api.wasm (install it from the Plugins screen or the
# plugin registry).
# Needs the wasm32-wasip2 target and `peck-plugin` (cargo install --git
# https://github.com/PeckBoard/peckboard --tag <SDK tag> peckboard-plugin-tool),
# or PECK_PLUGIN pointing at it.
set -euo pipefail

cd "$(dirname "$0")"

rustup target add wasm32-wasip2 >/dev/null 2>&1 || true

cargo build --target wasm32-wasip2 --release

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
WASM="$TARGET_DIR/wasm32-wasip2/release/peckboard_api_plugin.wasm"
PECK_PLUGIN="${PECK_PLUGIN:-peck-plugin}"
mkdir -p dist
"$PECK_PLUGIN" pack "$WASM" manifest.json -o dist/api.wasm
"$PECK_PLUGIN" check --repo . dist/api.wasm
ls -lh dist/api.wasm
