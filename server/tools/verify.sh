#!/usr/bin/env bash
# Run from any directory. Fail on the first regression.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
[[ "$(uname -sm)" == "Linux x86_64" ]] || { echo "The reference is pinned to Linux amd64" >&2; exit 1; }
for tool in git cargo rustfmt node npm python3 protoc openssl sha256sum; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done

if [[ -z "${XRAY_REFERENCE:-}" ]]; then
    bash server/tools/reference.sh "$work/reference"
    export XRAY_REFERENCE="$work/reference/xray"
fi
export XRAY_REFERENCE="$(realpath "$XRAY_REFERENCE")"
export XRAY_LOCATION_ASSET="$(dirname "$XRAY_REFERENCE")"
(
    cd "$XRAY_LOCATION_ASSET"
    sha256sum --check - <<'SUM'
e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d  xray
283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4  geoip.dat
daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7  geosite.dat
SUM
)
[[ "$XRAY_REFERENCE" == "$XRAY_LOCATION_ASSET/xray" ]] || { echo "Use the pinned file named xray" >&2; exit 1; }
bash server/tests/sync-upstream.sh
mkdir "$work/sdk"
cp server/tools/sdk/package*.json "$work/sdk/"
npm ci --prefix "$work/sdk" --ignore-scripts --no-audit --no-fund
export NODE_PATH="$work/sdk/node_modules"

# Keep the client build and its lockfile in the gate. Compiling only with
# server-adapter could hide breakage in the default client.
cargo test --locked -p xray-config -p xray-proxy -p xray-routing -p xray-core-rs --lib
cargo fmt --manifest-path server/Cargo.toml -- --check
rustfmt --check --edition 2021 server/bridge.rs server/udp_bridge.rs server/build.rs
cargo clippy --locked --manifest-path server/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path server/Cargo.toml
cargo build --locked --manifest-path server/Cargo.toml --release
bin="${CARGO_TARGET_DIR:-server/target}/release/xray-rust-server"
"$bin" version
python3 server/tools/interop.py --binary "$bin" --sdk --stress 24
sha256sum "$bin"
