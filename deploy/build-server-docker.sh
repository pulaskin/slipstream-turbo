#!/usr/bin/env bash
set -euo pipefail

# Build Linux x86_64 release binary of slipstream-server inside Docker.
# Usage: ./deploy/build-server-docker.sh

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
rm -rf "$ROOT/.picoquic-build"

docker run --rm --network=host -v "$ROOT":/src -w /src rust:bookworm bash -c '
  set -e
  apt-get update -qq && apt-get install -y -qq cmake pkg-config libssl-dev git build-essential >/dev/null
  cargo build --release -p slipstream-server
  mkdir -p /src/dist
  cp target/release/slipstream-server /src/dist/slipstream-server-linux-amd64
  ls -lh /src/dist/slipstream-server-linux-amd64
'
