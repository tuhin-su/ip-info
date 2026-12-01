#!/usr/bin/env bash
set -euo pipefail

cargo build --release
mkdir -p ~/.local/bin
install -m 755 target/release/ip-info ~/.local/bin/trace
