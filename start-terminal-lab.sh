#!/bin/sh
set -eu
cd "$(dirname "$0")"
ROOT=${P2PCHAT_LAB_ROOT:-"$PWD/.p2pchat/terminal-lab-v1"}
exec python3 tools/terminal_lab.py serve --root "$ROOT/nodes" --bin "$PWD/target/debug/p2pchat" --duration "${P2PCHAT_LAB_DURATION:-14400}"
