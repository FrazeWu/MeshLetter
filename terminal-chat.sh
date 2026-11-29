#!/bin/sh
set -eu
cd "$(dirname "$0")"
ROOT=${P2PCHAT_LAB_ROOT:-"$PWD/.p2pchat/terminal-lab-v1"}
exec "$PWD/target/debug/p2pchat" terminal chat --data-dir "$ROOT/client" --config "$ROOT/chat.json" "$@"
