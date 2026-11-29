#!/bin/sh
set -eu
cd "$(dirname "$0")"
ROOT=${P2PCHAT_LAB_ROOT:-"$PWD/.p2pchat/social-lab-v2"}
exec python3 tools/friend_lab.py "${1:-serve}" --root "$ROOT" --bin "$PWD/target/debug/p2pchat" --duration "${P2PCHAT_LAB_DURATION:-14400}"
