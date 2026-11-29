#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec env P2PCHAT_LAB_ROOT="$PWD/.p2pchat/social-lab-v2" "$PWD/start-terminal-lab.sh"
