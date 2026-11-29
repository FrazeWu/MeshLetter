#!/bin/sh
set -eu
cd "$(dirname "$0")"
ROOT=${P2PCHAT_LAB_ROOT:-"$PWD/.p2pchat/social-lab-v2"}
case "${1:-status}" in
  status) exec "$PWD/target/debug/p2pchat" terminal vault-info --data-dir "$ROOT/client";;
  register) exec "$PWD/target/debug/p2pchat" terminal register --data-dir "$ROOT/client";;
  protect) exec "$PWD/target/debug/p2pchat" terminal protect --data-dir "$ROOT/client";;
  cleanup) exec "$PWD/target/debug/p2pchat" terminal cleanup-keys --data-dir "$ROOT/client";;
  backup) test "$#" -eq 2 || { echo "Usage: $0 backup <new-output-path>" >&2; exit 2; }
    exec "$PWD/target/debug/p2pchat" terminal backup-vault --data-dir "$ROOT/client" --output "$2";;
  *) echo "Usage: $0 [status|register|protect|cleanup|backup PATH]" >&2; exit 2;;
esac
