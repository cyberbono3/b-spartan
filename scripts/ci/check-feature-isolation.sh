#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: %s {b-spartan-pcs|b-spartan|b-spartan-tests}\n' "$0" >&2
    exit 2
fi
case "$1" in
    b-spartan-pcs|b-spartan|b-spartan-tests) ;;
    *) printf 'Unsupported isolation package: %s\n' "$1" >&2; exit 2 ;;
esac
ci_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$ci_root"
mkdir -p target/ci/features
printf '+ cargo tree -p %s --no-default-features -e features --locked\n' "$1"
cargo tree -p "$1" --no-default-features -e features --locked --color never
printf '+ cargo tree -p %s --no-default-features --locked -e normal,build,dev --prefix none --format {p}|{f}\n' "$1"
cargo tree -p "$1" --no-default-features --locked --color never \
    -e normal,build,dev --prefix none --format '{p}|{f}' > "target/ci/features/$1.txt"
jq -Rse --arg package "$1" --arg root "$ci_root" \
    -f scripts/ci/feature-isolation.jq "target/ci/features/$1.txt"
printf 'PASS: verifier feature isolation for %s\n' "$1"
