#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 0 ]]; then
    printf 'Usage: %s\n' "$0" >&2
    exit 2
fi
ci_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$ci_root"
mkdir -p target/ci
printf '+ cargo metadata --format-version 1 --all-features --locked\n'
cargo metadata --format-version 1 --all-features --locked > target/ci/metadata.json
jq -se -f scripts/ci/license-policy.jq target/ci/metadata.json
printf 'PASS: external dependencies remain subject to license policy\n'
