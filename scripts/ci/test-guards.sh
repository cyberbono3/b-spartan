#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 0 ]]; then
    printf 'Usage: %s\n' "$0" >&2
    exit 2
fi
ci_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$ci_root"
mkdir -p target/ci/guard-tests
ci_test_dir=$(mktemp -d "$ci_root/target/ci/guard-tests/run.XXXXXX")
ci_controls=0

expect_rejection() {
    local expected_status=$1
    local expected_message=$2
    shift 2
    local actual_status=0
    "$@" > "$ci_test_dir/rejection.stdout" 2> "$ci_test_dir/rejection.stderr" || actual_status=$?
    if [[ $actual_status -eq 0 ]] ||
        [[ $expected_status != nonzero && $actual_status -ne $expected_status ]]; then
        cat "$ci_test_dir/rejection.stdout" "$ci_test_dir/rejection.stderr" >&2
        printf 'Expected exit %s, received %s\n' "$expected_status" "$actual_status" >&2
        return 1
    fi
    if ! grep -Fq -- "$expected_message" "$ci_test_dir/rejection.stderr"; then
        cat "$ci_test_dir/rejection.stderr" >&2
        printf 'Missing rejection category: %s\n' "$expected_message" >&2
        return 1
    fi
    ci_controls=$((ci_controls + 1))
    printf 'PASS: rejected %s (exit %s)\n' "$expected_message" "$actual_status"
}

for package in b-spartan-pcs b-spartan b-spartan-tests; do
    bash scripts/ci/check-feature-isolation.sh "$package" > "$ci_test_dir/$package.log"
    ci_controls=$((ci_controls + 1))
    printf 'PASS: actual verifier graph for %s\n' "$package"
    cargo tree -p "$package" --no-default-features --features prover --locked --color never \
        -e normal,build,dev --prefix none --format '{p}|{f}' > "$ci_test_dir/$package-prover.txt"
    expect_rejection 5 'prover feature enabled:' jq -Rse --arg package "$package" \
        --arg root "$ci_root" -f scripts/ci/feature-isolation.jq "$ci_test_dir/$package-prover.txt"
done

ci_graph=target/ci/features/b-spartan-tests.txt
for package in b-spartan b-spartan-pcs b-spartan-tests ligerito; do
    awk -F '|' -v package="$package" '
        $1 ~ "^" package " " { print $1 "|prover"; next }
        { print }
    ' "$ci_graph" > "$ci_test_dir/one-prover.txt"
    expect_rejection 5 "prover feature enabled: $package" jq -Rse --arg package b-spartan-tests \
        --arg root "$ci_root" -f scripts/ci/feature-isolation.jq "$ci_test_dir/one-prover.txt"
done

: > "$ci_test_dir/empty.txt"
expect_rejection 5 'empty feature graph' jq -Rse --arg package b-spartan-tests \
    --arg root "$ci_root" -f scripts/ci/feature-isolation.jq "$ci_test_dir/empty.txt"
head -n 1 "$ci_graph" > "$ci_test_dir/truncated.txt"
expect_rejection 5 'missing required feature graph package' jq -Rse --arg package b-spartan-tests \
    --arg root "$ci_root" -f scripts/ci/feature-isolation.jq "$ci_test_dir/truncated.txt"
cp "$ci_graph" "$ci_test_dir/malformed.txt"
printf 'not a package\n' >> "$ci_test_dir/malformed.txt"
expect_rejection 5 'malformed feature graph:' jq -Rse --arg package b-spartan-tests \
    --arg root "$ci_root" -f scripts/ci/feature-isolation.jq "$ci_test_dir/malformed.txt"
expect_rejection 5 'wrong feature graph root' jq -Rse --arg package b-spartan-pcs \
    --arg root "$ci_root" -f scripts/ci/feature-isolation.jq "$ci_graph"
sed 's/ligerito v0\.8\.0/ligerito v0.9.0/' "$ci_graph" > "$ci_test_dir/wrong-identity.txt"
expect_rejection 5 'unexpected feature graph package identity' jq -Rse --arg package b-spartan-tests \
    --arg root "$ci_root" -f scripts/ci/feature-isolation.jq "$ci_test_dir/wrong-identity.txt"
awk -F '|' '/^ligerito / { print $1 "|prover-extra,std,serde"; next } { print }' \
    "$ci_graph" > "$ci_test_dir/exact-tokens.txt"
printf 'unrelated v1.0.0|prover\n' >> "$ci_test_dir/exact-tokens.txt"
jq -Rse --arg package b-spartan-tests --arg root "$ci_root" \
    -f scripts/ci/feature-isolation.jq "$ci_test_dir/exact-tokens.txt"
ci_controls=$((ci_controls + 1))
printf 'PASS: unrelated prover and nonmatching feature names remain permitted\n'

mkdir -p "$ci_test_dir/bin"
cat > "$ci_test_dir/bin/cargo" <<'CONTROL'
#!/usr/bin/env bash
printf 'deliberate Cargo failure\n' >&2
exit 71
CONTROL
chmod +x "$ci_test_dir/bin/cargo"
expect_rejection 71 'deliberate Cargo failure' env PATH="$ci_test_dir/bin:$PATH" \
    bash scripts/ci/check-feature-isolation.sh b-spartan-tests

bash scripts/ci/check-license-policy.sh
ci_controls=$((ci_controls + 1))
cat > "$ci_test_dir/license.json" <<'CONTROL'
{"version":1,"workspace_members":["workspace"],"packages":[{"id":"workspace","publish":[]},{"id":"dependency","publish":null}]}
CONTROL
jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/license.json"
ci_controls=$((ci_controls + 1))
printf 'PASS: private workspace and public dependency\n'
jq '.packages[1].publish = []' "$ci_test_dir/license.json" > "$ci_test_dir/private-external.json"
expect_rejection 5 'external private package: dependency' \
    jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/private-external.json"
jq 'del(.packages[1].publish)' "$ci_test_dir/license.json" > "$ci_test_dir/missing-publish.json"
expect_rejection 5 'invalid license metadata: package identity or publication field' \
    jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/missing-publish.json"
jq '.workspace_members += ["missing"]' "$ci_test_dir/license.json" > "$ci_test_dir/missing-member.json"
expect_rejection 5 'invalid license metadata: inconsistent package inventory' \
    jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/missing-member.json"
printf '{}\n' > "$ci_test_dir/missing-fields.json"
expect_rejection 5 'invalid license metadata: required fields' \
    jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/missing-fields.json"
expect_rejection 5 'invalid license metadata: expected one document' \
    jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/empty.txt"
cat "$ci_test_dir/license.json" "$ci_test_dir/license.json" > "$ci_test_dir/multiple.json"
expect_rejection 5 'invalid license metadata: expected one document' \
    jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/multiple.json"
printf '{\n' > "$ci_test_dir/broken.json"
expect_rejection nonzero 'parse error:' jq -se -f scripts/ci/license-policy.jq "$ci_test_dir/broken.json"
expect_rejection 71 'deliberate Cargo failure' env PATH="$ci_test_dir/bin:$PATH" \
    bash scripts/ci/check-license-policy.sh
bash scripts/ci/check-license-policy.sh
ci_controls=$((ci_controls + 1))

printf 'PASS: %s CI guard controls\n' "$ci_controls"
