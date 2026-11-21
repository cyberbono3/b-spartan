# Component tests

The `integration` target runs the 10 PCS commitment/state and 3 field-conversion tests.
Enable this crate's own `prover` feature:

```sh
cargo test -p b-spartan-tests --no-default-features --features prover --locked
cargo test -p b-spartan-tests --no-default-features --features prover --locked --doc
```

The target includes the canonical PCS commitment and field source files as private modules,
then loads test bodies from `tests/pcs/`. This preserves private state assertions without
public native accessors, a test bypass feature, or copied implementation files. These are
source-equivalent component tests. Their positive commitment controls do not call through an
approved cross-crate PCS API; runtime profile admission remains closed. The admission test also
calls the actual PCS dependency. The ownership doctest in `tests/pcs/ownership.md` checks that
dependency's public API; crate documentation includes it only with testing's own `prover` feature.
The test executable re-exports only the opaque scratch/state types to preserve the canonical
source's public-item lint behavior; the testing library exports no additional API.

Native test dependencies are optional, use the workspace's exact pins and become available only
with testing's `prover`. No application library depends on testing. Enabling another member's
prover feature does not enable this test target. Inspect isolated defaults with:

```sh
cargo test -p b-spartan-tests --no-default-features --locked
cargo tree -p b-spartan-tests --no-default-features -e features --locked
```

The default lane currently runs zero tests; it is feature-isolation evidence only. PCS geometry
and admission tests remain in PCS. Protocol integration, E2E, negative-proof and verifier-fixture
suites remain pending, as do arbitrary-point opening and B1–B3 technical acceptance.
