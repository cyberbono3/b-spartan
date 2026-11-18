# P3 paste advisory remediation research

Date: 2026-11-18. Status: tested candidate, not an adopted dependency decision.
The application manifests, lockfile, policy and staged S1 snapshot remain unchanged.
No fork, upstream message, commit, push or PR was created.

## Recommendation

Use a minimal external P3 fork based on
`0d803737b681774186cd283b1fd2d8e493655c82` with only this workspace dependency change:

```toml
paste = { package = "pastey", version = "=0.2.3", default-features = false }
```

The exact proposed change is [p3-pastey.patch](p3-pastey.patch). Retaining the dependency
alias preserves P3's `pub use paste` and exported `$crate::paste::paste!` references.
This is an ENGINEERING CHOICE candidate. No arithmetic, field representation, interpolation,
transcript or protocol algorithm is changed by the source patch. Compiled macro behavior
still needs qualification; a manifest-only change is not proof of universal equivalence.

After an explicit dependency decision, all three direct P3 dependencies must move together
to the same reviewed immutable fork commit. The seven currently resolved P3 packages must
remain one coherent source family. No fork URL or revision is invented here. A local path
override is suitable for this experiment, not for reproducible delivery.

## Findings from primary sources

- [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) is an
  **INFO Unmaintained** advisory. It lists no patched `paste` versions and names `pastey`
  as a possible alternative. This record does not report a specific exploitable defect.
- [P3's pinned root manifest](https://github.com/Plonky3/Plonky3/blob/0d803737b681774186cd283b1fd2d8e493655c82/Cargo.toml)
  selects `paste 1.0.15`. [p3-field's manifest](https://github.com/Plonky3/Plonky3/blob/0d803737b681774186cd283b1fd2d8e493655c82/field/Cargo.toml)
  depends on it unconditionally; disabling defaults does not remove it.
- The local reverse dependency tree identifies `p3-field` as its sole immediate consumer.
  Source review found 16 macro invocation sites: twelve operator-assignment macros, three
  integer macros and one packed-interleave macro, plus the public re-export.
- A read-only GitHub API lookup found current P3 `main` at the same pinned revision.
  Its current root manifest still uses `paste`; upgrading to that HEAD supplies no fix.
- [pastey 0.2.3](https://github.com/AS1100K/pastey/blob/c377d07c9d1a418e9922af59dc932736752a95cc/Cargo.toml)
  is a procedural macro package, MIT OR Apache-2.0, with declared Rust 1.54 minimum.
  Its [migration instructions](https://github.com/AS1100K/pastey/blob/c377d07c9d1a418e9922af59dc932736752a95cc/README.md)
  explicitly support the alias above. This experiment used Rust 1.98.1; it did not test MSRV.
- Cargo's [patch semantics](https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html#using-patch-with-multiple-versions)
  use the actual package identity. Adding a root alias or a patch entry with
  `package = "pastey"` does not rewrite P3's transitive `paste` package requirement.
  The owning P3 dependency declaration must change.

## Replacement provenance and inspection

The published `pastey 0.2.3` archive SHA256 is
`2ee67f1008b1ba2321834326597b8e186293b049a023cdef258527550b9935b4`, matching the
[registry index](https://index.crates.io/pa/st/pastey). Its published VCS record and `v0.2.3`
tag identify `c377d07c9d1a418e9922af59dc932736752a95cc`. Independent research compared all
five published Rust source files with that Git revision byte-for-byte.

The normalized published manifest has no normal/build/development dependencies and disables
build scripts. Source inspection found no unsafe, filesystem, network or process calls.
Explicit `env!` token-pasting can read environment variables, as in original paste; this is
not a claim that procedural macros are sandboxed. Added modifiers/raw-identifier behavior
mean source inspection alone cannot establish complete compatibility. This was a focused
candidate inspection, not a security audit.

`paste-complete 1.0.15` is another available fork with source/build-script bytes identical
to `paste 1.0.15`; its publisher describes security maintenance only. `pastey` is preferred
because it is the advisory's named replacement and has active successor development.
The `paste-compat` directory inside pastey is an unpublished comparison-test package that
depends on both implementations; it is not a replacement crate named `paste`.

## Isolated execution evidence

An archive of the exact P3 pin was extracted under `target/paste-remediation/p3` and only
the dependency line above was changed. The existing four-member application was copied to
`target/paste-remediation/probe`; its three P3 dependency locations were redirected together
to that local copy. All application Rust files and fixtures are byte-identical to S1.
The copied lockfile retains all other registry versions and replaces only paste with pastey,
apart from the seven experimental P3 source-location changes. The actual project is unchanged.

| Check | Actual result |
| --- | --- |
| Core verifier tests through the real candidate P3 graph | Exit 0; 7 passed, 0 failed/ignored/filtered |
| `cargo deny`, all features, original unmodified `deny.toml` | Exit 0; advisories, bans, licenses and sources pass |
| Reverse dependency inspection | `pastey 0.2.3 -> p3-field`; original `paste` absent |
| Duplicate-version inspection | Exit 0; no duplicate versions reported |
| Source/fixture comparison | Application crate tree identical; P3 field source identical |

Executed commands from the repository root:

```sh
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$PWD/target" cargo test \
  --manifest-path target/paste-remediation/probe/Cargo.toml \
  -p b-spartan-core --no-default-features --locked
target/tooling/bin/cargo-deny \
  --manifest-path target/paste-remediation/probe/Cargo.toml \
  --all-features --locked --config deny.toml check
cargo tree --manifest-path target/paste-remediation/probe/Cargo.toml \
  --workspace --all-features --locked -i pastey
cargo tree --manifest-path target/paste-remediation/probe/Cargo.toml \
  --workspace --all-features --locked --duplicates
```

Toolchain: Rust 1.98.1, aarch64-apple-darwin, cargo-deny 0.21.0. RustSec database revision:
`472a4c9a785030434f15d7da84964d60fbe789ab`. Raw receipts are under [raw](raw/).
The policy run emits an unmatched allowed-Git-source warning because all P3 packages are
local experimental paths. The warning is disclosed: this run establishes removal of the
advisory and compatibility with the remaining dependency rules for the probe; it does not
qualify a future fork's remote provenance or satisfy the application's exact-pin validator.

An initial build ran out of disk space. After cleaning only generated `b-spartan-tests`
build artifacts, the locked rerun above passed. An initial deny invocation placed `--config`
after the subcommand and exited 2; the corrected invocation above exited 0. Neither failed
attempt is counted as positive evidence. The current full S1 suite, upstream P3 suites and
per-function measurements were not rerun against a publishable fork pin; that pin does not
exist yet. Seven field tests do not establish composed protocol or native PCS correctness.

## Adoption steps and governing constraint

1. Record an explicit dependency decision allowing the minimal P3 fork change. AGENTS.md
   requires retaining the current P3 revision until such a decision; research is not adoption.
2. Review/publish the one-line external change and record its real immutable revision.
   Creating an upstream message or third-party PR is a separate authorized action.
3. Update all three P3 entries together, the source allowlist, the validator's exact-pin
   constants/checks, the lockfile and source-evidence mappings. Retain the historical pin
   and results as history, not as evidence for the new source.
4. Test the relevant upstream field/macro paths and rerun the required S1 validation,
   feature-isolation, unchanged fixture comparison, measurements and independent reviews
   against that immutable source. Only then reassess G3/G5 and delivery readiness.

An advisory ignore, `unmaintained = "workspace"`, or `unmaintained = "none"` would change
policy instead of replacing this dependency. The repository currently prohibits weakening
checks to get green, so none was added. A newly named shim that merely hides the advisory
is also not the recommended remedy.

The S1 stage remains BLOCKED until adoption and validation complete. The experiment supplies
a concrete, passing replacement candidate rather than a waiver of the existing rules.
