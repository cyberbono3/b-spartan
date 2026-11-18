# S1-D12: adopt the minimal P3 pastey remediation

Date: 2026-11-18. Classification: **ENGINEERING CHOICE**.
Status: dependency decision adopted; refreshed validation and independent reviews passed.
Authorization: the user's explicit "apply fix" following the
[remediation research](research.md). This decision changes the P3 dependency identity;
it does not grant an advisory exception or approve a runtime profile.

## Immutable dependency identity

| Item | Selected value |
| --- | --- |
| Repository | `https://github.com/cyberbono3/Plonky3` |
| Commit | [`f09676cc247dca9ab257314ed89ae9284540a03f`](https://github.com/cyberbono3/Plonky3/commit/f09676cc247dca9ab257314ed89ae9284540a03f) |
| Exact upstream parent | `0d803737b681774186cd283b1fd2d8e493655c82` from `https://github.com/Plonky3/Plonky3` |
| Commit tree | `127329c23e0f55fe327dd32ef05343d9fb3b5a55` |
| Changed file | Root `Cargo.toml`: one deletion and one addition |
| Resulting root manifest SHA-256 | `c7e53185bf1266d13a90234c2df8249e74777429616e2486dec09e871d7d31d5` |
| Registry replacement | `pastey = 0.2.3`, used under the dependency name `paste` |
| Published archive SHA-256 | `2ee67f1008b1ba2321834326597b8e186293b049a023cdef258527550b9935b4` |
| Replacement VCS/tag commit | `c377d07c9d1a418e9922af59dc932736752a95cc` in `AS1100K/pastey` |

The fork commit is a direct child of the previous pin. Its entire source delta is:

```diff
-paste = "1.0.15"
+paste = { package = "pastey", version = "=0.2.3", default-features = false }
```

The alias preserves P3's existing `pub use paste` and `$crate::paste::paste!` names.
The replacement is the published package identified by the checksum above, with no local
shim or path override. All three direct P3 dependencies move to this one Git source and
revision; all seven currently resolved P3 packages must retain that source identity.
The root manifest, lockfile, dependency source allowlist and Rust validator must agree.
Any future P3 dependency must use this same source family until another explicit decision.

[RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) marks `paste`
unmaintained and names `pastey` as an alternative; it supplies no patched `paste` version.
This change removes the flagged package from the resolved graph. Advisory suppression,
unmaintained-policy relaxation and duplicate-P3 exceptions remain prohibited. Reverting
to the old dependency identity would restore the known blocker and require reassessment.

## Source and evidence continuity

No P3 Rust file, field algorithm, interpolation rule, transcript schedule or protocol
source changes in this fork commit. The six P3 source/manifest records originally inspected
for the S1 field contract have identical hashes at the adopted commit. The hashes were
read from the fetched immutable Git object, and the new identity is appended in
[sources.json](../b3-transcript-wire-evidence/sources.json). The original upstream source
records and historical execution receipts remain unchanged.

The current field fixture remains 13,125 bytes with 128 rows and SHA-256
`2e2d0896b5456e1b0ad79eeb944e03bebc465e5b4963d175854924eebea8716a`.
Its core-owned Rust generator remains SHA-256
`d84d19b74f424462f64dcf00da54b037e565b1522de4b84fb85714201962a483`.
Neither was regenerated for the dependency substitution. The
[`core-1/s1-fields-v1` contract](../b3-transcript-wire-evidence/contract-handoff.md)
and [representation evidence](../b3-transcript-wire-evidence/representations.md)
retain their field/byte scope. Unchanged source and fixture bytes do not establish universal
macro equivalence; compiled paths require fresh qualification.

The earlier local-path probe in [research.md](research.md) remains historical candidate
evidence. Its seven passing field tests and passing dependency-policy run do not qualify
the remote pin, other feature lanes or full S1 acceptance. Statements there that no fork
or adoption existed describe the research snapshot preceding this decision.

## Acceptance boundary

The authoritative outcomes for the adopted graph belong in the refreshed S1
[validation record](../core-1-implementation/validation.md),
[review record](../core-1-implementation/reviews.md) and
[stage record](../core-1-implementation/stages/S1.md). The adopted graph passed all 62
application checks, including the unchanged advisory policy; all 25 distinct application
tests passed. A focused upstream harness passed 41 tests, with its selected-suite scope
and filtered counts disclosed in the
[qualification record](../core-1-implementation/raw/paste-adoption/qualification.md).
All 112 measured functions remain below the CRAP cutoff, maximum 13.0672. Independent
implementation, staff and security reviews are APPROVED; final delivery remains a separate
gate. Previous successful runs and the old advisory
failure retain their original source identity.

S1-D12 does not adopt a native Ligerito extension or change the B1/B2/B3 technical
acceptance requirements. PCS and protocol remain scaffolds; no successful proof API,
runtime profile, protocol correctness, security bound or transcript compatibility follows
from this dependency change.
