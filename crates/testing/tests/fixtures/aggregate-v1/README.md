# Aggregate component fixtures v1

These fixtures are checked-in component controls. B1 technical acceptance remains open.

These ten immutable inputs exercise the actual public
`b_spartan::component::verify_envelope_bytes` API with
`EnvelopeVersion::Pr5ComponentV1` and
`PcsProfile::LigeritoNativeGf128ExtensionV2`. They are non-zero-knowledge research
component fixtures: proof bytes can expose witness-dependent data. They provide no
runtime-profile approval, composed-protocol acceptance, production, audit,
knowledge-soundness, end-to-end 100-bit or quantum-security claim.

## Provenance

The new inputs were generated through the real commitment, Spartan, ring-switch and
native PCS drivers at first-party revision G
`4c45afb342c61ddd446ec911e5acc6254187b6ab`, tree
`87b0a9d5972a7b10f297ccc4c2aaec9d9e05577b`.
The reviewed capture-source bundle SHA256 is
`6f92a7e7fd90ac08ada6128e3d63b9813f93d0c8402921568f16b5f2842ce717`;
the root `Cargo.lock` SHA256 is
`85feddb03916d412a9b89f095a88b45c4f1eb74426f0f5ed2f5ad01e94cb6d26`.
These are exact local Git/source identities, not claims of online availability.
Capture used protocol's `prover` feature and the release profile. The ordinary
consumers use the actual library dependencies without proving features.

The capture completed all ten cases, producing 1,752,308 proof bytes. Preinstallation
checks passed independent root/claim validation for all ten cases with four helper
controls and all 74 verifier calls described below. Installation adds these assets,
provenance documentation, target registration and exact numeric error assertions
for the three recursive terminal mutations. The generator, inputs, dependency
identities and captured bytes are unchanged. These checks do not replace remaining
B1 qualification. Independent message orchestration also matched the incoming
and outgoing claims and four post-proof transcript checkpoints for every case.
That replay uses public P3 sumcheck and ring/PCS drivers; full Spartan terminal
identities are established by the separately accepted complete component verifier.
These component checkpoints do not freeze the B3 transcript grammar.

This corpus uses newly specified inputs. No historical ignored corpus or capture was
copied, relocated or regenerated for publication. Local raw reports, capture staging
files and maintenance logs are not fixture assets.

## Frozen inputs

The seed is `0xd0120261202`. Main cases have `n = 0,1,8,9,16,17`, batch size and
packed element count `B=P=2^n`, and circuit dimensions `m=1,l=1,v=128`.
In input order `[1,public,private...]`, the single matrix rows are
`A=[2], B=[0], C=[1]`: `private[0] XOR public[0] = 0` over GF(2).
For assignment `t`, `public[0] = private[0] = t mod 2`. For `k=1..127`,

```text
private[k] = ((t >> (k mod 18)) XOR (seed >> (k mod 40))) AND 1
```

Private assignments use sixteen LSB-first bytes. Batch identity is UTF-8
`pr49-aggregate-portable-v1/nN`, with canonical decimal N. The four n9 alternatives
are independently valid under their own expected contexts:

| Suffix | Change from the n9 main case |
| --- | --- |
| `-circuit` | C becomes `[0,1]`; complement every private bit zero. |
| `-public` | Complement every public bit and matching private bit zero. |
| `-identity` | Identity becomes `pr49-aggregate-portable-v1/n9/identity-alt`. |
| `-order` | Swap assignment/public entries zero and one; preserve the identity. |

## Manifest and consumer scope

`manifest.tsv` has the exact header `aggregate-v1<TAB>0xd0120261202<TAB>10` and
exactly ten rows in the order below. Each row contains the exact filename, byte
length, lowercase Keccak256 digest and original commitment root. Its SHA256 is
`222f8955e3329316ba2e8d6b514bcbfe434b0f96b682680158580e2cdab1a63e`.
The loader selects this fixed list, checks lengths and hashes, and bounds every read
by the lesser of 1 MiB and the trusted shape's maximum. The manifest cap is 1 MiB;
the complete proof-asset cap is 16 MiB. Missing, stale or oversized inputs fail;
there is no fetching, automatic generation or missing-fixture skip.

| Asset | Bytes | SHA256 |
| --- | ---: | --- |
| `n00.bin` | 2,582 | `6b1919348baa13fdcd75ae15ffb447e2d0fd98730006c90325e235fdce56f26f` |
| `n01.bin` | 2,679 | `49307dec6bacd3e148e763525000b8f0756da424c0c66e2b03c517dd76f2a657` |
| `n08.bin` | 7,557 | `6bbcbaf81c149e2ecbbaaf6ead811137b3f592529848bd9bdbc6df008b345a66` |
| `n09.bin` | 33,029 | `d1fe4af368b10b648d543e24bbbb294b3baa743e34f808c1985ba465b93dba97` |
| `n16.bin` | 748,774 | `97cd0c86dc4005434ee65b34d828b305b52107c17f32f96898393ee1dd41bff9` |
| `n17.bin` | 825,590 | `3e6997347118c426ce15fcb528a2e74d4c2bca8f82a3c8c432aeb79592b8bc68` |
| `n09-circuit.bin` | 32,869 | `376494a44d060c169be8a885f002536de055a4da3acdc8bc793cb8c8f1957791` |
| `n09-public.bin` | 32,613 | `6862075a7f7c5a5ab7810bd482b4d481557f4b6640700eed7d3ec78604105f33` |
| `n09-identity.bin` | 33,554 | `02536578da42df5fbb94e32655b83767be3bac058540bd0ce5c0f5e910bd5006` |
| `n09-order.bin` | 33,061 | `029ebbd12e2a9a27da064c4aed88678beda6eaa76e9f07f1fe83e4b022ce61fc` |

Run `aggregate_fixtures` before `aggregate_negative`, both with
`--no-default-features --locked`. The original two tests make exactly 74 public API calls:

| Category | Calls |
| --- | ---: |
| Accepted main and alternative controls | 10 |
| Main version, flags, expected circuit/public/identity, truncation and trailing-byte negatives | 42 |
| Main terminal-field mutations | 6 |
| Main zero-byte-budget negatives | 6 |
| Alternative proofs substituted into the original n9 context | 4 |
| Fresh valid recovery after each main case's mutations | 6 |

The additional allocation-budget test makes four n9 calls: an accepted control,
header-allocation rejection after transcript initialization consumes its allowance,
rejection on the failed budget, and accepted recovery with a fresh budget. The
current three-test suite therefore makes 78 calls; historical 74-call receipts
retain their original scope.

The terminal mutation adds tower one to the last terminal field after independent
structural decoding confirms the same canonical widths. Direct branches reject root
reconstruction. Recursive terminal observation changes final query sampling, so the
mutation stops at sibling-count validation. The frozen recursive errors are
`Count { part: Siblings, expected: 201, actual: 182 }` at n9, `210/193` at n16,
and `323/328` at n17. The consumer asserts these exact pairs. These recursive
rejections are not isolated evidence for the final-row or residual algebra checks.

## Explicit maintenance

The owner-private producer is
`crates/protocol/testing/envelope/portable_capture.rs`, under protocol tests with
`prover`. Its ignored test is
`envelope::tests::portable_capture::generate_portable_aggregate_v1`; the separate
calibration test is `envelope::tests::portable_capture::calibrate_portable_aggregate_v1`.
Ordinary consumers never invoke either test.

Any replacement requires review of the input contract and producer at an immutable
first-party revision, source/lock/feature identities, finite job resources and
calibration before explicit release execution. Set
`B_SPARTAN_AGGREGATE_CAPTURE_DIR` to a fresh, nonexistent staging directory and
`B_SPARTAN_AGGREGATE_SOURCE_SHA256` to the reviewed source-bundle digest. This
metadata value does not itself enforce the source identity; the external admitted
job must bind and verify the revision, tree, source digests and binary.
Require successful exit, the complete ten-case marker, bounded outputs, independent
root/claim/challenge checks and exact file/hash review before installation. A new
capture is a reviewed maintenance action, never an automatic test side effect.
