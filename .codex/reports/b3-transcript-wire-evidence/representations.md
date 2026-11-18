# S1 field representation dossier

Contract: `core-1/s1-fields-v1`; fixture schema: `tower-ghash-v1`.
Owner: core. Consumers: PCS, protocol and later B3 component replay.
Classification: **ENGINEERING CHOICE**. This is the core-owned S1 slice of CORE-2/R.
Native conversion/layout qualification and final reconciliation remain assigned to PCS/S5.

## Representation matrix

| Role | Meaning and bytes | Source / acceptance evidence |
| --- | --- | --- |
| Public field | P3 `BinaryField128`; bit j is the coefficient of tower basis beta_j, beta_0=1 | Pinned `binary-field/src/tower.rs`; all 128 basis vectors |
| Outer field bytes | `TowerBytes`, exactly 16 little-endian tower-coordinate bytes | Four infallible fixed-array/field `From` conversions; public integration tests |
| P3 typed field bytes | Exactly 16 big-endian tower-coordinate bytes when encoded; P3 decoding consumes the required prefix | Pinned `binary-field/src/transcript.rs:96–109`; fixture typed-byte column and real P3 encode/decode tests |
| Challenger field observation | Little-endian field bytes through `BinaryChallenger::observe` | Pinned `binary-field/src/challenger.rs:91–98`; source inspection only in S1; actual transcript vectors belong to S3 |
| Seed observation | A u64 LE byte length padded to 16 bytes, followed by payload chunks padded to 16 bytes; each becomes a tower field observation | Pinned `binary-field/src/transcript.rs:64–89`; source inspection only in S1; framing/extraction tests belong to S3 |
| Digest observation | Raw digest bytes through the pinned hash observation path, separate from field and seed observation | Pinned `binary-field/src/challenger.rs:101–106`; full event mapping remains S3/S5 |
| GHASH arithmetic | `Ghash128`; bit j is the coefficient of x^j modulo x^128+x^7+x^2+x+1 | Existing P3 `From` isomorphisms; independently reduced polynomial products |
| Native values / memory | PCS-owned `BinaryElem128` conversion and qualified commitment memory layout | OPEN QUESTION for S5; no native dependency, byte vector or equivalence claim in S1 |
| Multilinear points | MSB-first coordinates; scalar packed point is empty; reverse only at the native LSB fold boundary | Governing layout/PCS contracts; no point implementation in S1, S2/S5 evidence pending |

All 128-bit field patterns are valid. Fixed-array conversion allocates nothing and cannot
fail; slice lengths and aggregate parsing limits belong to S4. Interpolation uses the tower
field's `Field::interpolation_node` and only then converts to GHASH. The first four tower
nodes have coordinate integers 0,1,2,3. Repeated addition of one cannot enumerate them.

## Frozen vectors and independent arithmetic

Fixture: `crates/core/tests/fixtures/tower-ghash-v1.tsv`, 128 data rows.
SHA-256: `2e2d0896b5456e1b0ad79eeb944e03bebc465e5b4963d175854924eebea8716a`.
The schema header is followed by tab-separated index, tower LE hex bytes, P3 typed BE hex
bytes and GHASH polynomial LE hex bytes. Each byte column contains exactly 32 hex digits.
The original field table has 128 elements, with no padding, circuit/public/batch context,
root, opening claim or runtime profile. These are field component vectors, not proof fixtures.

Generation was explicit during S1 implementation on 2026-11-18, using Python 3 integers,
the deterministic derivation below and no seed. The algorithm identity is
`tower-ghash-v1/convolution-long-division`; the pinned seven generator images fix the
isomorphism's orientation. Those orientation constants come from P3 source, rather than
being independently discovered. Expected columns were then calculated without P3 calls.
Core verification tests only load the frozen rows and never invoke a generator or read an
external checkout. Optional maintenance-tool tests exercise the Rust reproduction below;
they compare candidate bytes without replacing the fixture.

The checked-in Rust maintenance reproduction is `crates/core/tools/field_vectors.rs`,
SHA-256 `d84d19b74f424462f64dcf00da54b037e565b1522de4b84fb85714201962a483`.
At the user's direction, the earlier Python and Node maintenance scripts were removed
before publication. The Rust binary preserves the mathematical arithmetic and row
construction, using a fixed 256-entry Boolean coefficient array for convolution and
polynomial long division. It is an equivalent reproduction, not a byte-identical snapshot
of the original shell snippet. It imports no P3 code, uses no random seed and requires an
explicit output path opened with `create_new`. No Python or Node runtime/source is needed.

The source remains core-owned, while the explicit `field-vectors` binary is registered in
the existing testing package under its `tooling` feature. This adds no core library API,
runtime helper dependency, fifth workspace member or proving feature. Generation errors
distinguish invalid arguments, buffer reservation and I/O, retaining underlying errors.
Maintenance invocation is:

```sh
cargo run -p b-spartan-tests --no-default-features --features tooling --bin field-vectors -- --output <fresh-path>
```

The original 13,125-byte fixture remains unchanged. The generator's inline tests compare
its output byte-for-byte with that frozen fixture, validate the explicit argument contract
and check refusal to overwrite an existing output. Unique temporary directories use the
process ID and an atomic counter; cleanup errors propagate. Fresh runtime outcomes and
changed-function measurements are recorded in the S1 validation evidence. Independent
review of this maintenance artifact belongs to the S1 review gate. Verification never
invokes the generator or replaces the frozen fixture.

For polynomial operands a,b, form the unreduced carryless product by XORing `a << i` for
each set bit i of b. Descend from coefficient 254 through 128, XORing
`((1 << 128) | 0x87) << (i - 128)` whenever coefficient i is set. This is polynomial
long division, separate from upstream's bit-serial modular multiplication. The Rust public
test oracle independently stores the unreduced polynomial in two u128 limbs before
reduction; the maintenance generator instead uses 256 Boolean polynomial coefficients.

The seven GHASH generator images xi_0..xi_6 are:

```text
295ac0b1f4731af9676aac9fa4b20b08
7959d70ce1ee694253b85b6402b1e849
6cfe46e8277b2e9df1677bc1710c5c54
d7483fdae7763b6ff501c92b7a41cc34
681c6a8c36792c0292d6dad772f92df5
496cb27fa3ebe72895960776ef42f90b
9cfca25633f9993f4e1f511070b23e78
```

For basis index j, multiply the xi_k whose corresponding bits of j are set, starting
with one. This produces the image of beta_j. The tests separately check
`xi_k^2 + xi_(k-1)*xi_k + 1 = 0`, with xi_(-1)=1, using the polynomial oracle.
They compare every one of 16,384 basis pairs under addition and multiplication, and
also exercise zero/one, all ones, byte boundaries, high bits and asymmetric patterns.
This establishes the tested field correspondence; it supplies no native PCS evidence.

Independent fixed arithmetic controls are `x^127*x = 0x87`,
`(2^128-1)*x = 0xffffffffffffffffffffffffffffff79`, and
`0x123456789abcdef0fedcba9876543210 * 0xfedcba98765432100123456789abcdef =
0x3a2c0e489187a7d27da6f2f738e3b409` in polynomial coordinates.
For asymmetric tower integer `0x0123456789abcdeffedcba9876543210`, outer bytes are
`1032547698badcfeefcdab8967452301`, while typed bytes are
`0123456789abcdeffedcba9876543210`; its GHASH integer is
`0x3dafebe43586d072ee84e3cbc38d92b4`.

Two semantic negative controls deliberately use BE bytes as outer LE bytes and raw tower
bits as GHASH coordinates, respectively. The tests distinguish their wrong values from
the accepted conversions. These are mismatch controls, not parser rejection cases;
neither byte string is an invalid field element.

## Source and execution scope

The original inspection of the P3 locators above used revision
`0d803737b681774186cd283b1fd2d8e493655c82` at `https://github.com/Plonky3/Plonky3`.
[S1-D12](../paste-remediation/adoption.md) adopts its direct child
`f09676cc247dca9ab257314ed89ae9284540a03f` at `https://github.com/cyberbono3/Plonky3`.
The only changed file is the root dependency manifest; all source hashes below remain
identical at both revisions. `sources.json` preserves the original inspection records and
adds the adopted source mapping. Existing execution receipts retain their original pin;
the S1 validation record identifies which checks were rerun against the adopted graph.

Inspected source hashes, unchanged by S1-D12:

| Source | SHA-256 |
| --- | --- |
| `binary-field/src/tower.rs` | `41f266ae6707aa41dda37f755a88ced08b583974b758933c0690f7037c6d7a42` |
| `binary-field/src/ghash.rs` | `82d060a86e96883fae1fb7a0c3f9379c03e58cce2ece984313dfb9a2045584d1` |
| `binary-field/src/clmul/basis.rs` | `2becb4a33c6014f6e79b04f9f28aa17f266484b130078223f7d2955852893b3b` |
| `binary-field/src/transcript.rs` | `d6d92848cbe01b6a4b0b8c2b5ab56e616223f00242a0fb51e3e55153ecb35647` |
| `binary-field/src/challenger.rs` | `75fefa2a3060dec8278e59609c282e134570a2f39bd524170bf0cdb4f69224a1` |

Expected integration target: seven tests, seven positive test cases, zero failed/ignored;
two semantic mismatch controls execute within the seventh test. Full expected subcase
counts are 128 basis records, seven generator equations, 16,384 ordered basis pairs,
100 ordered edge-pattern pairs, three fixed products and four interpolation nodes.
Actual executions, toolchain/features, exact counts and reviewer outcomes are authoritative
in the S1 validation and review records. This dossier alone does not mark those checks PASS.

The compile-time fixture is bounded to 16 KiB before parsing, with exactly 128 ordered
records and four columns. Tests never fetch, regenerate or silently skip it. Native memory,
packing/point implementations, challenger replay, full event registry, ring/PCS integration
and final B3 compatibility remain outside S1 and pending their assigned stages.
