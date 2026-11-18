# Core 1 S1 provisional contract handoff

Contract: `core-1/s1-fields-v1`. Classification: **ENGINEERING CHOICE**.
Scope: four-member component foundation and field representation, requested by S1.
Baseline: `04810a3dce7f9d4b44fefa147c012df6b04481c4`; scope issue:
<https://github.com/cyberbono3/b-spartan/issues/1>.
P3: `f09676cc247dca9ab257314ed89ae9284540a03f` from
`https://github.com/cyberbono3/Plonky3`, adopted by
[S1-D12](../paste-remediation/adoption.md). Its upstream parent is
`0d803737b681774186cd283b1fd2d8e493655c82`; only the root manifest's `paste` dependency
changes to the exact `pastey 0.2.3` alias. Historical source hashes remain in `sources.json`
alongside the adopted mapping. Field source and fixture bytes are unchanged; refreshed
execution and review evidence must qualify the compiled dependency graph.

This contract permits the S1 field component and scaffold. B1/B2/B3 plans are adopted;
their technical acceptance remains pending. No native adapter, runtime profile, whole proof,
security bound or interoperable transcript is supplied. Changes invalidate affected vectors
and review evidence. Review identities and outcomes are recorded in
`../core-1-implementation/reviews.md`; source hashes are in `sources.json`.

## Interface and ownership matrix

Only the field row is implemented in S1. Later signatures are candidates to be reviewed
in their owning stage; they are not exported stubs or frozen APIs.

| Contract / stage | Constructor and validator | Owner / borrower / consumer | Errors and resources |
| --- | --- | --- | --- |
| Field / S1 | P3 `BinaryField128`; `TowerBytes::from([u8; 16])`; `From` conversions between tower fields, tower bytes and fixed arrays | Core owns the byte role; PCS/protocol consume copies; borrowed field slices need no serialization | Infallible fixed-width conversions; all bit patterns valid; no allocation. Slice lengths belong to S4. No field error is needed here. |
| Shape / S2 | Candidate `PackedShape::new(original, limits) -> Result<_, LayoutError>`; core derives checked B/M/H/N/P and logs from trusted dimensions | Protocol validates relation inputs; core owns numeric geometry; PCS borrows it and validates its branch | Core layout error, mapped by facade; limits precede padding/allocation; no witness allocation or profile approval |
| Packed claim / S2 | Candidate `PackedClaim::new(point, value, &shape) -> Result<_, ClaimError>`; exact MSB point dimension, empty scalar point | Core owns validated claim; protocol constructs after complete ring reduction; PCS borrows | Core claim error; bound point allocation before construction; full fields do not establish Booleanity |
| Transcript / S3 | Candidate fresh `Transcript::new(domain)` and fallible framed observation; P3 challenger delegation | Core owns one mutable engine; protocol sequences stages; PCS borrows it exclusively for the call | Owning transcript error propagated through PCS and facade; checked label/payload lengths; no reset, clone or second seed |
| Budgets / S4 | Candidate `Budget::new(caller_limits)` and fallible charge operations; trusted limits, checked arithmetic | Caller supplies policy; core owns mutable accounting; outer and PCS codecs borrow the same budget | Core resource/codec errors preserved and mapped by facade; cumulative byte/allocation/work charges cannot reset in children; live/retained storage separately reported |
| Native conversion / S5 with PCS | Reviewed tower→GHASH→native value conversion, checked point reversal and qualified native layout | PCS owns all native types, conversion, geometry, state and opening bytes | PCS errors; conversion O(P) and a native buffer; no equivalence or layout approval from S1 |

Future layout, claim, transcript and codec types keep validated fields private. The facade
maps owner-local errors and owns circuit, statement, policy and stage order. Proof echoes
never authorize geometry, allocation, profile or a different statement. Core imports no
native type, circuit, PCS engine, application proof or testing package.

## Concrete field contract

`BinaryField128` is directly re-exported from P3. `TowerBytes` is a private-field wrapper
around exactly 16 bytes with `From<[u8; 16]>`, `From<TowerBytes> for [u8; 16]`,
`From<BinaryField128>` and `From<TowerBytes> for BinaryField128`.
The public encoding is little-endian tower coordinates, with beta_0=1.
Arithmetic and tower/GHASH isomorphisms remain upstream algorithms. No raw bitcast is used.

Select ordinary degree-two/three interpolation nodes using
`<BinaryField128 as p3_field::Field>::interpolation_node(i)` for i=0..3 and only then
convert through `Ghash128::from`. Node selection is direct reuse, not another local helper.
P3 typed big-endian encoding, challenger little-endian observation and native memory bytes
are separate contracts; see `representations.md`.

## Component and feature decisions

Four members are core, PCS, protocol and testing; protocol is default. PCS/protocol/testing
start as empty libraries with no proof APIs. Local `prover` forwarding is recorded in the
manifests, but PCS's empty feature is explicitly a scaffold marker. The missing external
extension has no selected pin and no native functionality or isolation claim is implied.
CLI, benchmarks, examples and whole-proof tests belong to later phases.

The user's subsequent Rust-tooling requirement adds an explicit testing `tooling` feature
for maintenance binaries, independent of `prover`. Optional serde, serde_json, TOML, SHA256
and thiserror dependencies serve validation/reporting only. Core owns field-vector source
and fixtures; testing registers its maintenance binary explicitly. This adds no workspace
member or application API. Isolated lanes check dependency edges/features, since P3 already
uses some packages transitively. The updated plan and tooling scope received independent
plan review; every Rust helper/test remains subject to the same lint and measurement rules.

**ENGINEERING CHOICE:** all four experimental packages are unpublished (`publish = false`).
No project license is declared or inferred. The initial dependency license policy checks all
third-party dependencies and exempts only private workspace packages from license evaluation.
Because cargo-deny's private flag alone also matches private Git dependencies, validation
rejects any resolved non-workspace package marked private; no ignored source or private
registry is configured. It does not exempt advisories, source policy or duplicate checks. This
is a documented local dependency policy, not a grant of rights to publish or redistribute.

## Deferred handoffs and source decisions

| Source / decision | Producer → consumer | Status |
| --- | --- | --- |
| S1 plan §4; CORE-0/1/H/2/R | Workspace/core → PCS/protocol | S1 implementation and independent reviews required |
| Spec §§2.3, 4.2, 6; pinned P3 field source | Core → all field consumers | S1 field vectors; representation qualification only |
| B1 plan §4 D1–D6; PCS-0/S, PCS-3 | External/PCS → core/B3 | OPEN QUESTION: actual extension, reviewed recurrence/calls/layout and immutable pin absent |
| B2 plan §§3–4; PR2-R0/R1 | Security/protocol → B3 | OPEN QUESTION: precise model, theorem applicability and total budgets pending |
| B3 M0–M2; CORE-4/E | Core/PCS/protocol → shared transcript | S3 event registry and observation vectors pending; native mapping remains S5 |
| CORE-5/C; PCS-4/PR5 schema | PCS/protocol → core codec comparison | S4 primitives then S5 identical-schema comparison; no utility adoption |
| CORE-6/F and integration index | All component owners → B3 ratification | S5 real cross-layer replay and final reconciliation pending |

**ENGINEERING CHOICE:** transcript rejection sampling is deterministic protocol computation,
not an I/O retry. The I/O jitter/backoff rule does not add entropy to it. No sampler is
implemented here; PCS/B3 must review byte consumption, unbiasedness, cap and failure behavior
before S3/S5 consumers. The 4096-draw proposal remains a candidate, not a frozen contract.
