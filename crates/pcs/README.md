# PCS candidate geometry

`CandidateGeometry::new` derives the selected O2 schedule from the caller's trusted packed table
length, normally `PackedShape::dimensions().packed_elements`. It uses fixed-size stack storage,
checks arithmetic and caller limits, and allocates no tables. A candidate is **not** runtime
approval. No native dependency, commitment, opening, verifier or approved profile exists yet.

Parse the expected identifier with `PcsProfile::try_from`, then call `check_admission` before
geometry-dependent work or allocation in an application path. Unknown identifiers return
`AdmissionError::UnknownProfile`; the draft `ligerito-native-gf128-extension-v2` returns
`UnapprovedProfile`. Neither a large resource limit nor the `prover` scaffold feature changes
admission. Mathematical component callers can inspect candidate schedules independently.

## Schedule and events

| Packed variables | Commitments and folds | Revealed elements |
| --- | --- | --- |
| 0–8 | One direct commitment, R=P, C=1, 4P encoded rows | P |
| 9–16 | Two commitments, folds `[n_p-8,1]`, row domains 1024 and 512 | 128 |
| 17–24 | Two commitments, folds `[8,n_p-16]` | 256 |
| 25–28 | Three commitments, folds `[8,8,n_p-24]` | 256 |

At each recursive level, `input_elements = row_count * row_width`, with `row_width = 2^fold`,
and `encoded_rows = 4 * row_count`. Each level requires 160 distinct sorted query indices.
This stage counts queries; it does not sample indices or implement authentication. The small
branch commits its 256-element intermediate table and never redispatches into direct reveal.
The largest schedule has folds `[8,8,4]` and row domains `[2^22,2^14,2^10]`.

Reports include the original commitment. The native recursive counter excludes it: `L-1`.
For recursive branches, `K` is the total number of folded variables. Counts are one initial
coefficient, K product rounds, L query events, L-1 row batches and L-1 beta glues. Final rows
are checked individually. The conditional field numerator is `1 + 2K + 160(L-1)`; direct
reveal has no randomized PCS events. These counts require reconciliation against the actual
future native calls. The value 361 at dimension 28 does not resolve the historical conservative
521 allowance, establish theorem premises or approve a security bound.

## Geometry resource model

`GeometryLimits` caps packed elements, row width, encoded rows, tree depth and the following
aggregate modeled allocation bytes and work units. These are engineering accounting conventions
for S1, **not complete native allocation, CPU-work, proof-size or peak-memory guarantees**.
All sums cover every commitment, including the original. For each level with input size I,
encoded row count E, row width C, query count q and depth d:

- Commitment payload: `16*(I+4I) + 32*(2E-1)` bytes for input/encoded fields and tree digests.
- Opening payload: `16*T + 48*K + 32*L + sum(16*q*C + 32*q*d + 4*q)` bytes, where T is
  terminal size. This includes the original root once, three fields per product round, and
  a conservative unshared authentication-path bound. Four bytes per index are accounting
  for the bounded row domains; this does not select a wire encoding. No batched scalar s is
  counted as transmitted data.
- Allocation: the sum of commitment and opening payloads, without storage reuse.
- Work: `T + 3*K + sum(I + 4I + (2E-1) + q*C + q*d + q)` element/digest/index visits.

Direct reconstruction is bounded by P<=256 and at most 1024 encoded symbols, with q=K=0.
Recursive opening payloads depend on bounded query rows and terminal data, not full generator
rows. The commitment payload describes prover storage; a future verifier must not allocate it.
Work units omit encoder butterflies, field-operation costs and hash compression work. Native
scratch, allocator overhead, transcript buffers, exact multiproof encoding and retained capacity
remain separate future preflights and shared-budget charges. Native little-endian memory layout
is unqualified. Every profile stays closed until those contracts and technical gates are met.

`ParameterError` distinguishes non-power-of-two/empty sizes, unsupported dimensions, invalid
folds/query domains, u32 row-prefix overflow, arithmetic overflow and exact caller-cap failures.
Level reports are borrowed from a private validated candidate; constructing an unrelated report
does not create geometry or admission. Internal level validation assumes a validated nonzero
power-of-two input. Supported public sizes are 1 through 2^28; no native autosizing is used.

Tests independently enumerate all 29 schedules, including scalar and branch boundaries, and
check caps and rejection paths without allocating witness tables. Both feature modes exercise
the same component; `prover` remains an empty marker. This is experimental non-zero-knowledge
research with B1–B3 technical acceptance pending, not a production or composed security claim.

Private invariant tests live in `tests/params.rs`, loaded as a unit-test child module of the
owning implementation. Public integration tests live in `tests/params_public.rs`, explicitly
registered as the `params` test target. Automatic integration-test discovery is disabled so
the private test file is not compiled as a separate crate. New integration targets must be
registered in the PCS manifest. No constructor visibility or testing feature is added.
