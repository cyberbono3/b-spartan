# Keccak-f component reference data

These are raw 24-round Keccak-f[1600] vectors, not sponge or digest vectors. A state is
25 little-endian u64 lanes in `x + 5*y` order. The low bit of each byte comes first.

## Frozen upstream evidence

`KeccakF-1600-IntermediateValues.txt` is an exact copy of
[XKCP's intermediate values](https://github.com/XKCP/XKCP/blob/d789b57c26dd7d5f628f7527c2bd006bc33b6a93/tests/TestVectors/KeccakF-1600-IntermediateValues.txt)
at revision `d789b57c26dd7d5f628f7527c2bd006bc33b6a93`.

- Git blob: `5d2b1bc0b68c15548e8993959ba947f051d67f9f`.
- Length: 110,491 bytes.
- SHA-256: `db0947545a5d91c20b2105aac75fac430deafe0ccaecb660af60044244df30d4`.
- Contents: round constants, rotation offsets, the zero-state permutation and a second
  permutation beginning at the first output, with all five stages of every round.

The upstream [LICENSE](https://github.com/XKCP/XKCP/blob/d789b57c26dd7d5f628f7527c2bd006bc33b6a93/LICENSE)
is preserved as `XKCP-LICENSE`, SHA-256
`138d7bdf2ac34f062f12ccd0e4490da14fbd92a0d2602eba4e65f3470176b6ec`.
The vector file has no individual license header; it is distributed here with the upstream
notice and attribution. The repository describes per-file terms and exceptions, so this
fixture does not assign a blanket license to unrelated XKCP code.

## Locally qualified vectors

`permutations-v1.tsv` contains eight lines, each `name`, 200 input bytes in hexadecimal,
and 200 expected output bytes in hexadecimal, separated by tabs. Inputs are zero, ascending
bytes, all ff, alternating 55/aa, and single bits at positions 0, 63, 64 and 1599.

- Length: 6,475 bytes.
- SHA-256: `6fabe490a16ec80579b53e43bedaf54258c3c08f0233ceedd1adc1d12f5f7226`.

The first three expected outputs are also fixed runtime demonstration data in the application.
Production code never reads these test files. Tests compare both copies and independently
compare the expected outputs with the workspace-pinned `p3_keccak::KeccakF` permutation.
Its underlying implementation is tiny-keccak 2.0.2, registry checksum
`2c9d3793400a45f954c52e73d068316d76b6f4e36977e3fcebb13a2721e80237`; P3 is pinned to
`f09676cc247dca9ab257314ed89ae9284540a03f`. Calling P3 and tiny-keccak would not constitute
two independent oracles.

`../tools/qualify_fixtures.py` computes Boolean arrays indexed by x/y/z, rather than using
the production word round or symbolic row emitter. It obtains constants/rotations from the
hash-checked XKCP source, compares all 240 upstream stage checkpoints and both final outputs,
then checks all eight frozen local vectors. The source's exact Git blob was also checked.
The qualification passed with Python 3.14.7 on 2026-12-08. This is independent reference
calculation evidence, not composed protocol evidence.

Normal tests never run fixture generation. Explicit maintenance commands from the repository
root are:

```sh
python3 crates/hashes/tests/keccak/tools/qualify_fixtures.py
python3 crates/hashes/tests/keccak/tools/qualify_fixtures.py --write
```

`--write` replaces only the derived TSV. Any intentional fixture change requires reviewing
the new source/fixture identities, the runtime constants when affected, and the tests' expected
hash. Do not silently regenerate expected values to make a failing test pass.
