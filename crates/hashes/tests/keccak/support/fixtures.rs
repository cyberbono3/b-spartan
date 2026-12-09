use sha2::{Digest, Sha256};

use super::TestResult;

const VECTORS: &str = include_str!("../fixtures/permutations-v1.tsv");
const OFFICIAL: &str =
    include_str!("../fixtures/KeccakF-1600-IntermediateValues.txt");

pub(in crate::keccak) struct RawCase {
    pub(in crate::keccak) input: [u8; 200],
    pub(in crate::keccak) expected: [u8; 200],
}

pub(in crate::keccak) struct OfficialCase {
    pub(in crate::keccak) input: [u64; 25],
    pub(in crate::keccak) stages: Vec<[[u64; 25]; 5]>,
    pub(in crate::keccak) expected: [u64; 25],
}

fn hex<const N: usize>(text: &str) -> TestResult<[u8; N]> {
    assert_eq!(text.len(), N * 2);
    let mut value = [0; N];
    for (byte, digits) in
        value.iter_mut().zip(text.as_bytes().as_chunks::<2>().0)
    {
        *byte = u8::from_str_radix(std::str::from_utf8(digits)?, 16)?;
    }
    Ok(value)
}

fn check_digest(text: &str, expected: &str) -> TestResult {
    let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
    assert_eq!(digest, hex::<32>(expected)?);
    Ok(())
}

pub(in crate::keccak) fn reference_cases() -> TestResult<Vec<RawCase>> {
    check_digest(
        VECTORS,
        "6fabe490a16ec80579b53e43bedaf54258c3c08f0233ceedd1adc1d12f5f7226",
    )?;
    let mut cases = Vec::new();
    for line in VECTORS.lines() {
        let columns: Vec<_> = line.split('\t').collect();
        assert_eq!(columns.len(), 3);
        cases.push(RawCase {
            input: hex(columns[1])?,
            expected: hex(columns[2])?,
        });
    }
    assert_eq!(cases.len(), 8);
    Ok(cases)
}

fn official_source() -> TestResult<&'static str> {
    assert_eq!(OFFICIAL.len(), 110_491);
    check_digest(
        OFFICIAL,
        "db0947545a5d91c20b2105aac75fac430deafe0ccaecb660af60044244df30d4",
    )?;
    Ok(OFFICIAL)
}

pub(in crate::keccak) fn official_constants() -> TestResult<[u64; 24]> {
    let mut constants = [0; 24];
    let lines: Vec<_> = official_source()?
        .lines()
        .filter(|line| line.starts_with("RC["))
        .collect();
    assert_eq!(lines.len(), constants.len());
    for (constant, line) in constants.iter_mut().zip(lines) {
        *constant = u64::from_str_radix(
            line.split_once(" = ").ok_or("missing constant")?.1,
            16,
        )?;
    }
    Ok(constants)
}

pub(in crate::keccak) fn official_rotations() -> TestResult<[u32; 25]> {
    let mut rotations = [0; 25];
    let lines: Vec<_> = official_source()?
        .lines()
        .filter(|line| line.starts_with("RhoOffset["))
        .collect();
    assert_eq!(lines.len(), rotations.len());
    for (rotation, line) in rotations.iter_mut().zip(lines) {
        *rotation = line
            .split_once('=')
            .ok_or("missing rotation")?
            .1
            .trim()
            .parse()?;
    }
    Ok(rotations)
}

fn parse_bytes(line: &str) -> TestResult<[u64; 25]> {
    let bytes: Vec<_> = line
        .split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16))
        .collect::<Result<_, _>>()?;
    assert_eq!(bytes.len(), 200);
    Ok(std::array::from_fn(|lane| {
        u64::from_le_bytes(std::array::from_fn(|byte| bytes[lane * 8 + byte]))
    }))
}

fn parse_words<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
) -> TestResult<[u64; 25]> {
    let mut words = [0; 25];
    for row in words.chunks_mut(5) {
        let columns: Vec<_> = lines
            .next()
            .ok_or("missing state row")?
            .split_whitespace()
            .collect();
        assert_eq!(columns.len(), 5);
        for (word, column) in row.iter_mut().zip(columns) {
            *word = u64::from_str_radix(column, 16)?;
        }
    }
    Ok(words)
}

fn parse_official_case(text: &str) -> TestResult<OfficialCase> {
    let mut lines = text.lines();
    let input = parse_bytes(lines.next().ok_or("missing input")?)?;
    let mut stages = vec![[[0; 25]; 5]; 24];
    for round in &mut stages {
        for (state, label) in round.iter_mut().zip([
            "After theta:",
            "After rho:",
            "After pi:",
            "After chi:",
            "After iota:",
        ]) {
            let next = lines.find(|line| line.starts_with("After "));
            assert_eq!(next, Some(label));
            *state = parse_words(&mut lines)?;
        }
    }
    assert_eq!(
        lines.find(|line| *line == "State after permutation:"),
        Some("State after permutation:")
    );
    let expected = parse_bytes(lines.next().ok_or("missing output")?)?;
    Ok(OfficialCase {
        input,
        stages,
        expected,
    })
}

pub(in crate::keccak) fn official_cases() -> TestResult<Vec<OfficialCase>> {
    let cases = official_source()?
        .split("Input of permutation:\n")
        .skip(1)
        .map(parse_official_case)
        .collect::<TestResult<Vec<_>>>()?;
    assert_eq!(cases.len(), 2);
    Ok(cases)
}
