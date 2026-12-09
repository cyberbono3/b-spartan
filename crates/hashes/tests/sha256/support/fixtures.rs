use super::*;
use crate::test_support::hex::HexBytes;
use sha2::{Digest, Sha256};

pub(in crate::sha256::component) type TestResult<T = ()> =
    Result<T, Box<dyn std::error::Error>>;

const FIXTURES: &str = include_str!("../fixtures/compression-v1.tsv");
const FIXTURE_HASH: &str =
    "ad31e704fa590b509656550df5ffedee0057cddcee85f67ddd20792724820e57";

pub(in crate::sha256::component) struct ReferenceCase {
    pub(in crate::sha256::component) input: AssignmentInput,
    pub(in crate::sha256::component) schedule: [u32; 3],
    pub(in crate::sha256::component) rounds: [[u32; 8]; 3],
}

fn parse_case(line: &str) -> TestResult<ReferenceCase> {
    let columns: Vec<_> = line.split('\t').collect();
    assert_eq!(columns.len(), 8);
    let schedule = <[u8; 12]>::from(HexBytes::try_from(columns[4])?);
    let mut rounds = [[0; 8]; 3];
    for (round, column) in rounds.iter_mut().zip(&columns[5..]) {
        *round =
            IncomingState::from(<[u8; 32]>::from(HexBytes::try_from(*column)?))
                .0;
    }
    Ok(ReferenceCase {
        input: AssignmentInput {
            incoming: <[u8; 32]>::from(HexBytes::try_from(columns[1])?).into(),
            block: MessageBlock(HexBytes::try_from(columns[2])?.into()),
            expected: <[u8; 32]>::from(HexBytes::try_from(columns[3])?).into(),
        },
        schedule: std::array::from_fn(|index| {
            let start = index * 4;
            u32::from_be_bytes([
                schedule[start],
                schedule[start + 1],
                schedule[start + 2],
                schedule[start + 3],
            ])
        }),
        rounds,
    })
}

pub(in crate::sha256::component) fn reference_cases()
-> TestResult<Vec<ReferenceCase>> {
    assert_eq!(FIXTURES.len(), 7_915);
    let expected = <[u8; 32]>::from(HexBytes::try_from(FIXTURE_HASH)?);
    let actual: [u8; 32] = Sha256::digest(FIXTURES.as_bytes()).into();
    assert_eq!(actual, expected);
    let cases: Vec<_> =
        FIXTURES.lines().map(parse_case).collect::<Result<_, _>>()?;
    assert_eq!(cases.len(), 16);
    Ok(cases)
}
