use super::PUBLIC_BITS;
use super::constants::IV;
use crate::error::Sha256Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IncomingState(pub(super) [u32; 8]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CompressionOutput(pub(super) [u32; 8]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MessageBlock(pub(super) [u8; 64]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AssignmentInput {
    pub(super) incoming: IncomingState,
    pub(super) block: MessageBlock,
    pub(super) expected: CompressionOutput,
}

impl From<[u8; 32]> for IncomingState {
    fn from(value: [u8; 32]) -> Self {
        Self(std::array::from_fn(|index| {
            let start = index * 4;
            u32::from_be_bytes([
                value[start],
                value[start + 1],
                value[start + 2],
                value[start + 3],
            ])
        }))
    }
}

impl TryFrom<&[u8]> for IncomingState {
    type Error = Sha256Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes = <[u8; 32]>::try_from(value).map_err(|_| {
            Sha256Error::StateLength {
                actual: value.len(),
            }
        })?;
        Ok(bytes.into())
    }
}

impl From<[u8; 32]> for CompressionOutput {
    fn from(value: [u8; 32]) -> Self {
        Self(IncomingState::from(value).0)
    }
}

impl From<&CompressionOutput> for [u8; 32] {
    fn from(value: &CompressionOutput) -> Self {
        std::array::from_fn(|index| value.0[index / 4].to_be_bytes()[index % 4])
    }
}

impl TryFrom<&[u8]> for CompressionOutput {
    type Error = Sha256Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes = <[u8; 32]>::try_from(value).map_err(|_| {
            Sha256Error::StateLength {
                actual: value.len(),
            }
        })?;
        Ok(bytes.into())
    }
}

impl TryFrom<&[u8]> for MessageBlock {
    type Error = Sha256Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes = <[u8; 64]>::try_from(value).map_err(|_| {
            Sha256Error::BlockLength {
                actual: value.len(),
            }
        })?;
        Ok(Self(bytes))
    }
}

impl From<&MessageBlock> for [u32; 16] {
    fn from(value: &MessageBlock) -> Self {
        std::array::from_fn(|index| {
            let start = index * 4;
            u32::from_be_bytes([
                value.0[start],
                value.0[start + 1],
                value.0[start + 2],
                value.0[start + 3],
            ])
        })
    }
}

impl AssignmentInput {
    pub(super) fn public_bits(&self) -> [u8; PUBLIC_BITS] {
        std::array::from_fn(|index| {
            let word = if index < 256 {
                self.incoming.0[index / 32]
            } else {
                self.expected.0[(index - 256) / 32]
            };
            u8::from(word & (1 << (index % 32)) != 0)
        })
    }
}

pub(super) fn default_inputs() -> [AssignmentInput; 3] {
    let mut inputs = [
        AssignmentInput {
            incoming: IncomingState(IV),
            block: MessageBlock([0; 64]),
            expected: CompressionOutput([
                0xda56_98be,
                0x17b9_b469,
                0x6233_5799,
                0x779f_beca,
                0x8ce5_d491,
                0xc0d2_6243,
                0xbafe_f9ea,
                0x1837_a9d8,
            ]),
        },
        AssignmentInput {
            incoming: IncomingState(IV),
            block: MessageBlock([0; 64]),
            expected: CompressionOutput([
                0xfc99_a2df,
                0x88f4_2a7a,
                0x7bb9_d180,
                0x33cd_c6a2,
                0x0256_755f,
                0x9d5b_9a50,
                0x44a9_cc31,
                0x5abe_84a7,
            ]),
        },
        AssignmentInput {
            incoming: IncomingState(IV),
            block: MessageBlock([255; 64]),
            expected: CompressionOutput([
                0xef0c_748d,
                0xf4da_50a8,
                0xd6c4_3c01,
                0x3edc_3ce7,
                0x6c9d_9fa9,
                0xa145_8ade,
                0x56eb_86c0,
                0xa644_92d2,
            ]),
        },
    ];
    for (byte, value) in inputs[1].block.0.iter_mut().zip(0_u8..) {
        *byte = value;
    }
    inputs
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    pub(in crate::component) type TestResult<T = ()> =
        Result<T, Box<dyn std::error::Error>>;

    const FIXTURES: &str =
        include_str!("../../tests/fixtures/compression-v1.tsv");
    const FIXTURE_HASH: &str =
        "ad31e704fa590b509656550df5ffedee0057cddcee85f67ddd20792724820e57";

    pub(in crate::component) struct ReferenceCase {
        pub(in crate::component) input: AssignmentInput,
        pub(in crate::component) schedule: [u32; 3],
        pub(in crate::component) rounds: [[u32; 8]; 3],
    }

    fn parse_hex<const N: usize>(text: &str) -> TestResult<[u8; N]> {
        assert_eq!(text.len(), N * 2);
        let mut bytes = [0; N];
        for (byte, digits) in
            bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0)
        {
            *byte = u8::from_str_radix(std::str::from_utf8(digits)?, 16)?;
        }
        Ok(bytes)
    }

    fn parse_case(line: &str) -> TestResult<ReferenceCase> {
        let columns: Vec<_> = line.split('\t').collect();
        assert_eq!(columns.len(), 8);
        let schedule = parse_hex::<12>(columns[4])?;
        let mut rounds = [[0; 8]; 3];
        for (round, column) in rounds.iter_mut().zip(&columns[5..]) {
            *round = IncomingState::from(parse_hex::<32>(column)?).0;
        }
        Ok(ReferenceCase {
            input: AssignmentInput {
                incoming: parse_hex::<32>(columns[1])?.into(),
                block: MessageBlock(parse_hex::<64>(columns[2])?),
                expected: parse_hex::<32>(columns[3])?.into(),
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

    pub(in crate::component) fn reference_cases()
    -> TestResult<Vec<ReferenceCase>> {
        assert_eq!(FIXTURES.len(), 7_915);
        let expected = parse_hex::<32>(FIXTURE_HASH)?;
        let actual: [u8; 32] = Sha256::digest(FIXTURES.as_bytes()).into();
        assert_eq!(actual, expected);
        let cases: Vec<_> =
            FIXTURES.lines().map(parse_case).collect::<Result<_, _>>()?;
        assert_eq!(cases.len(), 16);
        Ok(cases)
    }

    #[test]
    fn frozen_vectors_match_pinned_arbitrary_state_compression() -> TestResult {
        for case in reference_cases()? {
            let mut state = case.input.incoming.0;
            let block = case.input.block.0.into();
            sha2::compress256(&mut state, &[block]);
            assert_eq!(state, case.input.expected.0);
            for (index, word) in state.into_iter().enumerate() {
                assert_eq!(
                    word,
                    case.input.incoming.0[index]
                        .wrapping_add(case.rounds[2][index])
                );
            }
        }
        Ok(())
    }

    #[test]
    fn demo_inputs_match_frozen_vectors() -> TestResult {
        for (input, frozen) in default_inputs().iter().zip(reference_cases()?) {
            assert_eq!(*input, frozen.input);
        }
        Ok(())
    }

    #[test]
    fn padded_single_block_cases_match_full_digest() -> TestResult {
        let cases = reference_cases()?;
        for (index, message) in [(6, b"".as_slice()), (7, b"abc".as_slice())] {
            let expected: [u8; 32] = Sha256::digest(message).into();
            assert_eq!(
                <[u8; 32]>::from(&cases[index].input.expected),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn state_and_block_boundaries_use_big_endian_words() -> TestResult {
        let mut bytes = [0; 32];
        for (byte, value) in bytes.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        let state = IncomingState::try_from(bytes.as_slice())?;
        let output = CompressionOutput::try_from(bytes.as_slice())?;
        assert_eq!(state.0[0], 0x0001_0203);
        assert_eq!(state.0[7], 0x1c1d_1e1f);
        assert_eq!(state.0, output.0);
        assert_eq!(<[u8; 32]>::from(&output), bytes);
        let raw = default_inputs()[1].block.0;
        let block = MessageBlock::try_from(raw.as_slice())?;
        let words = <[u32; 16]>::from(&block);
        assert_eq!(words[0], 0x0001_0203);
        assert_eq!(words[15], 0x3c3d_3e3f);
        Ok(())
    }

    #[test]
    fn slice_boundaries_reject_wrong_lengths() -> TestResult {
        assert_eq!(
            IncomingState::try_from([0; 32].as_slice())?,
            IncomingState([0; 8])
        );
        assert_eq!(
            CompressionOutput::try_from([0; 32].as_slice())?,
            CompressionOutput([0; 8])
        );
        assert_eq!(
            MessageBlock::try_from([0; 64].as_slice())?,
            MessageBlock([0; 64])
        );
        for count in [0, 1, 31, 33, 64] {
            let bytes = vec![0; count];
            assert!(
                matches!(IncomingState::try_from(bytes.as_slice()), Err(Sha256Error::StateLength { actual }) if actual == count)
            );
            assert!(
                matches!(CompressionOutput::try_from(bytes.as_slice()), Err(Sha256Error::StateLength { actual }) if actual == count)
            );
        }
        for count in [0, 1, 63, 65] {
            let bytes = vec![0; count];
            assert!(
                matches!(MessageBlock::try_from(bytes.as_slice()), Err(Sha256Error::BlockLength { actual }) if actual == count)
            );
        }
        Ok(())
    }

    #[test]
    fn public_bits_preserve_incoming_then_expected_words() -> TestResult {
        let mut input = default_inputs()[0];
        input.incoming = IncomingState::try_from([0; 32].as_slice())?;
        input.expected = CompressionOutput::try_from([0; 32].as_slice())?;
        input.incoming.0[0] = 1;
        input.incoming.0[7] = 1 << 31;
        input.expected.0[0] = 1 << 31;
        input.expected.0[7] = 1;
        let bits = input.public_bits();
        for (index, bit) in bits.into_iter().enumerate() {
            assert_eq!(bit, u8::from([0, 255, 287, 480].contains(&index)));
        }
        Ok(())
    }
}
