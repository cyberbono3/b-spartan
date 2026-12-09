use super::PUBLIC_BITS;
use super::constants::IV;
use crate::sha256::error::Sha256Error;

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
#[path = "../../../tests/sha256/support/fixtures.rs"]
pub(super) mod fixtures;

#[cfg(test)]
#[path = "../../../tests/sha256/unit/input.rs"]
mod tests;
