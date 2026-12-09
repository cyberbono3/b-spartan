use super::PUBLIC_BITS;
use crate::keccak::error::KeccakError;

type StateBytes = [u8; 200];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IncomingState(pub(super) [u64; 25]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExpectedState(pub(super) [u64; 25]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PermutationCase {
    pub(super) incoming: IncomingState,
    pub(super) expected: ExpectedState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PackedTriple(pub(super) [PermutationCase; 3]);

impl From<StateBytes> for IncomingState {
    fn from(value: StateBytes) -> Self {
        Self(std::array::from_fn(|index| {
            let start = index * 8;
            u64::from_le_bytes(std::array::from_fn(|byte| value[start + byte]))
        }))
    }
}

impl TryFrom<&[u8]> for IncomingState {
    type Error = KeccakError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes = StateBytes::try_from(value).map_err(|_| {
            KeccakError::StateLength {
                actual: value.len(),
            }
        })?;
        Ok(bytes.into())
    }
}

impl From<StateBytes> for ExpectedState {
    fn from(value: StateBytes) -> Self {
        Self(IncomingState::from(value).0)
    }
}

impl TryFrom<&[u8]> for ExpectedState {
    type Error = KeccakError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes = StateBytes::try_from(value).map_err(|_| {
            KeccakError::StateLength {
                actual: value.len(),
            }
        })?;
        Ok(bytes.into())
    }
}

impl From<&ExpectedState> for StateBytes {
    fn from(value: &ExpectedState) -> Self {
        std::array::from_fn(|index| value.0[index / 8].to_le_bytes()[index % 8])
    }
}

impl PackedTriple {
    pub(super) fn public_bits(&self) -> [u8; PUBLIC_BITS] {
        std::array::from_fn(|index| {
            let case = &self.0[index / 3200];
            let offset = index % 3200;
            let word = if offset < 1600 {
                case.incoming.0[offset / 64]
            } else {
                case.expected.0[(offset - 1600) / 64]
            };
            u8::from(word & (1 << (offset % 64)) != 0)
        })
    }
}

pub(super) fn default_inputs() -> [PackedTriple; 1] {
    let mut ascending = [0; 200];
    for (byte, value) in ascending.iter_mut().zip(0_u8..) {
        *byte = value;
    }
    [PackedTriple([
        PermutationCase {
            incoming: IncomingState([0; 25]),
            expected: ExpectedState([
                0xf125_8f79_40e1_dde7,
                0x84d5_ccf9_33c0_478a,
                0xd598_261e_a65a_a9ee,
                0xbd15_4730_6f80_494d,
                0x8b28_4e05_6253_d057,
                0xff97_a42d_7f8e_6fd4,
                0x90fe_e5a0_a446_47c4,
                0x8c5b_da0c_d619_2e76,
                0xad30_a6f7_1b19_059c,
                0x3093_5ab7_d08f_fc64,
                0xeb5a_a93f_2317_d635,
                0xa9a6_e626_0d71_2103,
                0x81a5_7c16_dbcf_555f,
                0x43b8_31cd_0347_c826,
                0x01f2_2f1a_11a5_569f,
                0x05e5_635a_21d9_ae61,
                0x64be_fef2_8cc9_70f2,
                0x6136_7095_7bc4_6611,
                0xb87c_5a55_4fd0_0ecb,
                0x8c3e_e88a_1ccf_32c8,
                0x940c_7922_ae3a_2614,
                0x1841_f924_a2c5_09e4,
                0x16f5_3526_e704_65c2,
                0x75f6_44e9_7f30_a13b,
                0xeaf1_ff7b_5cec_a249,
            ]),
        },
        PermutationCase {
            incoming: ascending.into(),
            expected: ExpectedState([
                0x1228_91f5_dad5_7cfa,
                0xb8f8_e5a7_dc76_2921,
                0x8fac_0f8c_0275_b75e,
                0x47ee_0396_7431_4535,
                0x17d4_a86d_cb8c_962c,
                0x0e7f_a72a_b544_3cb0,
                0xecaf_b6d1_6b31_283e,
                0xcc03_9234_08bc_5109,
                0xf862_da94_1de5_023b,
                0x95b6_9d6e_f2c4_9c08,
                0x5523_acb7_9ece_1706,
                0x2400_6e24_fc78_de1a,
                0x290b_3e06_b019_dab2,
                0xe3b8_412e_eb2f_d1b4,
                0x31ad_aa41_2cc7_b654,
                0x21e5_baa9_4b44_b7e4,
                0x79dc_818e_955c_039d,
                0xe41c_c4bd_5131_5d43,
                0x7c3e_a0fc_e4fd_40c2,
                0x0ddf_350d_3678_61ea,
                0x92ca_0ba3_f32c_f32a,
                0xa389_6702_c577_ccdd,
                0x6fc7_c2e5_dabc_a9de,
                0x0fa1_8456_f60f_4159,
                0x0708_81d4_e30f_ae16,
            ]),
        },
        PermutationCase {
            incoming: IncomingState([u64::MAX; 25]),
            expected: ExpectedState([
                0x9f00_f21b_ba68_17c4,
                0xcdf5_aa0d_21af_5e78,
                0xd653_9abf_2409_5b97,
                0x8bb6_f30a_010f_8228,
                0xf0f7_11ba_0547_331d,
                0x4f44_3305_58eb_182f,
                0x2213_b79d_9055_207c,
                0xeb5e_5b55_ca4f_b490,
                0x0bfa_eb81_a299_b5d4,
                0x9e5d_924f_1a65_ed48,
                0x0046_50c5_33b7_bfb3,
                0xddad_454b_84d7_ab05,
                0xf03c_e565_03e8_2921,
                0xce44_2e92_c672_8660,
                0x1a9c_e5e4_b37d_dcd3,
                0xf63b_60e2_7cea_6f0e,
                0xcc4c_c7fc_a665_bfad,
                0x40cf_4eba_54a2_285d,
                0x2725_f1f1_4230_4213,
                0x554d_327d_e6fb_ad9b,
                0x1986_6a26_cbc8_bdc2,
                0xe8c3_c28f_af02_c7f5,
                0xc6bc_1f35_12a6_65ae,
                0xcaa8_31f1_a5dc_86ce,
                0x3f82_afe9_1ca4_b9b0,
            ]),
        },
    ])]
}

#[cfg(test)]
#[path = "../../../tests/keccak/unit/input.rs"]
mod tests;
