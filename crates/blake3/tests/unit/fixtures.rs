use super::super::resources::{component_budget, component_limits};
use super::*;

pub(in crate::component) type TestResult<T = ()> =
    Result<T, Box<dyn std::error::Error>>;

pub(super) const REFERENCE_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
pub(super) const NONSTANDARD_CV: [u32; 8] = [
    0,
    1,
    u32::MAX,
    0x8000_0000,
    0x0123_4567,
    0x89ab_cdef,
    0x7654_3210,
    0xfedc_ba98,
];
pub(super) const REFERENCE_HEX: [&str; 8] = [
    "4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55f2b12a4cef048f50bc8e854b948c7144d83bc7ba7c006bf7d6ce3976b698fd94",
    "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98fc9cc56cb831ffe33ea8e7e1d1df09b26efd2767670066aa82d023b1dfe8ab1b",
    "a90f27f0a6cad08ce5b5ffd6cba9dd44e292597db9dedfd06ed609f2276d69d96e64987a51f4178d84ffafc18d4b02309beaf99c62b7d01dca4ea2b92dd39e59",
    "c488e773426093d20041c5b53c6c3f428ae4792f7858a0bd7fcb092b38509c0572b3d2b0e1eabd2bbe4ce18881b42766879e34a812d5e94d9b31dddcf3aaa86e",
    "983de3b0f764e195ba2f6c29d94fbca86cf9f0aab6523684ce69a2cf810a500ab696346d63a8617921bb2b80bd18a47749c2a6cfabb3b77e9685a48bc8b2d3a5",
    "936c36b10ec51ad92154fb19fec0c79b48fe9a7ece8c4e5fc4e37ba80d2ebfc1e060246032f65c255ebb165b0e1f50e45262f126853597a65ed8b30fe78012ec",
    "4b42faf0ec998513e500117dc40c71579c1c0984dd0e41894df78abb35d1afb51663865ea8d4bd11aa375447d33cfe19776b3ff063089520a1378638dae4922c",
    "3fd841ed3c4c172b509a6e0ed67e7205c9971147e1249b6ef4a2a50efea940666b365b9d53328bdd5fab157f0d3251499602ce2f5454177989e3219f56920e2b",
];

pub(in crate::component) fn limits() -> ExampleLimits {
    component_limits()
}

pub(in crate::component) fn budget() -> CodecBudget {
    component_budget()
}

pub(in crate::component) fn ascending() -> [u8; 64] {
    let mut bytes = [0; 64];
    for (byte, value) in bytes.iter_mut().zip(0_u8..) {
        *byte = value;
    }
    bytes
}

pub(in crate::component) fn reference_output(
    index: usize,
) -> TestResult<CompressionOutput> {
    let encoded = REFERENCE_HEX[index].as_bytes();
    assert_eq!(encoded.len(), 128);
    let mut bytes = [0; 64];
    for (byte, digits) in bytes.iter_mut().zip(encoded.as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(digits)?, 16)?;
    }
    let mut words = [0; 16];
    for (word, bytes) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    Ok(CompressionOutput(words))
}

pub(in crate::component) fn reference_case(
    index: usize,
) -> TestResult<AssignmentInput> {
    let patterns = [[0; 64], ascending(), [255; 64]];
    let (cv, counter, length, flags, pattern) = [
        (REFERENCE_IV, 0, 64, 11, 0),
        (REFERENCE_IV, 0, 64, 11, 1),
        (REFERENCE_IV, 0, 64, 11, 2),
        (NONSTANDARD_CV, 0, 0, 0, 1),
        (NONSTANDARD_CV, 1, 1, 1, 2),
        (NONSTANDARD_CV, 0x0123_4567_89ab_cdef, 63, 127, 1),
        (REFERENCE_IV, 0x8000_0000_0000_0000, 64, 4, 0),
        (NONSTANDARD_CV, u64::MAX, 0, 64, 2),
    ][index];
    Ok(AssignmentInput {
        context: CompressionContext::new(cv, counter, length, flags)?,
        block: MessageBlock(patterns[pattern]),
        expected: reference_output(index)?,
    })
}

pub(in crate::component) fn inputs(
    count: usize,
) -> TestResult<Vec<AssignmentInput>> {
    (0..count).map(|index| reference_case(index % 8)).collect()
}
