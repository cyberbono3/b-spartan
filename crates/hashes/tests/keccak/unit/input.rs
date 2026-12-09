use super::*;
use crate::keccak::test_support::TestResult;
use crate::keccak::test_support::fixtures::reference_cases;
use crate::keccak::test_support::oracle::permute;

#[test]
fn fixed_vectors_match_pinned_raw_permutation() -> TestResult {
    for case in reference_cases()? {
        let input = IncomingState::from(case.input);
        let expected = ExpectedState::from(case.expected);
        assert_eq!(permute(input.0), expected.0);
    }
    Ok(())
}

#[test]
fn demo_inputs_match_qualified_frozen_vectors() -> TestResult {
    for (actual, frozen) in default_inputs()[0].0.iter().zip(reference_cases()?)
    {
        assert_eq!(actual.incoming, IncomingState::from(frozen.input));
        assert_eq!(actual.expected, ExpectedState::from(frozen.expected));
    }
    Ok(())
}

#[test]
fn exact_state_byte_boundaries_are_little_endian() -> TestResult {
    let mut raw = [0; 200];
    for (byte, value) in raw.iter_mut().zip(0_u8..) {
        *byte = value;
    }
    let incoming = IncomingState::try_from(raw.as_slice())?;
    let expected = ExpectedState::try_from(raw.as_slice())?;
    assert_eq!(incoming.0[0], 0x0706_0504_0302_0100);
    assert_eq!(incoming.0[24], 0xc7c6_c5c4_c3c2_c1c0);
    assert_eq!(incoming.0, expected.0);
    assert_eq!(<[u8; 200]>::from(&expected), raw);
    for length in [0, 1, 199, 201, 400] {
        let bytes = vec![0; length];
        assert!(
            matches!(IncomingState::try_from(bytes.as_slice()), Err(KeccakError::StateLength { actual }) if actual == length)
        );
        assert!(
            matches!(ExpectedState::try_from(bytes.as_slice()), Err(KeccakError::StateLength { actual }) if actual == length)
        );
    }
    Ok(())
}

#[test]
fn public_bits_preserve_slot_endpoint_lane_and_bit_order() -> TestResult {
    let input = default_inputs()[0];
    let public = input.public_bits();
    let cases = reference_cases()?;
    assert_eq!(public.len(), 9_600);
    for (index, actual) in public.iter().enumerate() {
        let case = &cases[index / 3200];
        let offset = index % 3200;
        let expected = if offset < 1600 {
            case.input[offset / 8]
        } else {
            case.expected[(offset - 1600) / 8]
        };
        assert_eq!(*actual, (expected >> (offset % 8)) & 1);
    }
    Ok(())
}
