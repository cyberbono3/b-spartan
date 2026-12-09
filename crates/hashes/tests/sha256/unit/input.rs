use super::fixtures::{TestResult, reference_cases};
use super::*;
use sha2::{Digest, Sha256};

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
        assert_eq!(<[u8; 32]>::from(&cases[index].input.expected), expected);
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
