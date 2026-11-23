use b_spartan_core::{CodecError, CodecLimits, TowerBytes};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn budget(bytes: usize, allocation: usize) -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes,
        allocation,
        work: 4096,
    })
}

#[test]
fn prefix_matches_literal_tower_fields_and_exact_transfer_count() -> TestResult
{
    for rounds in [0, 2] {
        let mut bytes = 1_u32.to_le_bytes().to_vec();
        for field in 0..129 + 2 * rounds {
            bytes.extend_from_slice(&u128::try_from(field)?.to_le_bytes());
        }
        let mut shared = budget(bytes.len(), 8192);
        let proof = read_prefix(&bytes, rounds, &mut shared)?;
        assert_eq!(proof.tensor.rows().len(), 128);
        assert_eq!(proof.sumcheck.num_rounds(), rounds);
        assert!(proof.successor.is_none());
        assert!(proof.sumcheck.pow_witnesses.is_empty());
        for (index, &value) in proof.tensor.rows().iter().enumerate() {
            assert_eq!(
                <[u8; 16]>::from(TowerBytes::from(value)),
                u128::try_from(index)?.to_le_bytes()
            );
        }
        for (index, pair) in
            proof.sumcheck.polynomial_evaluations.iter().enumerate()
        {
            for (offset, &value) in pair.iter().enumerate() {
                assert_eq!(
                    <[u8; 16]>::from(TowerBytes::from(value)),
                    u128::try_from(128 + 2 * index + offset)?.to_le_bytes()
                );
            }
        }
        assert_eq!(
            <[u8; 16]>::from(TowerBytes::from(proof.final_eval)),
            u128::try_from(128 + 2 * rounds)?.to_le_bytes()
        );
        assert!(matches!(
            shared.charge(CodecResource::Bytes, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Bytes,
                requested: 1,
                remaining: 0,
            })
        ));
        let mut encoded = vec![0; bytes.len()];
        let mut shared = budget(bytes.len(), 0);
        let mut writer = CodecWriter::new(&mut encoded, &mut shared);
        write_prefix(&proof, &mut writer)?;
        writer.finish()?;
        assert_eq!(encoded, bytes);
    }
    Ok(())
}

#[test]
fn revision_and_tensor_truncation_reject_without_allocation() -> TestResult {
    let mut shared = budget(4, 0);
    assert!(matches!(
        read_prefix(&2_u32.to_le_bytes(), 0, &mut shared),
        Err(RingCodecError::Revision { actual: 2 })
    ));
    shared.charge(CodecResource::Allocation, 0)?;
    let mut shared = budget(4, 0);
    assert!(matches!(
        read_prefix(&1_u32.to_le_bytes(), 0, &mut shared),
        Err(RingCodecError::Codec(CodecError::Truncated {
            needed: 2048,
            remaining: 0,
        }))
    ));
    assert!(matches!(
        shared.charge(CodecResource::Work, 0),
        Err(CodecError::Failed)
    ));
    Ok(())
}

#[test]
fn prefix_rejects_missing_round_pair_and_trailing_bytes() -> TestResult {
    let mut bytes = vec![0; 2068];
    bytes[..4].copy_from_slice(&1_u32.to_le_bytes());
    assert!(matches!(
        read_prefix(&bytes, 1, &mut budget(bytes.len(), 8192)),
        Err(RingCodecError::Codec(CodecError::Truncated {
            needed: 32,
            remaining: 16,
        }))
    ));
    read_prefix(&bytes, 0, &mut budget(bytes.len(), 8192))?;
    bytes.push(0);
    assert!(matches!(
        read_prefix(&bytes, 0, &mut budget(bytes.len(), 8192)),
        Err(RingCodecError::Codec(CodecError::TrailingBytes {
            remaining: 1,
        }))
    ));
    Ok(())
}
