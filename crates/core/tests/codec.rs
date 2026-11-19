use std::error::Error;

use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecReader,
    CodecResource, CodecWriter,
};
use p3_binary_field::TowerLevel;

#[path = "codec/properties.rs"]
mod properties;

type TestResult = Result<(), Box<dyn Error>>;

const UNBOUNDED: CodecLimits = CodecLimits {
    bytes: usize::MAX,
    allocation: usize::MAX,
    work: usize::MAX,
};
const FIELD_BITS: u128 = 0x8000_0000_0000_0001_8877_6655_4433_2211;
const DIGEST: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const PRIMITIVES: [u8; 60] = [
    0x12, 0x34, 0x56, 0x78, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x80, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
    0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const PACKET: [u8; 36] = [
    0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44,
    0x55, 0x66, 0x77, 0x88, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
];
const PACKET_LIMITS: CodecLimits = CodecLimits {
    bytes: 36,
    allocation: 32,
    work: 38,
};

fn read_fields(
    reader: &mut CodecReader<'_, '_>,
    count: u64,
) -> Result<Vec<BinaryField128>, CodecError> {
    let mut values = reader.allocate(count, 2, 16)?;
    for _ in 0..count {
        values.push(reader.read_field()?);
    }
    Ok(values)
}

fn decode_packet(
    input: &[u8],
    budget: &mut CodecBudget,
) -> Result<Vec<BinaryField128>, CodecError> {
    let mut reader = CodecReader::new(input, budget);
    let count = u64::from(reader.read_u32()?);
    let values = read_fields(&mut reader, count)?;
    reader.finish()?;
    Ok(values)
}

#[test]
fn primitive_bytes_match_independent_literals() -> TestResult {
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 60,
        allocation: 0,
        work: 60,
    });
    let mut reader = CodecReader::new(&PRIMITIVES, &mut budget);
    assert_eq!(reader.read_u32()?, 0x7856_3412);
    assert_eq!(reader.read_u64()?, 0x0123_4567_89ab_cdef);
    assert_eq!(reader.read_field()?.to_repr(), FIELD_BITS);
    assert_eq!(reader.read_digest()?, DIGEST);
    reader.finish()?;

    let mut output = [0xa5; 60];
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 60,
        allocation: 0,
        work: 60,
    });
    let mut writer = CodecWriter::new(&mut output, &mut budget);
    writer.write_u32(0x7856_3412)?;
    writer.write_u64(0x0123_4567_89ab_cdef)?;
    writer.write_field(BinaryField128::from_repr(FIELD_BITS))?;
    writer.write_digest(&DIGEST)?;
    writer.finish()?;
    assert_eq!(output, PRIMITIVES);
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn every_primitive_truncation_boundary_rejects() -> TestResult {
    for remaining in 0..4 {
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut reader =
            CodecReader::new(&PRIMITIVES[..remaining], &mut budget);
        assert!(
            matches!(reader.read_u32(), Err(CodecError::Truncated { needed: 4, remaining: actual }) if actual == remaining)
        );
    }
    for remaining in 0..8 {
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut reader =
            CodecReader::new(&PRIMITIVES[..remaining], &mut budget);
        assert!(
            matches!(reader.read_u64(), Err(CodecError::Truncated { needed: 8, remaining: actual }) if actual == remaining)
        );
    }
    for remaining in 0..16 {
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut reader =
            CodecReader::new(&PRIMITIVES[..remaining], &mut budget);
        assert!(
            matches!(reader.read_field(), Err(CodecError::Truncated { needed: 16, remaining: actual }) if actual == remaining)
        );
    }
    for remaining in 0..32 {
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut reader =
            CodecReader::new(&PRIMITIVES[..remaining], &mut budget);
        assert!(
            matches!(reader.read_digest(), Err(CodecError::Truncated { needed: 32, remaining: actual }) if actual == remaining)
        );
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn every_primitive_output_boundary_preserves_buffer() -> TestResult {
    for remaining in 0..4 {
        let mut output = [0xa5; 32];
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut writer =
            CodecWriter::new(&mut output[..remaining], &mut budget);
        assert!(
            matches!(writer.write_u32(1), Err(CodecError::OutputTooSmall { needed: 4, remaining: actual }) if actual == remaining)
        );
        assert!(matches!(writer.finish(), Err(CodecError::Failed)));
        assert_eq!(output, [0xa5; 32]);
    }
    for remaining in 0..8 {
        let mut output = [0xa5; 32];
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut writer =
            CodecWriter::new(&mut output[..remaining], &mut budget);
        assert!(
            matches!(writer.write_u64(1), Err(CodecError::OutputTooSmall { needed: 8, remaining: actual }) if actual == remaining)
        );
        assert!(matches!(writer.finish(), Err(CodecError::Failed)));
        assert_eq!(output, [0xa5; 32]);
    }
    for remaining in 0..16 {
        let mut output = [0xa5; 32];
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut writer =
            CodecWriter::new(&mut output[..remaining], &mut budget);
        assert!(
            matches!(writer.write_field(BinaryField128::from_repr(1)), Err(CodecError::OutputTooSmall { needed: 16, remaining: actual }) if actual == remaining)
        );
        assert!(matches!(writer.finish(), Err(CodecError::Failed)));
        assert_eq!(output, [0xa5; 32]);
    }
    for remaining in 0..32 {
        let mut output = [0xa5; 32];
        let mut budget = CodecBudget::new(UNBOUNDED);
        let mut writer =
            CodecWriter::new(&mut output[..remaining], &mut budget);
        assert!(
            matches!(writer.write_digest(&DIGEST), Err(CodecError::OutputTooSmall { needed: 32, remaining: actual }) if actual == remaining)
        );
        assert!(matches!(writer.finish(), Err(CodecError::Failed)));
        assert_eq!(output, [0xa5; 32]);
    }
    Ok(())
}

#[test]
fn each_resource_accepts_exact_and_rejects_one_more() -> TestResult {
    for resource in [
        CodecResource::Bytes,
        CodecResource::Allocation,
        CodecResource::Work,
    ] {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 7,
            allocation: 7,
            work: 7,
        });
        budget.charge(resource, 7)?;
        budget.charge(resource, 0)?;
        assert!(
            matches!(budget.charge(resource, 1), Err(CodecError::ResourceLimit { resource: actual, requested: 1, remaining: 0 }) if actual == resource)
        );
        assert!(matches!(
            budget.charge(resource, 0),
            Err(CodecError::Failed)
        ));
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn transfers_enforce_bytes_and_work_before_writing() -> TestResult {
    for (limits, resource) in [
        (
            CodecLimits {
                bytes: 3,
                allocation: 0,
                work: 4,
            },
            CodecResource::Bytes,
        ),
        (
            CodecLimits {
                bytes: 4,
                allocation: 0,
                work: 3,
            },
            CodecResource::Work,
        ),
    ] {
        let mut budget = CodecBudget::new(limits);
        let mut output = [0xa5; 4];
        let mut writer = CodecWriter::new(&mut output, &mut budget);
        assert!(
            matches!(writer.write_u32(1), Err(CodecError::ResourceLimit { resource: actual, requested: 4, remaining: 3 }) if actual == resource)
        );
        assert!(matches!(writer.finish(), Err(CodecError::Failed)));
        assert_eq!(output, [0xa5; 4]);
    }
    for (limits, resource) in [
        (
            CodecLimits {
                bytes: 3,
                allocation: 0,
                work: 4,
            },
            CodecResource::Bytes,
        ),
        (
            CodecLimits {
                bytes: 4,
                allocation: 0,
                work: 3,
            },
            CodecResource::Work,
        ),
    ] {
        let mut budget = CodecBudget::new(limits);
        let mut reader = CodecReader::new(&PRIMITIVES[..4], &mut budget);
        assert!(
            matches!(reader.read_u32(), Err(CodecError::ResourceLimit { resource: actual, requested: 4, remaining: 3 }) if actual == resource)
        );
        assert!(matches!(reader.finish(), Err(CodecError::Failed)));
    }
    Ok(())
}

#[test]
fn nested_and_sibling_decoders_share_exact_allowances() -> TestResult {
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 72,
        allocation: 64,
        work: 76,
    });
    for _ in 0..2 {
        let values = decode_packet(&PACKET, &mut budget)?;
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].to_repr(), 1);
        assert_eq!(values[1].to_repr(), FIELD_BITS);
    }
    assert!(matches!(
        decode_packet(&PACKET, &mut budget),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Bytes,
            requested: 4,
            remaining: 0
        })
    ));
    Ok(())
}

#[test]
fn dropped_allocations_do_not_refund_sibling_allowances() -> TestResult {
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 8,
        work: 4,
    });
    let values = budget.allocate::<u32>(2, 2)?;
    assert!(values.is_empty());
    assert!(values.capacity() >= 2);
    drop(values);
    assert!(matches!(
        budget.allocate::<u32>(2, 2),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested: 8,
            remaining: 0
        })
    ));

    let mut budget = CodecBudget::new(CodecLimits {
        allocation: 31,
        ..PACKET_LIMITS
    });
    assert!(matches!(
        decode_packet(&PACKET, &mut budget),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested: 32,
            remaining: 31
        })
    ));
    let mut budget = CodecBudget::new(CodecLimits {
        work: 37,
        ..PACKET_LIMITS
    });
    assert!(matches!(
        decode_packet(&PACKET, &mut budget),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 16,
            remaining: 15
        })
    ));
    Ok(())
}

#[test]
fn count_caps_precede_input_checks_and_allocation() -> TestResult {
    let mut budget = CodecBudget::new(PACKET_LIMITS);
    assert_eq!(decode_packet(&PACKET, &mut budget)?.len(), 2);
    for count in [3, u64::MAX] {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        let mut reader = CodecReader::new(&[], &mut budget);
        assert!(
            matches!(reader.allocate::<u8>(count, 2, 1), Err(CodecError::CountLimit { count: actual, maximum: 2 }) if actual == count)
        );
        assert!(matches!(reader.finish(), Err(CodecError::Failed)));
    }
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 0,
    });
    let mut reader = CodecReader::new(&[], &mut budget);
    assert!(matches!(
        reader.allocate::<u64>(1_000_000, 1_000_000, 8),
        Err(CodecError::Truncated {
            needed: 8_000_000,
            remaining: 0
        })
    ));
    Ok(())
}

#[test]
fn minimum_wire_check_precedes_reservation_and_charges_no_bytes() -> TestResult
{
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 4,
        allocation: 4,
        work: 5,
    });
    let mut reader = CodecReader::new(&PRIMITIVES[..4], &mut budget);
    let mut values = reader.allocate::<u32>(1, 1, 4)?;
    values.push(reader.read_u32()?);
    assert_eq!(values, [0x7856_3412]);
    reader.finish()?;
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 0,
    });
    let mut reader = CodecReader::new(&PRIMITIVES[..3], &mut budget);
    assert!(matches!(
        reader.allocate::<u32>(1, 1, 4),
        Err(CodecError::Truncated {
            needed: 4,
            remaining: 3
        })
    ));
    Ok(())
}

#[test]
fn typed_counts_and_reservations_use_the_same_caps() -> TestResult {
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 2,
    });
    assert_eq!(budget.count(2, 2)?, 2);
    assert!(matches!(
        budget.count(1, 2),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 1,
            remaining: 0
        })
    ));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 8,
        work: 2,
    });
    assert!(budget.allocate::<u32>(2, 2)?.is_empty());
    assert!(matches!(
        budget.charge(CodecResource::Allocation, 1),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested: 1,
            remaining: 0
        })
    ));
    let mut budget = CodecBudget::new(UNBOUNDED);
    assert!(matches!(
        budget.count(3, 2),
        Err(CodecError::CountLimit {
            count: 3,
            maximum: 2
        })
    ));
    let mut budget = CodecBudget::new(UNBOUNDED);
    assert!(matches!(
        budget.allocate::<u32>(3, 2),
        Err(CodecError::CountLimit {
            count: 3,
            maximum: 2
        })
    ));
    Ok(())
}

#[test]
fn zero_sized_elements_and_empty_operations_still_charge_work() -> TestResult {
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 3,
    });
    let mut reader = CodecReader::new(&[], &mut budget);
    assert!(matches!(
        reader.allocate::<()>(1_000_000, 1_000_000, 0),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 1_000_000,
            remaining: 3
        })
    ));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 3,
    });
    let mut reader = CodecReader::new(&[], &mut budget);
    let values = reader.allocate::<()>(3, 3, 0)?;
    assert!(values.is_empty());
    assert!(matches!(
        reader.allocate::<()>(1, 3, 0),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 1,
            remaining: 0
        })
    ));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 1,
    });
    assert!(budget.allocate::<()>(0, 0)?.is_empty());
    assert!(matches!(
        budget.count(0, 0),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 1,
            remaining: 0
        })
    ));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 1,
    });
    let mut reader = CodecReader::new(&[], &mut budget);
    assert_eq!(reader.read_bytes(0)?, &[]);
    assert!(matches!(
        reader.read_bytes(0),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 1,
            remaining: 0
        })
    ));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 1,
    });
    let mut writer = CodecWriter::new(&mut [], &mut budget);
    writer.write_bytes(&[])?;
    assert!(matches!(
        writer.write_bytes(&[]),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 1,
            remaining: 0
        })
    ));
    Ok(())
}

#[test]
fn size_and_offset_overflow_reject_without_large_allocations() -> TestResult {
    let maximum = u64::try_from(usize::MAX)?;
    let mut budget = CodecBudget::new(UNBOUNDED);
    assert!(matches!(
        budget.allocate::<[u8; 2]>(maximum, maximum),
        Err(CodecError::SizeOverflow)
    ));
    let mut budget = CodecBudget::new(UNBOUNDED);
    let mut reader = CodecReader::new(&[], &mut budget);
    assert!(matches!(
        reader.allocate::<u8>(2, 2, usize::MAX),
        Err(CodecError::SizeOverflow)
    ));
    let mut budget = CodecBudget::new(UNBOUNDED);
    let mut reader = CodecReader::new(&[1], &mut budget);
    assert_eq!(reader.read_bytes(1)?, &[1]);
    assert!(matches!(
        reader.read_bytes(usize::MAX),
        Err(CodecError::SizeOverflow)
    ));
    Ok(())
}

#[test]
fn platform_count_conversion_and_capacity_failure_are_checked() -> TestResult {
    for count in [u64::from(u32::MAX) + 1, u64::MAX] {
        let mut budget = CodecBudget::new(UNBOUNDED);
        if let Ok(expected) = usize::try_from(count) {
            assert_eq!(budget.count(count, u64::MAX)?, expected);
        } else {
            assert!(matches!(
                budget.count(count, u64::MAX),
                Err(CodecError::CountOverflow { count: actual }) if actual == count
            ));
            assert!(matches!(budget.count(0, 0), Err(CodecError::Failed)));
        }
    }
    let bytes = usize::MAX / 2 + 1;
    let count = u64::try_from(bytes)?;
    let mut budget = CodecBudget::new(UNBOUNDED);
    let error = budget
        .allocate::<u8>(count, count)
        .err()
        .ok_or("expected capacity failure")?;
    assert!(
        matches!(error, CodecError::Allocation { bytes: actual, .. } if actual == bytes)
    );
    assert!(error.source().is_some());
    assert!(matches!(budget.count(0, 0), Err(CodecError::Failed)));
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn reader_failure_persists_across_every_operation_and_new_borrowers()
-> TestResult {
    let mut budget = CodecBudget::new(UNBOUNDED);
    let mut reader = CodecReader::new(&[], &mut budget);
    assert!(matches!(
        reader.read_u32(),
        Err(CodecError::Truncated {
            needed: 4,
            remaining: 0
        })
    ));
    assert!(matches!(reader.read_bytes(0), Err(CodecError::Failed)));
    assert!(matches!(reader.read_u32(), Err(CodecError::Failed)));
    assert!(matches!(reader.read_u64(), Err(CodecError::Failed)));
    assert!(matches!(reader.read_field(), Err(CodecError::Failed)));
    assert!(matches!(reader.read_digest(), Err(CodecError::Failed)));
    assert!(matches!(
        reader.allocate::<()>(0, 0, 0),
        Err(CodecError::Failed)
    ));
    assert!(matches!(reader.finish(), Err(CodecError::Failed)));
    assert!(matches!(budget.count(0, 0), Err(CodecError::Failed)));
    assert!(matches!(
        budget.allocate::<()>(0, 0),
        Err(CodecError::Failed)
    ));
    assert!(matches!(
        budget.charge(CodecResource::Bytes, 0),
        Err(CodecError::Failed)
    ));
    assert!(matches!(
        CodecReader::new(&[], &mut budget).finish(),
        Err(CodecError::Failed)
    ));
    assert!(matches!(
        CodecWriter::new(&mut [], &mut budget).finish(),
        Err(CodecError::Failed)
    ));
    Ok(())
}

#[test]
fn writer_failure_preserves_completed_prefix_and_persists() -> TestResult {
    let mut budget = CodecBudget::new(UNBOUNDED);
    let mut output = [0xa5; 5];
    let mut writer = CodecWriter::new(&mut output, &mut budget);
    writer.write_u32(0x7856_3412)?;
    assert!(matches!(
        writer.write_u32(1),
        Err(CodecError::OutputTooSmall {
            needed: 4,
            remaining: 1
        })
    ));
    assert!(matches!(writer.write_bytes(&[]), Err(CodecError::Failed)));
    assert!(matches!(writer.write_u64(1), Err(CodecError::Failed)));
    assert!(matches!(
        writer.write_field(BinaryField128::from_repr(1)),
        Err(CodecError::Failed)
    ));
    assert!(matches!(
        writer.write_digest(&DIGEST),
        Err(CodecError::Failed)
    ));
    assert!(matches!(writer.finish(), Err(CodecError::Failed)));
    assert_eq!(output, [0x12, 0x34, 0x56, 0x78, 0xa5]);
    Ok(())
}

#[test]
fn finish_requires_exact_consumption_and_latches_failure() -> TestResult {
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 0,
    });
    CodecReader::new(&[], &mut budget).finish()?;
    CodecWriter::new(&mut [], &mut budget).finish()?;
    let mut budget = CodecBudget::new(UNBOUNDED);
    let mut reader = CodecReader::new(&[1, 2], &mut budget);
    assert_eq!(reader.read_bytes(1)?, &[1]);
    assert!(matches!(
        reader.finish(),
        Err(CodecError::TrailingBytes { remaining: 1 })
    ));
    assert!(matches!(budget.count(0, 0), Err(CodecError::Failed)));
    let mut budget = CodecBudget::new(UNBOUNDED);
    let mut output = [0xa5; 2];
    let mut writer = CodecWriter::new(&mut output, &mut budget);
    writer.write_bytes(&[1])?;
    assert!(matches!(
        writer.finish(),
        Err(CodecError::IncompleteOutput { remaining: 1 })
    ));
    assert_eq!(output, [1, 0xa5]);
    assert!(matches!(budget.count(0, 0), Err(CodecError::Failed)));
    Ok(())
}

#[test]
fn deterministic_count_mutations_reject_before_materialization() -> TestResult {
    let mut budget = CodecBudget::new(PACKET_LIMITS);
    assert_eq!(decode_packet(&PACKET, &mut budget)?.len(), 2);
    for bit in 0..32 {
        let mut input = PACKET;
        input[bit / 8] ^= 1 << (bit % 8);
        let mut budget = CodecBudget::new(PACKET_LIMITS);
        let error = decode_packet(&input, &mut budget)
            .err()
            .ok_or("expected mutated count failure")?;
        if bit == 1 {
            assert!(matches!(
                error,
                CodecError::TrailingBytes { remaining: 32 }
            ));
        } else {
            assert!(
                matches!(error, CodecError::CountLimit { count, maximum: 2 } if count == 2 ^ (1_u64 << bit))
            );
        }
        assert!(matches!(budget.count(0, 0), Err(CodecError::Failed)));
    }
    Ok(())
}

#[test]
fn deterministic_payload_mutations_are_valid_field_encodings() -> TestResult {
    for bit in 0..256 {
        let mut input = PACKET;
        input[4 + bit / 8] ^= 1 << (bit % 8);
        let mut expected = [1, FIELD_BITS];
        expected[bit / 128] ^= 1_u128 << (bit % 128);
        let mut budget = CodecBudget::new(PACKET_LIMITS);
        let values = decode_packet(&input, &mut budget)?;
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].to_repr(), expected[0]);
        assert_eq!(values[1].to_repr(), expected[1]);
    }
    Ok(())
}

#[test]
fn deterministic_packet_truncations_and_trailing_byte_reject() -> TestResult {
    let mut budget = CodecBudget::new(PACKET_LIMITS);
    assert_eq!(decode_packet(&PACKET, &mut budget)?.len(), 2);
    for length in 0..36 {
        let mut budget = CodecBudget::new(PACKET_LIMITS);
        let error = decode_packet(&PACKET[..length], &mut budget)
            .err()
            .ok_or("expected truncated packet")?;
        let expected = if length < 4 {
            (4, length)
        } else {
            (32, length - 4)
        };
        assert!(
            matches!(error, CodecError::Truncated { needed, remaining } if (needed, remaining) == expected)
        );
    }
    let mut input = [0; 37];
    input[..36].copy_from_slice(&PACKET);
    let mut budget = CodecBudget::new(PACKET_LIMITS);
    assert!(matches!(
        decode_packet(&input, &mut budget),
        Err(CodecError::TrailingBytes { remaining: 1 })
    ));
    Ok(())
}
