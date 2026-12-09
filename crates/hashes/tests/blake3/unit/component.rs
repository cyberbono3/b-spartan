use crate::test_support::frontend::{
    AssignmentBits, CheckError, check_rows, same_circuit_rows,
};
use b_spartan::r1cs::{CircuitDimensions, FrontendError, FrontendQuantity};
use b_spartan::r1cs::{FrontendLimits, Statement, WitnessBatch};
use b_spartan_core::{CodecError, CodecLimits};

use super::input::fixtures::{TestResult, budget, inputs, limits};
use super::*;

fn statement<'a>(
    program: &'a CompressionProgram,
    batch: &'a GeneratedBatch,
    limits: &ExampleLimits,
    budget: &mut CodecBudget,
) -> Result<Statement<'a>, FrontendError> {
    Statement::new(
        &program.circuit,
        StatementInput {
            batch_size: batch.private_bytes.len() / PRIVATE_BYTES,
            public_bits: &batch.public_bits,
            batch_identity: BatchIdentity::from(
                b"blake3-component-v1".as_slice(),
            ),
        },
        &limits.frontend,
        budget,
    )
}

fn dense_assignment(
    batch: &GeneratedBatch,
    instance: usize,
) -> Result<Vec<u8>, CheckError> {
    AssignmentBits::new(
        CircuitDimensions {
            rows: ROWS,
            public_bits: PUBLIC_BITS,
            private_bits: PRIVATE_BITS,
        },
        &batch.public_bits
            [instance * PUBLIC_BITS..(instance + 1) * PUBLIC_BITS],
        &batch.private_bytes
            [instance * PRIVATE_BYTES..(instance + 1) * PRIVATE_BYTES],
    )
    .map(|bits| bits.expanded())
}

fn is_live_limit<T>(result: &Result<T, Blake3Error>) -> bool {
    matches!(
        result,
        Err(Blake3Error::LiveLimit { .. }
            | Blake3Error::Frontend(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            }))
    )
}

#[test]
fn circuit_shape_nonzeros_and_identity_are_deterministic() -> TestResult {
    let first = CompressionProgram::build(&limits(), &mut budget())?;
    let second = CompressionProgram::build(&limits(), &mut budget())?;
    let dimensions = first.circuit.dimensions();
    assert_eq!(dimensions.rows, 28_848);
    assert_eq!(dimensions.public_bits, 896);
    assert_eq!(dimensions.private_bits, 28_848);
    let counts = same_circuit_rows(&first.circuit, &second.circuit)?;
    assert_eq!(counts, [86_100, 38_928, 20_496]);
    assert_eq!(first.circuit.nonzeros(), 145_524);
    assert_eq!(first.circuit.digest(), second.circuit.digest());
    Ok(())
}

#[test]
fn all_supported_batch_geometries_satisfy_the_real_frontend() -> TestResult {
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    for count in [1_usize, 2, 3, 5, 9, 16] {
        let cases = inputs(count)?;
        let generated = program.generate(&cases, &limits, &mut budget())?;
        assert_eq!(generated.public_bits.len(), count * 896);
        assert_eq!(generated.private_bytes.len(), count * 3_606);
        program.check_relation(
            &generated,
            b"batch-v1",
            &limits,
            &mut budget(),
        )?;
        let statement =
            statement(&program, &generated, &limits, &mut budget())?;
        let shape = statement.shape().dimensions();
        assert_eq!(shape.batch_size, count.next_power_of_two());
        assert_eq!(shape.rows, 32_768);
        assert_eq!(shape.half_width, 32_768);
        assert_eq!(shape.columns, 65_536);
        assert_eq!(shape.packed_elements, 256 * count.next_power_of_two());
        assert_eq!(shape.d_x, 15);
        assert_eq!(shape.d_y, 16);
        assert_eq!(shape.n_p, 8 + count.next_power_of_two().ilog2());
        assert!(std::ptr::eq(
            statement.circuit(),
            &raw const program.circuit
        ));
        for (packed, input) in generated
            .private_bytes
            .as_chunks::<PRIVATE_BYTES>()
            .0
            .iter()
            .zip(&cases)
        {
            assert_eq!(&packed[..64], &input.block.0);
        }
    }
    Ok(())
}

#[test]
fn generation_rejects_false_expected_output_and_recovers() -> TestResult {
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let mut cases = inputs(1)?;
    let accepted = program.generate(&cases, &limits, &mut budget())?;
    cases[0].expected.0[15] ^= 1;
    assert!(matches!(
        program.generate(&cases, &limits, &mut budget()),
        Err(Blake3Error::OutputMismatch { word: 15, .. })
    ));
    cases[0].expected.0[15] ^= 1;
    let recovered = program.generate(&cases, &limits, &mut budget())?;
    assert_eq!(accepted.private_bytes, recovered.private_bytes);
    assert_eq!(accepted.public_bits, recovered.public_bits);
    Ok(())
}

#[test]
fn every_public_output_bit_is_constrained() -> TestResult {
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let mut generated =
        program.generate(&inputs(1)?, &limits, &mut budget())?;
    program.check_relation(&generated, b"outputs", &limits, &mut budget())?;
    for bit in 0..512 {
        generated.public_bits[384 + bit] ^= 1;
        assert!(matches!(
            program.check_relation(&generated, b"outputs", &limits, &mut budget()),
            Err(Blake3Error::Frontend(FrontendError::Unsatisfied { instance: 0, row }))
                if row == ROWS - 512 + bit
        ));
        generated.public_bits[384 + bit] ^= 1;
    }
    program.check_relation(&generated, b"outputs", &limits, &mut budget())?;
    Ok(())
}

#[test]
fn changed_message_sum_carry_and_xor_reach_their_constraints() -> TestResult {
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let mut generated =
        program.generate(&inputs(1)?, &limits, &mut budget())?;
    program.check_relation(&generated, b"wires", &limits, &mut budget())?;
    for (slot, expected_row) in [(0, 63), (512, 0), (544, 1), (638, 126)] {
        generated.private_bytes[slot / 8] ^= 1 << (slot % 8);
        assert!(matches!(
            program.check_relation(&generated, b"wires", &limits, &mut budget()),
            Err(Blake3Error::Frontend(FrontendError::Unsatisfied { instance: 0, row }))
                if row == expected_row
        ));
        generated.private_bytes[slot / 8] ^= 1 << (slot % 8);
    }
    program.check_relation(&generated, b"wires", &limits, &mut budget())?;
    Ok(())
}

#[test]
fn batch_bounds_and_frontend_shapes_fail_closed() -> TestResult {
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    assert!(matches!(
        program.generate(&[], &limits, &mut budget()),
        Err(Blake3Error::BatchSize { actual: 0, .. })
    ));
    assert!(matches!(
        program.generate(&inputs(17)?, &limits, &mut budget()),
        Err(Blake3Error::BatchSize {
            actual: 17,
            maximum: 16
        })
    ));
    let mut generated =
        program.generate(&inputs(1)?, &limits, &mut budget())?;
    generated.public_bits[0] = 2;
    assert!(matches!(
        program.check_relation(&generated, b"shape", &limits, &mut budget()),
        Err(Blake3Error::Frontend(FrontendError::NonBit {
            quantity: FrontendQuantity::PublicBits,
            index: 0,
            value: 2
        }))
    ));
    generated.public_bits[0] = 1;
    assert!(generated.public_bits.pop().is_some());
    assert!(matches!(
        program.check_relation(&generated, b"shape", &limits, &mut budget()),
        Err(Blake3Error::Frontend(FrontendError::Count {
            quantity: FrontendQuantity::PublicBits,
            ..
        }))
    ));
    Ok(())
}

#[test]
fn separately_constructed_statement_rejects_witness_association() -> TestResult
{
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let generated = program.generate(&inputs(1)?, &limits, &mut budget())?;
    let first = statement(&program, &generated, &limits, &mut budget())?;
    let second = statement(&program, &generated, &limits, &mut budget())?;
    let witness = WitnessBatch::new(
        &first,
        &generated.private_bytes,
        &limits.frontend,
        &mut budget(),
    )?;
    first.check_relation(&witness, &limits.frontend, &mut budget())?;
    assert!(matches!(
        second.check_relation(&witness, &limits.frontend, &mut budget()),
        Err(FrontendError::WitnessMismatch)
    ));
    Ok(())
}

#[test]
fn independently_expanded_dense_rows_agree_with_sparse_evaluation() -> TestResult
{
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let generated = program.generate(&inputs(2)?, &limits, &mut budget())?;
    program.check_relation(&generated, b"dense", &limits, &mut budget())?;
    for instance in 0..2 {
        let assignment = dense_assignment(&generated, instance)?;
        let rows = (0..128)
            .chain((128..ROWS - 512).step_by(307))
            .chain((ROWS - 512..ROWS).step_by(31));
        check_rows(&program.circuit, &assignment, instance, rows)?;
    }
    Ok(())
}

#[test]
fn exact_construction_and_generation_peaks_include_external_storage()
-> TestResult {
    let mut limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    limits.max_live_bytes = program.build_peak_bytes;
    let digest = program.circuit.digest();
    drop(program);
    let exact = CompressionProgram::build(&limits, &mut budget())?;
    assert_eq!(exact.circuit.digest(), digest);
    drop(exact);
    limits.max_live_bytes -= 1;
    assert!(is_live_limit(&CompressionProgram::build(
        &limits,
        &mut budget()
    )));
    limits.max_live_bytes += 1;
    limits.external_live_bytes = 1;
    assert!(is_live_limit(&CompressionProgram::build(
        &limits,
        &mut budget()
    )));
    limits = self::limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let cases = inputs(3)?;
    let generated = program.generate(&cases, &limits, &mut budget())?;
    limits.max_live_bytes = generated.generation_peak_bytes;
    drop(generated);
    let exact = program.generate(&cases, &limits, &mut budget())?;
    assert_eq!(exact.private_bytes.len(), 3 * PRIVATE_BYTES);
    program.check_relation(&exact, b"exact", &limits, &mut budget())?;
    drop(exact);
    limits.external_live_bytes = 1;
    assert!(is_live_limit(&program.generate(
        &cases,
        &limits,
        &mut budget()
    )));
    Ok(())
}

#[test]
fn retained_capacity_slack_is_charged_before_relation_checking() -> TestResult {
    let mut limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let mut generated =
        program.generate(&inputs(1)?, &limits, &mut budget())?;
    let identity = b"slack";
    let live = program.storage_bytes()?
        + size_of::<GeneratedBatch>()
        + size_of::<RelationRequest<'_>>()
        + size_of::<Statement<'_>>()
        + size_of::<WitnessBatch<'_>>()
        + size_of::<[FrontendLimits; 2]>()
        + generated.public_bits.capacity()
        + generated.private_bytes.capacity()
        + identity.len();
    limits.max_live_bytes = live;
    program.check_relation(&generated, identity, &limits, &mut budget())?;
    generated.public_bits.try_reserve_exact(
        generated.public_bits.capacity() + 64 - generated.public_bits.len(),
    )?;
    assert!(is_live_limit(&program.check_relation(
        &generated,
        identity,
        &limits,
        &mut budget()
    )));
    limits.max_live_bytes += generated.public_bits.capacity() - PUBLIC_BITS;
    program.check_relation(&generated, identity, &limits, &mut budget())?;
    limits.max_live_bytes -= 1;
    assert!(is_live_limit(&program.check_relation(
        &generated,
        identity,
        &limits,
        &mut budget()
    )));
    Ok(())
}

#[test]
fn current_frontend_limits_reject_before_an_empty_allocation_budget()
-> TestResult {
    let mut limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    limits.frontend.layout.max_rows = ROWS - 1;
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 2_000_000_000,
    });
    assert!(matches!(
        CompressionProgram::build(&limits, &mut shared),
        Err(Blake3Error::Frontend(FrontendError::Layout(
            b_spartan_core::LayoutError::LimitExceeded {
                quantity: b_spartan_core::LayoutQuantity::Rows,
                ..
            }
        )))
    ));
    shared.charge(CodecResource::Work, 0)?;
    assert!(matches!(
        program.generate(&inputs(1)?, &limits, &mut shared),
        Err(Blake3Error::Frontend(FrontendError::Layout(
            b_spartan_core::LayoutError::LimitExceeded {
                quantity: b_spartan_core::LayoutQuantity::Rows,
                ..
            }
        )))
    ));
    shared.charge(CodecResource::Work, 0)?;
    Ok(())
}

#[test]
fn generation_rechecks_current_circuit_size_limit() -> TestResult {
    let mut limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let cases = inputs(1)?;
    limits.frontend.max_circuit_bytes = CIRCUIT_BYTES - 1;
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 2_000_000_000,
    });
    assert!(matches!(
        program.generate(&cases, &limits, &mut shared),
        Err(Blake3Error::Frontend(FrontendError::Limit {
            quantity: FrontendQuantity::CircuitBytes,
            actual: CIRCUIT_BYTES,
            limit,
        })) if limit == CIRCUIT_BYTES - 1
    ));
    shared.charge(CodecResource::Work, 0)?;
    limits.frontend.max_circuit_bytes = CIRCUIT_BYTES;
    program.generate(&cases, &limits, &mut budget())?;
    Ok(())
}

#[test]
fn private_length_and_generator_work_failure_are_distinct() -> TestResult {
    let limits = limits();
    let program = CompressionProgram::build(&limits, &mut budget())?;
    let cases = inputs(1)?;
    let mut generated = program.generate(&cases, &limits, &mut budget())?;
    assert!(generated.private_bytes.pop().is_some());
    assert!(
        matches!(program.check_relation(&generated, b"private", &limits, &mut budget()),
            Err(Blake3Error::Frontend(FrontendError::Count { quantity: FrontendQuantity::PrivateBytes, expected: PRIVATE_BYTES, actual })) if actual == PRIVATE_BYTES - 1
        )
    );
    let mut exhausted = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 1_000_000,
        work: 0,
    });
    assert!(matches!(
        program.generate(&cases, &limits, &mut exhausted),
        Err(Blake3Error::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    assert!(matches!(
        exhausted.charge(CodecResource::Work, 0),
        Err(CodecError::Failed)
    ));
    program.generate(&cases, &limits, &mut budget())?;
    Ok(())
}
