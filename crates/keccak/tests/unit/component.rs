use super::*;
use b_spartan::r1cs::{FrontendError, FrontendQuantity, MatrixId};
use b_spartan_core::{CodecError, CodecLimits};
use sha2::{Digest, Sha256};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn inputs(count: usize) -> Vec<PackedTriple> {
    default_inputs().into_iter().cycle().take(count).collect()
}

fn accepted(count: usize) -> TestResult<(PermutationProgram, GeneratedBatch)> {
    let limits = component_limits();
    let mut budget = component_budget();
    let program = PermutationProgram::build(&limits, &mut budget)?;
    let generated = program.generate(&inputs(count), &limits, &mut budget)?;
    program.check_relation(&generated, b"accepted", &limits, &mut budget)?;
    Ok((program, generated))
}

fn check(
    program: &PermutationProgram,
    batch: &GeneratedBatch,
) -> Result<(), KeccakError> {
    program.check_relation(
        batch,
        b"keccak-component-v1",
        &component_limits(),
        &mut component_budget(),
    )
}

fn zero_assignment_residual(
    circuit: &Circuit,
    row: usize,
    constant: u8,
) -> TestResult<u8> {
    let mut products = [0; 3];
    for (matrix, product) in [MatrixId::A, MatrixId::B, MatrixId::C]
        .into_iter()
        .zip(&mut products)
    {
        *product =
            circuit.row(matrix, row)?.iter().fold(0, |value, &column| {
                value ^ if column == 0 { constant } else { 0 }
            });
    }
    Ok((products[0] & products[1]) ^ products[2])
}

#[test]
fn exact_ledger_and_canonical_rows() -> TestResult {
    let (program, batch) = accepted(1)?;
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(program.circuit.storage_bytes()?, 35_023_088);
        assert_eq!(program.storage_bytes()?, 35_023_096);
        assert_eq!(program.build_peak_bytes, 107_835_392);
        assert_eq!(batch.generation_peak_bytes, 35_184_200);
    }
    assert_eq!(batch.batch_size, 1);
    assert_eq!(zero_assignment_residual(&program.circuit, 0, 1)?, 1);
    let dims = program.circuit.dimensions();
    assert_eq!(
        (dims.rows, dims.public_bits, dims.private_bits),
        (115_200, 9_600, 110_400)
    );
    let mut counts = [0; 3];
    for (matrix, count) in [MatrixId::A, MatrixId::B, MatrixId::C]
        .into_iter()
        .zip(&mut counts)
    {
        for row in 0..ROWS {
            let columns = program.circuit.row(matrix, row)?;
            assert!(columns.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(columns.iter().all(|column| *column < INPUT_COLUMNS));
            *count += columns.len();
        }
    }
    assert_eq!(counts, RAW_ENTRIES);
    assert_eq!(program.circuit.nonzeros(), CANONICAL_NONZEROS);
    assert_eq!(
        program.circuit.encoded_len(&component_limits().frontend)?,
        35_022_900
    );
    Ok(())
}

#[test]
fn supported_batches_share_circuit_and_fit_cumulative_budget() -> TestResult {
    let limits = component_limits();
    let program = PermutationProgram::build(&limits, &mut component_budget())?;
    for count in [1_usize, 2, 3, 5, 9, 16] {
        let mut budget = component_budget();
        let batch = program.generate(&inputs(count), &limits, &mut budget)?;
        program.check_relation(&batch, b"batch", &limits, &mut budget)?;
        let statement = Statement::new(
            &program.circuit,
            StatementInput {
                batch_size: count,
                public_bits: &batch.public_bits,
                batch_identity: BatchIdentity::from(b"shape".as_slice()),
            },
            &limits.frontend,
            &mut budget,
        )?;
        let shape = statement.shape().dimensions();
        assert_eq!(shape.batch_size, count.next_power_of_two());
        assert_eq!(shape.rows, 131_072);
        assert_eq!(shape.half_width, 131_072);
        assert_eq!(shape.columns, 262_144);
        assert_eq!(shape.packed_elements, 1024 * count.next_power_of_two());
        assert_eq!((shape.d_x, shape.d_y), (17, 18));
        assert_eq!(shape.n_p, 10 + count.next_power_of_two().ilog2());
        assert!(std::ptr::eq(
            statement.circuit(),
            &raw const program.circuit
        ));
        assert_eq!(batch.public_bits.len(), count * PUBLIC_BITS);
        assert_eq!(batch.private_bytes.len(), count * PRIVATE_BYTES);
    }
    accepted(16)?;
    Ok(())
}

#[test]
fn public_endpoint_mutations_reach_algebraic_rejection() -> TestResult {
    let (program, mut batch) = accepted(1)?;
    for slot in 0..3 {
        for offset in [0, 1599, 1600, 3199] {
            let bit = slot * 3200 + offset;
            batch.public_bits[bit] ^= 1;
            assert!(matches!(
                check(&program, &batch),
                Err(KeccakError::Frontend(FrontendError::Unsatisfied {
                    instance: 0, row
                })) if row / 38400 == slot
            ));
            batch.public_bits[bit] ^= 1;
        }
    }
    check(&program, &batch)?;
    Ok(())
}

#[test]
fn intermediate_mutations_reach_each_slot_and_round_boundary() -> TestResult {
    let (program, mut batch) = accepted(1)?;
    for slot in 0..3 {
        for round in [0, 11, 22] {
            let bit = slot * 36_800 + round * 1600;
            batch.private_bytes[bit / 8] ^= 1 << (bit % 8);
            assert!(matches!(
                check(&program, &batch),
                Err(KeccakError::Frontend(FrontendError::Unsatisfied {
                    instance: 0, row
                })) if row == slot * 38400 + round * 1600
            ));
            batch.private_bytes[bit / 8] ^= 1 << (bit % 8);
        }
    }
    check(&program, &batch)?;
    Ok(())
}

#[test]
fn slot_contamination_rejects_but_reordered_complete_cases_accept() -> TestResult
{
    let (program, mut batch) = accepted(1)?;
    let (left, right) = batch.private_bytes.split_at_mut(4_600);
    left.swap_with_slice(&mut right[..4_600]);
    assert!(matches!(
        check(&program, &batch),
        Err(KeccakError::Frontend(FrontendError::Unsatisfied {
            instance: 0,
            ..
        }))
    ));
    let mut cases = inputs(1);
    cases[0].0.swap(0, 1);
    let reordered = program.generate(
        &cases,
        &component_limits(),
        &mut component_budget(),
    )?;
    check(&program, &reordered)?;
    assert_ne!(reordered.public_bits, batch.public_bits);
    assert_eq!(reordered.private_bytes, batch.private_bytes);
    Ok(())
}

#[test]
fn instance_contamination_rejects_but_complete_triple_reordering_accepts()
-> TestResult {
    let limits = component_limits();
    let program = PermutationProgram::build(&limits, &mut component_budget())?;
    let mut cases = inputs(2);
    cases[1].0.rotate_left(1);
    let mut batch =
        program.generate(&cases, &limits, &mut component_budget())?;
    check(&program, &batch)?;
    let (first, second) = batch.private_bytes.split_at_mut(PRIVATE_BYTES);
    assert_ne!(first, second);
    first.swap_with_slice(second);
    assert!(matches!(
        check(&program, &batch),
        Err(KeccakError::Frontend(FrontendError::Unsatisfied {
            instance: 0,
            ..
        }))
    ));
    cases.swap(0, 1);
    let reordered =
        program.generate(&cases, &limits, &mut component_budget())?;
    check(&program, &reordered)?;
    assert_ne!(reordered.public_bits, batch.public_bits);
    assert_eq!(reordered.private_bytes, batch.private_bytes);
    Ok(())
}

#[test]
fn invalid_expected_output_and_changed_input_recover() -> TestResult {
    let (program, original) = accepted(1)?;
    let mut cases = inputs(1);
    cases[0].0[1].expected.0[24] ^= 1;
    assert!(matches!(
        program.generate(&cases, &component_limits(), &mut component_budget()),
        Err(KeccakError::OutputMismatch {
            permutation: 1,
            lane: 24,
            ..
        })
    ));
    cases[0].0[1].expected.0[24] ^= 1;
    cases[0].0.rotate_left(1);
    let changed = program.generate(
        &cases,
        &component_limits(),
        &mut component_budget(),
    )?;
    check(&program, &changed)?;
    assert_ne!(changed.private_bytes, original.private_bytes);
    cases[0].0.rotate_right(1);
    let recovered = program.generate(
        &cases,
        &component_limits(),
        &mut component_budget(),
    )?;
    assert_eq!(original.private_bytes, recovered.private_bytes);
    Ok(())
}

#[test]
fn malformed_batches_reject_before_relation() -> TestResult {
    let (program, mut batch) = accepted(1)?;
    for count in [0, 17] {
        assert!(matches!(
            program.generate(&inputs(count), &component_limits(), &mut component_budget()),
            Err(KeccakError::BatchSize { actual, maximum: 16 }) if actual == count
        ));
    }
    batch.public_bits[0] = 2;
    assert!(matches!(
        check(&program, &batch),
        Err(KeccakError::Frontend(FrontendError::NonBit {
            quantity: FrontendQuantity::PublicBits,
            value: 2,
            ..
        }))
    ));
    batch.public_bits[0] = 0;
    assert!(batch.private_bytes.pop().is_some());
    assert!(matches!(
        check(&program, &batch),
        Err(KeccakError::Frontend(FrontendError::Count {
            quantity: FrontendQuantity::PrivateBytes,
            ..
        }))
    ));
    Ok(())
}

#[test]
fn canonical_encoding_has_exact_byte_budget_and_identity() -> TestResult {
    let (program, _) = accepted(1)?;
    let limits = component_limits();
    let encode_budget = |bytes| {
        CodecBudget::new(CodecLimits {
            bytes,
            allocation: CIRCUIT_BYTES,
            work: 200_000_000,
        })
    };
    let mut short = encode_budget(CIRCUIT_BYTES - 1);
    let mut output = encoding_buffer(&mut short)?;
    assert!(matches!(
        program
            .circuit
            .encode_into(&mut output, &limits.frontend, &mut short),
        Err(FrontendError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Bytes,
            ..
        }))
    ));
    assert!(matches!(
        short.charge(CodecResource::Bytes, 0),
        Err(CodecError::Failed)
    ));
    drop(output);
    let mut exact = encode_budget(CIRCUIT_BYTES);
    let mut output = encoding_buffer(&mut exact)?;
    program
        .circuit
        .encode_into(&mut output, &limits.frontend, &mut exact)?;
    assert_eq!(
        format!("{:x}", Sha256::digest(&output)),
        "18037281facfb53e7b8031b5d677ad12c731bb18efd729f9eb6a55e10f2e6255"
    );
    assert_eq!(
        program.circuit.digest().as_bytes(),
        &[
            99, 24, 11, 142, 142, 2, 213, 134, 160, 151, 221, 190, 147, 112,
            148, 172, 40, 9, 199, 34, 235, 145, 0, 213, 80, 8, 203, 166, 177,
            144, 57, 125,
        ]
    );
    let second = PermutationProgram::build(
        &limits.with_external(total(&[
            program.storage_bytes()?,
            output.capacity(),
        ])?)?,
        &mut component_budget(),
    )?;
    assert_eq!(program.circuit.digest(), second.circuit.digest());
    Ok(())
}

fn encoding_buffer(budget: &mut CodecBudget) -> TestResult<Vec<u8>> {
    budget.charge(CodecResource::Work, CIRCUIT_BYTES)?;
    let mut output = budget.allocate::<u8>(
        u64::try_from(CIRCUIT_BYTES)?,
        u64::try_from(CIRCUIT_BYTES)?,
    )?;
    output.resize(CIRCUIT_BYTES, 0);
    Ok(output)
}

#[test]
fn tightened_retained_limits_and_shared_budget_reject() -> TestResult {
    let (program, batch) = accepted(1)?;
    let mut limits = component_limits();
    limits.max_live_bytes = program.storage_bytes()? - 1;
    assert!(matches!(
        program.generate(&inputs(1), &limits, &mut component_budget()),
        Err(KeccakError::LiveLimit { .. })
    ));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 512 * 1024 * 1024,
        work: 1,
    });
    assert!(matches!(
        program.check_relation(
            &batch,
            b"work",
            &component_limits(),
            &mut budget
        ),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    assert!(matches!(
        program.generate(&inputs(1), &component_limits(), &mut budget),
        Err(KeccakError::Codec(CodecError::Failed))
    ));
    check(&program, &batch)?;
    Ok(())
}

#[test]
fn maximum_batch_consumes_the_exact_shared_work_allowance() -> TestResult {
    const ATTEMPT_WORK: usize = 3_696_195_099;
    let limits = component_limits();
    let cases = inputs(16);
    for (work, accepts) in [(ATTEMPT_WORK, true), (ATTEMPT_WORK - 1, false)] {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 512 * 1024 * 1024,
            work,
        });
        let program = PermutationProgram::build(&limits, &mut budget)?;
        let batch = program.generate(&cases, &limits, &mut budget)?;
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(program.circuit.storage_bytes()?, 35_023_088);
            assert_eq!(program.storage_bytes()?, 35_023_096);
            assert_eq!(program.build_peak_bytes, 107_835_392);
            assert_eq!(batch.generation_peak_bytes, 35_553_200);
        }
        let result = program.check_relation(
            &batch,
            b"exact-full-attempt",
            &limits,
            &mut budget,
        );
        if accepts {
            result?;
            assert!(matches!(
                budget.charge(CodecResource::Work, 1),
                Err(CodecError::ResourceLimit {
                    resource: CodecResource::Work,
                    requested: 1,
                    remaining: 0,
                })
            ));
        } else {
            assert!(matches!(
                result,
                Err(KeccakError::Frontend(FrontendError::Budget(
                    CodecError::ResourceLimit {
                        resource: CodecResource::Work,
                        requested: 70_045_728,
                        remaining: 70_045_727,
                    }
                )))
            ));
        }
        assert!(matches!(
            budget.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
    }
    Ok(())
}

#[cfg(feature = "prover")]
#[test]
fn padded_private_table_preserves_compact_rows() -> TestResult {
    let limits = component_limits();
    let program = PermutationProgram::build(&limits, &mut component_budget())?;
    let mut cases = inputs(3);
    for (instance, triple) in cases.iter_mut().enumerate() {
        triple.0.rotate_left(instance);
    }
    let batch = program.generate(&cases, &limits, &mut component_budget())?;
    check(&program, &batch)?;
    let mut budget = component_budget();
    let statement = Statement::new(
        &program.circuit,
        StatementInput {
            batch_size: 3,
            public_bits: &batch.public_bits,
            batch_identity: BatchIdentity::from(b"packing".as_slice()),
        },
        &limits.frontend,
        &mut budget,
    )?;
    let witness = WitnessBatch::new(
        &statement,
        &batch.private_bytes,
        &limits.frontend,
        &mut budget,
    )?;
    let packed = witness.pack_private_table(&limits.frontend, &mut budget)?;
    assert_eq!(packed.len(), 4 * 16_384);
    for slot in 0..3 {
        let row = &packed[slot * 16_384..(slot + 1) * 16_384];
        let reference = program.generate(
            &cases[slot..=slot],
            &limits,
            &mut component_budget(),
        )?;
        assert_eq!(&row[..PRIVATE_BYTES], reference.private_bytes);
        assert_eq!(
            &row[..PRIVATE_BYTES],
            &batch.private_bytes
                [slot * PRIVATE_BYTES..(slot + 1) * PRIVATE_BYTES]
        );
        assert!(row[PRIVATE_BYTES..].iter().all(|byte| *byte == 0));
        let other = (slot + 1) % 3;
        assert_ne!(
            &row[..PRIVATE_BYTES],
            &packed[other * 16_384..other * 16_384 + PRIVATE_BYTES]
        );
    }
    assert!(packed[3 * 16_384..].iter().all(|byte| *byte == 0));
    for row in 0..ROWS {
        assert_eq!(zero_assignment_residual(&program.circuit, row, 0)?, 0);
    }
    let mut all_zero =
        program.generate(&inputs(1), &limits, &mut component_budget())?;
    all_zero.public_bits.fill(0);
    all_zero.private_bytes.fill(0);
    assert_eq!(zero_assignment_residual(&program.circuit, 0, 1)?, 1);
    assert!(matches!(
        check(&program, &all_zero),
        Err(KeccakError::Frontend(FrontendError::Unsatisfied {
            instance: 0,
            row: 0,
        }))
    ));
    Ok(())
}
