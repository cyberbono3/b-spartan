use std::error::Error;

use b_spartan::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendLimits,
    MatrixId, SparseEntry, Statement, StatementInput, WitnessBatch,
};
use b_spartan::sumcheck::{
    SpartanError, SpartanLimits, SpartanProof, SpartanQuantity, SpartanRequest,
    SpartanStage, WitnessClaim, prove_reduction, verify_reduction,
};
use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecResource,
    LayoutLimits, Transcript, TranscriptFrameLimits, TranscriptLabel,
};
use b_spartan_pcs::CallerMemory;
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type Field = BinaryField128;

fn limits() -> SpartanLimits {
    SpartanLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 16,
                max_rows: 16,
                max_input_wires: 1024,
                max_public_bits: 4096,
                max_private_bits: 4096,
                max_table_elements: 16_384,
                max_table_bytes: 262_144,
            },
            max_raw_entries: 4096,
            max_nonzeros: 4096,
            max_circuit_bytes: 65_536,
            max_batch_identity_bytes: 64,
            max_live_bytes: 67_108_864,
            max_work_units: 1_073_741_824,
        },
        max_peak_bytes: 67_108_864,
        max_retained_bytes: 67_108_864,
        max_work_units: 1_073_741_824,
        max_transcript_bytes: 1_048_576,
        frames: TranscriptFrameLimits {
            max_frame_bytes: 65_536,
            max_frame_capacity_bytes: 131_072,
        },
    }
}

fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 67_108_864,
        allocation: 67_108_864,
        work: 1_073_741_824,
    })
}

fn term(column: usize) -> SparseEntry {
    SparseEntry {
        column,
        coefficient: 1,
    }
}

fn statement<'a>(
    circuit: &'a Circuit,
    batch_size: usize,
    public_bits: &'a [u8],
) -> TestResult<Statement<'a>> {
    Ok(Statement::new(
        circuit,
        StatementInput {
            batch_size,
            public_bits,
            batch_identity: BatchIdentity::from(b"pr3-consumer".as_slice()),
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn request<'a>(
    statement: &'a Statement<'a>,
    limits: &'a SpartanLimits,
) -> SpartanRequest<'a> {
    SpartanRequest {
        statement,
        limits,
        caller_memory: CallerMemory {
            live_bytes: 0,
            retained_bytes: 0,
        },
    }
}

fn transcript(prefix: &[u8]) -> TestResult<Transcript> {
    let mut transcript = Transcript::fresh();
    transcript.append_message(
        &TranscriptLabel::from(b"pr3/component-test".as_slice()),
        prefix,
        4096,
    )?;
    Ok(transcript)
}

fn dense_private_mle(
    statement: &Statement<'_>,
    private: &[u8],
    point: &[Field],
) -> TestResult<Field> {
    let original = statement.shape().original();
    let dimensions = statement.shape().dimensions();
    assert!(dimensions.witness_bits <= 4096);
    assert_eq!(point.len(), dimensions.ell as usize);
    let mut table = vec![Field::ZERO; dimensions.witness_bits];
    let stride = original.private_bits.div_ceil(8);
    for instance in 0..original.batch_size {
        for column in 0..original.private_bits {
            let bit =
                (private[instance * stride + column / 8] >> (column % 8)) & 1;
            table[instance * dimensions.half_width + column] =
                Field::from_bool(bit != 0);
        }
    }
    for &coordinate in point {
        let half = table.len() / 2;
        for index in 0..half {
            table[index] = (Field::ONE - coordinate) * table[index]
                + coordinate * table[index + half];
        }
        table.truncate(half);
    }
    table
        .first()
        .copied()
        .ok_or_else(|| "empty MLE oracle".into())
}

fn dense_dot(
    circuit: &Circuit,
    matrix: MatrixId,
    row: usize,
    assignment: &[u8],
) -> TestResult<u8> {
    let mut coefficients = vec![0_u8; assignment.len()];
    for &column in circuit.row(matrix, row)? {
        coefficients[column] = 1;
    }
    Ok(coefficients
        .iter()
        .zip(assignment)
        .fold(0, |sum, (&coefficient, &bit)| sum ^ (coefficient & bit)))
}

fn dense_residuals(
    statement: &Statement<'_>,
    private: &[u8],
) -> TestResult<Vec<u8>> {
    let original = statement.shape().original();
    let stride = original.private_bits.div_ceil(8);
    let mut residuals = Vec::new();
    for instance in 0..original.batch_size {
        let mut assignment = vec![1];
        let public_start = instance * original.public_bits;
        assignment.extend_from_slice(
            &statement.public_bits()
                [public_start..public_start + original.public_bits],
        );
        assignment.extend((0..original.private_bits).map(|column| {
            (private[instance * stride + column / 8] >> (column % 8)) & 1
        }));
        for row in 0..original.rows {
            let a =
                dense_dot(statement.circuit(), MatrixId::A, row, &assignment)?;
            let b =
                dense_dot(statement.circuit(), MatrixId::B, row, &assignment)?;
            let c =
                dense_dot(statement.circuit(), MatrixId::C, row, &assignment)?;
            residuals.push((a & b) ^ c);
        }
    }
    Ok(residuals)
}

fn roundtrip(
    statement: &Statement<'_>,
    private: &[u8],
) -> TestResult<WitnessClaim> {
    assert!(
        dense_residuals(statement, private)?
            .iter()
            .all(|&bit| bit == 0)
    );
    let limits = limits();
    let mut request = request(statement, &limits);
    let (proof, prover_continuation) = {
        let witness = WitnessBatch::new(
            statement,
            private,
            &limits.frontend,
            &mut budget(),
        )?;
        let mut prover_transcript = transcript(b"control")?;
        let proof = prove_reduction(
            &request,
            &witness,
            &mut prover_transcript,
            &mut budget(),
        )?;
        let continuation: Field = prover_transcript.sample();
        (proof, continuation)
    };
    request.caller_memory = CallerMemory {
        live_bytes: private.len(),
        retained_bytes: private.len(),
    };
    let mut verifier_transcript = transcript(b"control")?;
    let claim = verify_reduction(
        &proof,
        &request,
        &mut verifier_transcript,
        &mut budget(),
    )?;
    assert_eq!(
        claim.value(),
        dense_private_mle(statement, private, claim.point())?
    );
    let verifier_continuation: Field = verifier_transcript.sample();
    assert_eq!(prover_continuation, verifier_continuation);
    Ok(claim)
}

fn and_circuit() -> TestResult<Circuit> {
    let x = [term(2)];
    let y = [term(3)];
    let output = [term(1)];
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 1,
                private_bits: 2,
            },
            matrices: [&[&x], &[&y], &[&output]],
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn square_circuit(private_bits: usize, column: usize) -> TestResult<Circuit> {
    let entry = [term(column + 1)];
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 0,
                private_bits,
            },
            matrices: [&[&entry], &[&entry], &[&entry]],
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn empty_circuit(public_bits: usize) -> TestResult<Circuit> {
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits,
                private_bits: 0,
            },
            matrices: [&[&[]], &[&[]], &[&[]]],
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn produce(
    statement: &Statement<'_>,
    private: &[u8],
) -> TestResult<SpartanProof> {
    let limits = limits();
    let witness =
        WitnessBatch::new(statement, private, &limits.frontend, &mut budget())?;
    Ok(prove_reduction(
        &request(statement, &limits),
        &witness,
        &mut transcript(b"control")?,
        &mut budget(),
    )?)
}

#[test]
fn pr3_and_batch_matches_an_independent_dense_witness_mle() -> TestResult {
    let circuit = and_circuit()?;
    let public = [0, 0, 0, 1];
    let private = [0, 1, 2, 3];
    for (&expected, &packed) in public.iter().zip(&private) {
        assert_eq!(expected, (packed & 1) & ((packed >> 1) & 1));
    }
    let statement = statement(&circuit, 4, &public)?;
    assert!(std::ptr::eq(statement.circuit(), &raw const circuit));
    roundtrip(&statement, &private)?;
    Ok(())
}

#[test]
fn pr3_irregular_rows_and_batches_preserve_msb_coordinate_order() -> TestResult
{
    let first = [term(3)];
    let second = [term(4)];
    let parity = [term(1), term(5)];
    let one = [term(0)];
    let a: [&[SparseEntry]; 3] = [&first, &second, &parity];
    let b: [&[SparseEntry]; 3] = [&first, &second, &one];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 3,
                public_bits: 2,
                private_bits: 3,
            },
            matrices: [&a, &b, &a],
        },
        &limits().frontend,
        &mut budget(),
    )?;
    let statement = statement(&circuit, 3, &[1, 0, 0, 1, 1, 1])?;
    assert_eq!(statement.shape().dimensions().batch_size, 4);
    assert_eq!(statement.shape().dimensions().rows, 4);
    let claim = roundtrip(&statement, &[5, 2, 7])?;
    assert_eq!(claim.point().len(), 9);
    Ok(())
}

#[test]
fn pr3_private_byte_and_half_boundaries_reach_the_exact_witness_claim()
-> TestResult {
    let circuit = square_circuit(129, 128)?;
    let statement = statement(&circuit, 3, &[])?;
    let mut private = [0_u8; 51];
    private[0] = 1;
    private[15] = 128;
    private[16] = 1;
    private[17] = 128;
    private[18] = 1;
    private[32] = 1;
    private[50] = 1;
    assert_eq!(statement.shape().dimensions().half_width, 256);
    let claim = roundtrip(&statement, &private)?;
    assert_eq!(claim.point().len(), 10);
    Ok(())
}

#[test]
fn pr3_zero_outer_rounds_and_absent_public_private_inputs_work() -> TestResult {
    let circuit = empty_circuit(0)?;
    let statement = statement(&circuit, 1, &[])?;
    assert_eq!(statement.shape().dimensions().outer_rounds, 0);
    let claim = roundtrip(&statement, &[])?;
    assert_eq!(claim.point().len(), 7);
    assert_eq!(claim.value(), Field::ZERO);
    Ok(())
}

#[test]
fn pr3_public_only_irregular_batch_has_zero_private_claim() -> TestResult {
    let circuit = empty_circuit(2)?;
    let statement = statement(&circuit, 3, &[1, 0, 0, 1, 1, 1])?;
    let claim = roundtrip(&statement, &[])?;
    assert_eq!(claim.value(), Field::ZERO);
    Ok(())
}

#[test]
fn pr3_characteristic_two_accepts_two_ones() -> TestResult {
    let a = [term(1), term(2)];
    let one = [term(0)];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 0,
                private_bits: 2,
            },
            matrices: [&[&a], &[&one], &[&[]]],
        },
        &limits().frontend,
        &mut budget(),
    )?;
    let statement = statement(&circuit, 1, &[])?;
    roundtrip(&statement, &[3])?;
    Ok(())
}

#[test]
fn pr3_unsatisfied_rows_cannot_disappear_by_xor_cancellation() -> TestResult {
    let x = [term(1)];
    let one = [term(0)];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 2,
                public_bits: 0,
                private_bits: 1,
            },
            matrices: [&[&x, &x], &[&one, &one], &[&[], &[]]],
        },
        &limits().frontend,
        &mut budget(),
    )?;
    let statement = statement(&circuit, 1, &[])?;
    roundtrip(&statement, &[0])?;
    let limits = limits();
    let witness =
        WitnessBatch::new(&statement, &[1], &limits.frontend, &mut budget())?;
    {
        let failures = dense_residuals(&statement, &[1])?;
        assert_eq!(failures, [1, 1]);
        assert_eq!(failures.iter().fold(0, |sum, &bit| sum ^ bit), 0);
    }
    assert!(matches!(
        prove_reduction(
            &request(&statement, &limits),
            &witness,
            &mut transcript(b"control")?,
            &mut budget(),
        ),
        Err(SpartanError::InitialClaim {
            stage: SpartanStage::Outer
        })
    ));
    roundtrip(&statement, &[0])?;
    Ok(())
}

#[test]
fn pr3_verification_rejects_a_different_transcript_prefix() -> TestResult {
    let circuit = square_circuit(1, 0)?;
    let statement = statement(&circuit, 2, &[])?;
    let proof = produce(&statement, &[0, 1])?;
    let limits = limits();
    let request = request(&statement, &limits);
    verify_reduction(
        &proof,
        &request,
        &mut transcript(b"control")?,
        &mut budget(),
    )?;
    assert!(matches!(
        verify_reduction(
            &proof,
            &request,
            &mut transcript(b"changed-prefix")?,
            &mut budget(),
        ),
        Err(SpartanError::TerminalClaim {
            stage: SpartanStage::Outer
        })
    ));
    Ok(())
}

#[test]
fn pr3_changed_witness_uses_fresh_claims_with_one_shared_circuit() -> TestResult
{
    let circuit = square_circuit(1, 0)?;
    let statement = statement(&circuit, 3, &[])?;
    let (first_value, first_point): (Field, [Field; 9]) = {
        let first = roundtrip(&statement, &[0, 0, 0])?;
        (first.value(), first.point().try_into()?)
    };
    let second_value = roundtrip(&statement, &[1, 0, 1])?.value();
    let repeated = roundtrip(&statement, &[0, 0, 0])?;
    assert_eq!(first_value, Field::ZERO);
    assert_ne!(second_value, Field::ZERO);
    assert_eq!(first_point, repeated.point());
    assert_eq!(first_value, repeated.value());
    assert!(std::ptr::eq(statement.circuit(), &raw const circuit));
    Ok(())
}

#[test]
fn pr3_current_work_limit_is_rechecked_for_an_existing_proof() -> TestResult {
    let circuit = square_circuit(1, 0)?;
    let statement = statement(&circuit, 2, &[])?;
    let proof = produce(&statement, &[0, 1])?;
    let mut current = limits();
    current.max_work_units = 0;
    let Err(SpartanError::Limit {
        quantity: SpartanQuantity::WorkUnits,
        actual,
        limit: 0,
    }) = verify_reduction(
        &proof,
        &request(&statement, &current),
        &mut transcript(b"control")?,
        &mut budget(),
    )
    else {
        return Err("expected current work limit rejection".into());
    };
    current.max_work_units = actual;
    verify_reduction(
        &proof,
        &request(&statement, &current),
        &mut transcript(b"control")?,
        &mut budget(),
    )?;
    current.max_work_units = actual.checked_sub(1).ok_or("zero work bound")?;
    assert!(matches!(
        verify_reduction(
            &proof,
            &request(&statement, &current),
            &mut transcript(b"control")?,
            &mut budget(),
        ),
        Err(SpartanError::Limit {
            quantity: SpartanQuantity::WorkUnits,
            ..
        })
    ));
    Ok(())
}

#[test]
fn pr3_external_live_storage_counts_toward_current_peak_limits() -> TestResult {
    let circuit = square_circuit(1, 0)?;
    let statement = statement(&circuit, 2, &[])?;
    let proof = produce(&statement, &[0, 1])?;
    let limits = limits();
    let mut request = request(&statement, &limits);
    request.caller_memory.live_bytes = limits.max_peak_bytes;
    assert!(matches!(
        verify_reduction(
            &proof,
            &request,
            &mut transcript(b"control")?,
            &mut budget(),
        ),
        Err(SpartanError::Limit {
            quantity: SpartanQuantity::PeakBytes,
            ..
        })
    ));
    Ok(())
}

#[test]
fn pr3_shared_budget_failure_persists_and_a_fresh_attempt_recovers()
-> TestResult {
    let circuit = square_circuit(1, 0)?;
    let statement = statement(&circuit, 2, &[])?;
    let proof = produce(&statement, &[0, 1])?;
    let limits = limits();
    let request = request(&statement, &limits);
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 67_108_864,
        allocation: 67_108_864,
        work: 0,
    });
    assert!(matches!(
        verify_reduction(
            &proof,
            &request,
            &mut transcript(b"control")?,
            &mut shared,
        ),
        Err(SpartanError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    assert!(matches!(
        shared.charge(CodecResource::Work, 0),
        Err(CodecError::Failed)
    ));
    verify_reduction(
        &proof,
        &request,
        &mut transcript(b"control")?,
        &mut budget(),
    )?;
    Ok(())
}
