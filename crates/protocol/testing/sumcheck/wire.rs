use b_spartan_core::{
    CodecError, CodecLimits, LayoutLimits, TowerBytes, TranscriptFrameLimits,
};
use b_spartan_pcs::CallerMemory;

use super::*;
use crate::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendError,
    FrontendLimits, FrontendQuantity, Statement, StatementInput,
};
use crate::sumcheck::{SpartanLimits, SpartanPart};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type ProofMutation = fn(&mut SpartanProof);

fn limits() -> SpartanLimits {
    SpartanLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 2,
                max_rows: 1,
                max_input_wires: 256,
                max_public_bits: 0,
                max_private_bits: 2,
                max_table_elements: 1024,
                max_table_bytes: 16_384,
            },
            max_raw_entries: 0,
            max_nonzeros: 0,
            max_circuit_bytes: 1024,
            max_batch_identity_bytes: 8,
            max_live_bytes: 65_536,
            max_work_units: 1_000_000,
        },
        max_peak_bytes: 65_536,
        max_retained_bytes: 65_536,
        max_work_units: 1_000_000,
        max_transcript_bytes: 65_536,
        frames: TranscriptFrameLimits {
            max_frame_bytes: 1024,
            max_frame_capacity_bytes: 2048,
        },
    }
}

fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 1_000_000,
        allocation: 1_000_000,
        work: 1_000_000,
    })
}

fn circuit() -> TestResult<Circuit> {
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 0,
                private_bits: 1,
            },
            matrices: [&[&[]], &[&[]], &[&[]]],
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn statement(
    circuit: &Circuit,
    batch_size: usize,
) -> TestResult<Statement<'_>> {
    Ok(Statement::new(
        circuit,
        StatementInput {
            batch_size,
            public_bits: &[],
            batch_identity: BatchIdentity::from(b"wire".as_slice()),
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
            live_bytes: 32,
            retained_bytes: 16,
        },
    }
}

fn bytes(fields: usize) -> Vec<u8> {
    (0..fields)
        .flat_map(|index| (u128::MAX - index as u128).to_le_bytes())
        .collect()
}

fn field(index: usize) -> BinaryField128 {
    TowerBytes::from((u128::MAX - index as u128).to_le_bytes()).into()
}

fn decode(
    input: &[u8],
    request: &SpartanRequest<'_>,
    budget: &mut CodecBudget,
) -> Result<SpartanProof, SpartanError> {
    let mut reader = CodecReader::new(input, budget);
    let proof = SpartanProof::decode_from(&mut reader, request)?;
    reader.finish()?;
    Ok(proof)
}

#[test]
fn canonical_fields_roundtrip_without_consuming_nested_suffix() -> TestResult {
    let circuit = circuit()?;
    let limits = limits();
    for (batch, outer, fields) in [(1, 0, 22), (2, 1, 25)] {
        let statement = statement(&circuit, batch)?;
        let request = request(&statement, &limits);
        let mut expected = bytes(fields);
        expected.extend(7_u32.to_le_bytes());
        let mut allowance = budget();
        let mut reader = CodecReader::new(&expected, &mut allowance);
        let proof = SpartanProof::decode_from(&mut reader, &request)?;
        assert_eq!(reader.read_u32()?, 7);
        reader.finish()?;
        assert_eq!(proof.outer.claimed_sum, field(0));
        assert_eq!(proof.outer.round_polys.len(), outer);
        if outer == 1 {
            assert_eq!(
                proof.outer.round_polys,
                vec![vec![field(1), field(2), field(3)]]
            );
        }
        assert_eq!(
            proof.triple,
            [
                field(1 + 3 * outer),
                field(2 + 3 * outer),
                field(3 + 3 * outer)
            ]
        );
        assert_eq!(proof.inner.claimed_sum, field(4 + 3 * outer));
        assert_eq!(proof.witness, field(fields - 1));
        assert_eq!(proof.inner.round_polys.len(), 8);
        for (index, round) in proof.inner.round_polys.iter().enumerate() {
            let offset = 5 + 3 * outer + 2 * index;
            assert_eq!(round, &[field(offset), field(offset + 1)]);
        }
        assert!(proof.codec_storage()? >= size_of::<SpartanProof>());
        assert_eq!(proof.encoded_len(&request, &mut budget())?, fields * 16);
        assert_eq!(
            SpartanProof::encoded_len_for(&request, &mut budget())?,
            fields * 16
        );
        let mut output = vec![0; expected.len()];
        let mut allowance = budget();
        let mut writer = CodecWriter::new(&mut output, &mut allowance);
        proof.encode_to(&mut writer, &request)?;
        writer.write_u32(7)?;
        writer.finish()?;
        assert_eq!(output, expected);
    }
    Ok(())
}

#[test]
fn typed_counts_and_grinding_reject_before_output() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit, 2)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let cases: [(SpartanPart, ProofMutation); 4] = [
        (SpartanPart::OuterRounds, |proof| {
            proof.outer.round_polys.clear();
        }),
        (SpartanPart::InnerRounds, |proof| {
            proof.inner.round_polys.clear();
        }),
        (SpartanPart::RoundWidth, |proof| {
            proof.inner.round_polys[0].clear();
        }),
        (SpartanPart::Grinding, |proof| {
            proof.outer.pow_witnesses.push(field(0));
        }),
    ];
    for (expected, mutate) in cases {
        let mut proof = decode(&bytes(25), &request, &mut budget())?;
        mutate(&mut proof);
        let mut output = [255; 400];
        let mut allowance = budget();
        let mut writer = CodecWriter::new(&mut output, &mut allowance);
        assert!(matches!(proof.encode_to(&mut writer, &request),
            Err(SpartanError::Count { part, .. }) if part == expected));
        assert!(matches!(proof.encoded_len(&request, &mut budget()),
            Err(SpartanError::Count { part, .. }) if part == expected));
        assert_eq!(output, [255; 400]);
    }
    Ok(())
}

#[test]
fn truncated_inputs_and_caller_owned_eof_reject() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit, 2)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let mut input = bytes(25);
    decode(&input, &request, &mut budget())?;
    for length in 0..input.len() {
        assert!(matches!(
            decode(&input[..length], &request, &mut budget()),
            Err(SpartanError::Budget(CodecError::Truncated { .. }))
        ));
    }
    input.push(0);
    assert!(matches!(
        decode(&input, &request, &mut budget()),
        Err(SpartanError::Budget(CodecError::TrailingBytes {
            remaining: 1
        }))
    ));
    Ok(())
}

#[test]
fn current_limits_and_invalid_caller_memory_reject() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit, 2)?;
    let mut limits = limits();
    let proof =
        decode(&bytes(25), &request(&statement, &limits), &mut budget())?;
    let mut invalid = request(&statement, &limits);
    invalid.caller_memory.retained_bytes = 33;
    assert!(matches!(
        proof.encoded_len(&invalid, &mut budget()),
        Err(SpartanError::CallerMemory {
            live: 32,
            retained: 33
        })
    ));
    limits.frontend.max_batch_identity_bytes = 3;
    assert!(matches!(
        SpartanProof::encoded_len_for(
            &request(&statement, &limits),
            &mut budget()
        ),
        Err(SpartanError::Frontend(FrontendError::Limit {
            quantity: FrontendQuantity::BatchIdentityBytes,
            actual: 4,
            limit: 3
        }))
    ));
    limits.frontend.max_batch_identity_bytes = 4;
    limits.max_work_units = 0;
    assert!(matches!(
        proof.encoded_len(&request(&statement, &limits), &mut budget()),
        Err(SpartanError::Limit {
            quantity: SpartanQuantity::WorkUnits,
            ..
        })
    ));
    limits.max_work_units = 1_000_000;
    limits.max_peak_bytes = 0;
    assert!(matches!(
        decode(&bytes(25), &request(&statement, &limits), &mut budget()),
        Err(SpartanError::Limit {
            quantity: SpartanQuantity::PeakBytes,
            ..
        })
    ));
    Ok(())
}

#[test]
fn retained_capacity_and_complete_io_buffer_are_charged() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit, 2)?;
    let mut limits = limits();
    let mut proof =
        decode(&bytes(25), &request(&statement, &limits), &mut budget())?;
    let mut claim = WitnessClaim {
        point: Vec::new(),
        value: field(0),
        stages: None,
    };
    claim.point.try_reserve_exact(128)?;
    assert_eq!(
        claim.component_storage()?,
        size_of::<WitnessClaim>() + claim.point.capacity() * 16
    );
    limits.max_retained_bytes = 0;
    let Err(SpartanError::Limit {
        quantity: SpartanQuantity::RetainedBytes,
        actual,
        ..
    }) = proof.encoded_len(&request(&statement, &limits), &mut budget())
    else {
        return Err("missing retained capacity bound".into());
    };
    limits.max_retained_bytes = actual;
    proof.encoded_len(&request(&statement, &limits), &mut budget())?;
    proof.outer.pow_witnesses.try_reserve_exact(256)?;
    assert!(matches!(
        proof.encoded_len(&request(&statement, &limits), &mut budget()),
        Err(SpartanError::Limit {
            quantity: SpartanQuantity::RetainedBytes,
            ..
        })
    ));
    limits.max_retained_bytes = 65_536;
    let mut output = vec![0; limits.max_peak_bytes];
    let mut allowance = budget();
    let mut writer = CodecWriter::new(&mut output, &mut allowance);
    assert!(matches!(
        proof.encode_to(&mut writer, &request(&statement, &limits)),
        Err(SpartanError::Limit {
            quantity: SpartanQuantity::PeakBytes,
            ..
        })
    ));
    Ok(())
}

#[test]
fn cumulative_budget_failure_is_latched_and_fresh_operation_recovers()
-> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit, 2)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let input = bytes(25);
    let proof = decode(&input, &request, &mut budget())?;
    let mut allowance = CodecBudget::new(CodecLimits {
        bytes: input.len(),
        allocation: 1_000_000,
        work: 1_000_000,
    });
    allowance.charge(CodecResource::Bytes, 1)?;
    assert!(matches!(
        decode(&input, &request, &mut allowance),
        Err(SpartanError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Bytes,
            ..
        }))
    ));
    assert!(matches!(
        proof.encoded_len(&request, &mut allowance),
        Err(SpartanError::Budget(CodecError::Failed))
    ));
    let mut allowance = CodecBudget::new(CodecLimits {
        bytes: input.len(),
        allocation: 0,
        work: 1_000_000,
    });
    assert!(matches!(
        decode(&input, &request, &mut allowance),
        Err(SpartanError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    let mut allowance = CodecBudget::new(CodecLimits {
        bytes: input.len(),
        allocation: 0,
        work: 0,
    });
    let mut output = vec![0; input.len()];
    let mut writer = CodecWriter::new(&mut output, &mut allowance);
    assert!(matches!(
        proof.encode_to(&mut writer, &request),
        Err(SpartanError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    let mut allowance = budget();
    {
        let mut writer =
            CodecWriter::new(&mut output[..input.len() - 1], &mut allowance);
        assert!(matches!(
            proof.encode_to(&mut writer, &request),
            Err(SpartanError::Budget(CodecError::OutputTooSmall {
                needed: 16,
                remaining: 15,
            }))
        ));
    }
    assert!(matches!(
        proof.encoded_len(&request, &mut allowance),
        Err(SpartanError::Budget(CodecError::Failed))
    ));
    let mut allowance = budget();
    let mut writer = CodecWriter::new(&mut output, &mut allowance);
    proof.encode_to(&mut writer, &request)?;
    writer.finish()?;
    assert_eq!(output, input);
    Ok(())
}
