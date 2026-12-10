use b_spartan_core::{
    BinaryField128 as F, CodecError, CodecLimits, LayoutLimits,
    TranscriptFrameLimits, TranscriptLabel,
};
use b_spartan_pcs::CallerMemory;
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;

use super::*;
use crate::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendLimits,
    Statement, StatementInput,
};
#[cfg(feature = "prover")]
use crate::r1cs::{FrontendError, FrontendQuantity, WitnessBatch};
use crate::sumcheck::tables::equality_weights;
use crate::sumcheck::types::RoundProof;
use crate::sumcheck::{SpartanLimits, SpartanProof};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type ComponentCeiling = fn(&mut SpartanLimits) -> &mut usize;
type SharedCeiling = fn(&mut CodecLimits) -> &mut usize;

fn limits() -> SpartanLimits {
    SpartanLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 8,
                max_rows: 8,
                max_input_wires: 512,
                max_public_bits: 64,
                max_private_bits: 64,
                max_table_elements: 4096,
                max_table_bytes: 65_536,
            },
            max_raw_entries: 64,
            max_nonzeros: 64,
            max_circuit_bytes: 4096,
            max_batch_identity_bytes: 32,
            max_live_bytes: 1 << 26,
            max_work_units: 1 << 30,
        },
        max_peak_bytes: 1 << 26,
        max_retained_bytes: 1 << 26,
        max_work_units: 1 << 30,
        max_transcript_bytes: 1 << 20,
        frames: TranscriptFrameLimits {
            max_frame_bytes: 65_536,
            max_frame_capacity_bytes: 131_072,
        },
    }
}

fn allowances() -> CodecLimits {
    CodecLimits {
        bytes: 1 << 26,
        allocation: 1 << 26,
        work: 1 << 30,
    }
}

fn budget() -> CodecBudget {
    CodecBudget::new(allowances())
}

fn circuit() -> TestResult<Circuit> {
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 0,
                private_bits: 8,
            },
            matrices: [&[&[]], &[&[]], &[&[]]],
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn statement(circuit: &Circuit) -> TestResult<Statement<'_>> {
    Ok(Statement::new(
        circuit,
        StatementInput {
            batch_size: 1,
            public_bits: &[],
            batch_identity: BatchIdentity::from(b"pr3-resource".as_slice()),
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
            live_bytes: 37,
            retained_bytes: 11,
        },
    }
}

fn proof() -> SpartanProof {
    SpartanProof {
        outer: RoundProof {
            claimed_sum: F::ZERO,
            round_polys: Vec::new(),
            pow_witnesses: Vec::new(),
        },
        triple: [F::ZERO; 3],
        inner: RoundProof {
            claimed_sum: F::ZERO,
            round_polys: vec![vec![F::ZERO; 2]; 8],
            pow_witnesses: Vec::new(),
        },
        witness: F::ZERO,
    }
}

fn transcript() -> TestResult<Transcript> {
    let mut transcript = Transcript::fresh();
    transcript.append_message(
        &TranscriptLabel::from(b"pr3/resource-test".as_slice()),
        b"zero-v1",
        128,
    )?;
    Ok(transcript)
}

#[test]
fn exact_component_caps_succeed_and_one_below_rejects() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit)?;
    let proof = proof();
    proof.validate(&request(&statement, &limits()))?;
    #[cfg(feature = "prover")]
    let witness = WitnessBatch::new(
        &statement,
        &[255],
        &limits().frontend,
        &mut budget(),
    )?;
    let operations = [
        Operation::Verify {
            proof_bytes: proof.storage()?,
        },
        #[cfg(feature = "prover")]
        Operation::Prove {
            witness_bytes: witness.packed().len(),
        },
        #[cfg(feature = "prover")]
        Operation::ProveWithClaim {
            witness_bytes: witness.packed().len(),
            point_capacity: 0,
        },
        #[cfg(feature = "prover")]
        Operation::ProveWithClaim {
            witness_bytes: witness.packed().len(),
            point_capacity: 7,
        },
    ];
    let cases: [(SpartanQuantity, ComponentCeiling); 4] = [
        (SpartanQuantity::PeakBytes, |limits| {
            &mut limits.max_peak_bytes
        }),
        (SpartanQuantity::RetainedBytes, |limits| {
            &mut limits.max_retained_bytes
        }),
        (SpartanQuantity::WorkUnits, |limits| {
            &mut limits.max_work_units
        }),
        (SpartanQuantity::TranscriptBytes, |limits| {
            &mut limits.max_transcript_bytes
        }),
    ];
    for operation in operations {
        for (quantity, ceiling) in cases {
            let mut limits = limits();
            let mut observed = transcript()?;
            *ceiling(&mut limits) = 0;
            let Err(SpartanError::Limit {
                quantity: reported,
                actual,
                limit: 0,
            }) = prepare(
                &request(&statement, &limits),
                operation,
                &observed,
                &mut budget(),
            )
            else {
                return Err("missing expected component cap failure".into());
            };
            assert_eq!(reported, quantity);
            *ceiling(&mut limits) = actual;
            prepare(
                &request(&statement, &limits),
                operation,
                &observed,
                &mut budget(),
            )?;
            let below = actual.checked_sub(1).ok_or("empty resource charge")?;
            *ceiling(&mut limits) = below;
            assert!(matches!(
                prepare(&request(&statement, &limits), operation, &observed, &mut budget()),
                Err(SpartanError::Limit { quantity: reported, actual: charged, limit })
                    if reported == quantity && charged == actual && limit == below
            ));
            assert_eq!(
                CanSample::<F>::sample(&mut observed),
                CanSample::<F>::sample(&mut transcript()?)
            );
        }
    }
    Ok(())
}

#[test]
fn exact_shared_caps_succeed_and_failures_remain_exhausted() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let proof = proof();
    proof.validate(&request)?;
    let operation = Operation::Verify {
        proof_bytes: proof.storage()?,
    };
    let cases: [(CodecResource, SharedCeiling); 2] = [
        (CodecResource::Allocation, |limits| &mut limits.allocation),
        (CodecResource::Work, |limits| &mut limits.work),
    ];
    for (resource, ceiling) in cases {
        let mut empty = allowances();
        let mut observed = transcript()?;
        *ceiling(&mut empty) = 0;
        let Err(SpartanError::Budget(CodecError::ResourceLimit {
            resource: reported,
            requested,
            remaining: 0,
        })) = prepare(
            &request,
            operation,
            &observed,
            &mut CodecBudget::new(empty),
        )
        else {
            return Err("missing expected cumulative cap failure".into());
        };
        assert_eq!(reported, resource);
        let mut exact = allowances();
        *ceiling(&mut exact) = requested;
        prepare(&request, operation, &observed, &mut CodecBudget::new(exact))?;
        let below =
            requested.checked_sub(1).ok_or("empty cumulative charge")?;
        let mut insufficient = allowances();
        *ceiling(&mut insufficient) = below;
        let mut shared = CodecBudget::new(insufficient);
        assert!(matches!(
            prepare(&request, operation, &observed, &mut shared),
            Err(SpartanError::Budget(CodecError::ResourceLimit {
                resource: reported, requested: charged, remaining,
            })) if reported == resource && charged == requested && remaining == below
        ));
        assert!(matches!(
            prepare(&request, operation, &observed, &mut shared),
            Err(SpartanError::Budget(CodecError::Failed))
        ));
        assert_eq!(
            CanSample::<F>::sample(&mut observed),
            CanSample::<F>::sample(&mut transcript()?)
        );
    }
    Ok(())
}

#[cfg(feature = "prover")]
#[test]
fn current_frontend_live_cap_includes_the_borrowed_witness() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit)?;
    let mut limits = limits();
    let witness =
        WitnessBatch::new(&statement, &[255], &limits.frontend, &mut budget())?;
    assert_eq!(witness.packed().len(), 1);
    let operation = Operation::Prove {
        witness_bytes: witness.packed().len(),
    };
    let actual = statement.circuit().storage_bytes()?
        + statement.public_bits().len()
        + statement.batch_identity().as_bytes().len()
        + witness.packed().len();
    limits.frontend.max_live_bytes = actual;
    let mut observed = transcript()?;
    prepare(
        &request(&statement, &limits),
        operation,
        &observed,
        &mut budget(),
    )?;
    let below = actual.checked_sub(1).ok_or("empty frontend storage")?;
    limits.frontend.max_live_bytes = below;
    statement.binding_len(&limits.frontend)?;
    assert!(matches!(
        prepare(&request(&statement, &limits), operation, &observed, &mut budget()),
        Err(SpartanError::Frontend(FrontendError::Limit {
            quantity: FrontendQuantity::LiveBytes, actual: charged, limit,
        })) if charged == actual && limit == below
    ));
    assert_eq!(
        CanSample::<F>::sample(&mut observed),
        CanSample::<F>::sample(&mut transcript()?)
    );
    Ok(())
}

#[test]
fn overflowing_sizes_reject_before_allocation_or_equality_entry() -> TestResult
{
    assert_eq!(size(16)?, 16);
    assert!(matches!(size(u128::MAX), Err(SpartanError::Overflow)));
    assert!(matches!(
        size(isize::MAX as u128 + 1),
        Err(SpartanError::Overflow)
    ));
    assert!(matches!(
        buffer::<F>(usize::MAX),
        Err(SpartanError::Overflow)
    ));
    let point = [F::ZERO; usize::BITS as usize];
    assert!(matches!(
        equality_weights(&point, 1),
        Err(SpartanError::Overflow)
    ));
    Ok(())
}

#[test]
fn tightened_frontend_identity_limit_preserves_budget_and_recovers()
-> TestResult {
    use crate::r1cs::{FrontendError, FrontendQuantity};

    let circuit = circuit()?;
    let statement = statement(&circuit)?;
    let proof = proof();
    let mut limits = limits();
    proof.validate(&request(&statement, &limits))?;
    let operation = Operation::Verify {
        proof_bytes: proof.storage()?,
    };
    let actual = statement.batch_identity().as_bytes().len();
    let below = actual.checked_sub(1).ok_or("empty batch identity")?;
    let permitted = limits.frontend.max_batch_identity_bytes;
    let remaining = |shared: &mut CodecBudget, resource| -> TestResult<usize> {
        let Err(CodecError::ResourceLimit {
            resource: reported,
            requested: usize::MAX,
            remaining,
        }) = shared.charge(resource, usize::MAX)
        else {
            return Err("missing expected budget probe failure".into());
        };
        assert_eq!(reported, resource);
        Ok(remaining)
    };
    for resource in [
        CodecResource::Bytes,
        CodecResource::Allocation,
        CodecResource::Work,
    ] {
        for recover in [false, true] {
            let mut observed = transcript()?;
            let mut baseline = transcript()?;
            let mut shared = budget();
            let mut control = budget();
            limits.frontend.max_batch_identity_bytes = below;
            assert!(matches!(
                prepare(&request(&statement, &limits), operation, &observed, &mut shared),
                Err(SpartanError::Frontend(FrontendError::Limit {
                    quantity: FrontendQuantity::BatchIdentityBytes,
                    actual: reported,
                    limit,
                })) if reported == actual && limit == below
            ));
            assert_eq!(
                CanSample::<F>::sample(&mut observed),
                CanSample::<F>::sample(&mut baseline)
            );
            if recover {
                limits.frontend.max_batch_identity_bytes = permitted;
                let request = request(&statement, &limits);
                prepare(&request, operation, &observed, &mut shared)?;
                prepare(&request, operation, &baseline, &mut control)?;
            }
            assert_eq!(
                remaining(&mut shared, resource)?,
                remaining(&mut control, resource)?
            );
        }
    }
    Ok(())
}

#[cfg(feature = "prover")]
#[test]
fn live_claim_allocation_is_precharged_beyond_proof_only_costs() -> TestResult {
    let circuit = circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let proof_only = Operation::Prove { witness_bytes: 1 };
    let mut absent = allowances();
    absent.allocation = 0;
    let observed = transcript()?;
    let Err(SpartanError::Budget(CodecError::ResourceLimit {
        resource: CodecResource::Allocation,
        requested: proof_allocation,
        remaining: 0,
    })) = prepare(
        &request,
        proof_only,
        &observed,
        &mut CodecBudget::new(absent),
    )
    else {
        return Err("missing proof allocation bound".into());
    };
    let mut exact = allowances();
    exact.allocation = proof_allocation;
    prepare(
        &request,
        proof_only,
        &observed,
        &mut CodecBudget::new(exact),
    )?;
    for capacity in [0, 6, 7, 14] {
        let operation = Operation::ProveWithClaim {
            witness_bytes: 1,
            point_capacity: capacity,
        };
        let mut shared = CodecBudget::new(CodecLimits {
            allocation: proof_allocation,
            ..allowances()
        });
        let result = prepare(&request, operation, &observed, &mut shared);
        if capacity < 7 {
            assert!(
                matches!(result, Err(SpartanError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Allocation, requested, remaining,
            })) if requested == proof_allocation + 224 && remaining == proof_allocation)
            );
            assert!(matches!(
                shared.charge(CodecResource::Work, 0),
                Err(CodecError::Failed)
            ));
        } else {
            result?;
        }
    }
    assert!(matches!(
        prepare(
            &request,
            Operation::ProveWithClaim {
                witness_bytes: 1,
                point_capacity: 15
            },
            &observed,
            &mut budget()
        ),
        Err(SpartanError::Capacity {
            actual: 15,
            limit: 14
        })
    ));
    Ok(())
}
