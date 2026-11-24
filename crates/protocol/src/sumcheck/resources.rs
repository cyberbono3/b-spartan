use b_spartan_core::{
    CodecBudget, CodecResource, Transcript, TranscriptFrameSize, TranscriptWork,
};

use super::transcript::Message;
use super::{SpartanError, SpartanPart, SpartanQuantity, SpartanRequest};

#[derive(Clone, Copy)]
pub(super) enum Operation {
    #[cfg(feature = "prover")]
    Prove {
        witness_bytes: usize,
    },
    Verify {
        proof_bytes: usize,
    },
}

pub(super) fn size(value: u128) -> Result<usize, SpartanError> {
    let value = usize::try_from(value).map_err(|_| SpartanError::Overflow)?;
    isize::try_from(value).map_err(|_| SpartanError::Overflow)?;
    Ok(value)
}

pub(super) fn buffer<T>(length: usize) -> Result<Vec<T>, SpartanError> {
    let bytes = size(length as u128 * size_of::<T>() as u128)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|source| SpartanError::Allocation { bytes, source })?;
    let maximum = size(length as u128 * 2)?;
    if output.capacity() > maximum {
        return Err(SpartanError::Capacity {
            actual: output.capacity(),
            limit: maximum,
        });
    }
    Ok(output)
}

pub(super) fn count(
    actual: usize,
    expected: usize,
    part: SpartanPart,
) -> Result<(), SpartanError> {
    if actual != expected {
        return Err(SpartanError::Count {
            part,
            expected,
            actual,
        });
    }
    Ok(())
}

pub(super) fn limit(
    actual: usize,
    ceiling: usize,
    quantity: SpartanQuantity,
) -> Result<(), SpartanError> {
    if actual > ceiling {
        return Err(SpartanError::Limit {
            quantity,
            actual,
            limit: ceiling,
        });
    }
    Ok(())
}

pub(super) fn prepare(
    request: &SpartanRequest<'_>,
    operation: Operation,
    transcript: &Transcript,
    budget: &mut CodecBudget,
) -> Result<(), SpartanError> {
    request.statement.binding_len(&request.limits.frontend)?;
    #[cfg(feature = "prover")]
    if let Operation::Prove { witness_bytes } = operation {
        let statement = request.statement;
        let actual = size(
            statement.circuit().storage_bytes()? as u128
                + statement.public_bits().len() as u128
                + statement.batch_identity().as_bytes().len() as u128
                + witness_bytes as u128,
        )?;
        let ceiling = request.limits.frontend.max_live_bytes;
        if actual > ceiling {
            return Err(crate::r1cs::FrontendError::Limit {
                quantity: crate::r1cs::FrontendQuantity::LiveBytes,
                actual,
                limit: ceiling,
            }
            .into());
        }
    }
    let memory = request.caller_memory;
    if memory.retained_bytes > memory.live_bytes {
        return Err(SpartanError::CallerMemory {
            live: memory.live_bytes,
            retained: memory.retained_bytes,
        });
    }
    let costs = Costs::new(request, operation)?;
    let observed = observation_bytes(request)?;
    let engine = transcript.allocation_bound(observed)?;
    limit(
        engine,
        request.limits.max_transcript_bytes,
        SpartanQuantity::TranscriptBytes,
    )?;
    let statement = request.statement;
    let inputs = statement.circuit().storage_bytes()? as u128
        + statement.public_bits().len() as u128
        + statement.batch_identity().as_bytes().len() as u128
        + size_of::<SpartanRequest<'_>>() as u128
        + size_of::<super::SpartanLimits>() as u128
        + size_of::<crate::r1cs::Statement<'_>>() as u128;
    limit(
        size(inputs + memory.live_bytes as u128 + costs.live + engine as u128)?,
        request.limits.max_peak_bytes,
        SpartanQuantity::PeakBytes,
    )?;
    limit(
        size(
            inputs
                + memory.retained_bytes as u128
                + costs.retained
                + engine as u128,
        )?,
        request.limits.max_retained_bytes,
        SpartanQuantity::RetainedBytes,
    )?;
    let d = statement.shape().dimensions();
    let draws = 2 * u128::from(d.outer_rounds) + u128::from(d.d_y) + 1;
    let work = size(
        costs.work
            + TranscriptWork::observe(observed as u128)?
            + draws
                * TranscriptWork::draw(engine as u128 + observed as u128 + 32)?,
    )?;
    limit(
        work,
        request.limits.max_work_units,
        SpartanQuantity::WorkUnits,
    )?;
    budget.charge(CodecResource::Work, work)?;
    budget.charge(
        CodecResource::Allocation,
        size(costs.allocation + 2 * engine as u128)?,
    )?;
    Ok(())
}

struct Costs {
    live: u128,
    retained: u128,
    allocation: u128,
    work: u128,
}

impl Costs {
    fn new(
        request: &SpartanRequest<'_>,
        operation: Operation,
    ) -> Result<Self, SpartanError> {
        let statement = request.statement;
        let dimensions = statement.shape().dimensions();
        let batch = dimensions.batch_size as u128;
        let rows = dimensions.rows as u128;
        let columns = dimensions.columns as u128;
        let nonzeros = statement.circuit().nonzeros() as u128;
        let rounds =
            u128::from(dimensions.outer_rounds) + u128::from(dimensions.d_y);
        let common = 4096 * (rounds + 1);
        let retained = 256 + 128 * (rounds + 1);
        let (fields, input, work) = match operation {
            #[cfg(feature = "prover")]
            Operation::Prove { witness_bytes } => (
                8 * (batch * rows + batch * columns + rows + columns + batch),
                witness_bytes as u128,
                batch * nonzeros
                    + batch * rows
                    + batch * columns
                    + nonzeros
                    + rows
                    + columns
                    + batch,
            ),
            Operation::Verify { proof_bytes } => (
                8 * (rows + columns + batch),
                proof_bytes as u128,
                nonzeros
                    + rows
                    + columns
                    + batch
                    + statement.public_bits().len() as u128,
            ),
        };
        let live = input + common + 32 * fields;
        let allocation = 4 * common + 64 * fields;
        size(live)?;
        size(allocation)?;
        Ok(Self {
            live,
            retained: input + retained,
            allocation,
            work: 512 * (work + rounds + 1) + 64 * common,
        })
    }
}

fn observation_bytes(
    request: &SpartanRequest<'_>,
) -> Result<usize, SpartanError> {
    let d = request.statement.shape().dimensions();
    let mut bytes =
        288 + 48 * u128::from(d.outer_rounds) + 32 * u128::from(d.d_y);
    for (message, payload) in [
        (Message::Tau, 0),
        (Message::Outer, 0),
        (Message::Triple, 48),
        (Message::Rho, 0),
        (Message::Inner, 0),
        (Message::Witness, 16),
    ] {
        let frame = TranscriptFrameSize::new(message.label().len(), payload)?;
        limit(
            frame.frame_bytes(),
            request.limits.frames.max_frame_bytes,
            SpartanQuantity::TranscriptBytes,
        )?;
        limit(
            size(2 * frame.frame_bytes() as u128)?,
            request.limits.frames.max_frame_capacity_bytes,
            SpartanQuantity::Capacity,
        )?;
        bytes += frame.observed_bytes()? as u128;
    }
    size(bytes)
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        BinaryField128 as F, CodecError, CodecLimits, LayoutLimits,
        TranscriptFrameLimits, TranscriptLabel,
    };
    use b_spartan_pcs::CallerMemory;
    use p3_challenger::CanSample;
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::r1cs::{
        BatchIdentity, Circuit, CircuitDimensions, CircuitInput,
        FrontendLimits, Statement, StatementInput,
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
                let below =
                    actual.checked_sub(1).ok_or("empty resource charge")?;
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
            prepare(
                &request,
                operation,
                &observed,
                &mut CodecBudget::new(exact),
            )?;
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
        let witness = WitnessBatch::new(
            &statement,
            &[255],
            &limits.frontend,
            &mut budget(),
        )?;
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
    fn overflowing_sizes_reject_before_allocation_or_equality_entry()
    -> TestResult {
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
}
