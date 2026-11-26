use b_spartan_core::{
    BinaryField128, CodecBudget, CodecReader, CodecResource, CodecWriter,
};

use super::resources::{input_storage, limit, size};
use super::types::RoundProof;
use super::{
    SpartanError, SpartanProof, SpartanQuantity, SpartanRequest, WitnessClaim,
};

impl WitnessClaim {
    pub(crate) fn component_storage(&self) -> Result<usize, SpartanError> {
        let stages = self
            .component_stages()
            .map_or(Ok(0), super::types::StagePoints::storage_bound)?;
        size(
            size_of::<Self>() as u128
                + self.point.capacity() as u128
                    * size_of::<BinaryField128>() as u128
                + stages as u128,
        )
    }
}

impl SpartanProof {
    pub(crate) fn encoded_len_for(
        request: &SpartanRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<usize, SpartanError> {
        budget.charge(CodecResource::Work, 0)?;
        limit(1, request.limits.max_work_units, SpartanQuantity::WorkUnits)?;
        budget.charge(CodecResource::Work, 1)?;
        Ok(WireShape::new(request)?.bytes)
    }

    pub(crate) fn encoded_len(
        &self,
        request: &SpartanRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<usize, SpartanError> {
        budget.charge(CodecResource::Work, 0)?;
        let shape = WireShape::new(request)?;
        shape.check_work(0, request)?;
        budget.charge(CodecResource::Work, shape.validation_work)?;
        self.validate(request)?;
        check_memory(request, self.storage()?, 0)?;
        Ok(shape.bytes)
    }

    pub(crate) fn codec_storage(&self) -> Result<usize, SpartanError> {
        self.storage()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn encode_to(
        &self,
        writer: &mut CodecWriter<'_, '_>,
        request: &SpartanRequest<'_>,
    ) -> Result<(), SpartanError> {
        writer.charge_work(0)?;
        let shape = WireShape::new(request)?;
        shape.check_work(shape.bytes, request)?;
        writer.charge_work(shape.validation_work)?;
        self.validate(request)?;
        check_memory(request, self.storage()?, writer.buffer_len())?;
        write_rounds(&self.outer, writer)?;
        for value in self.triple {
            writer.write_field(value)?;
        }
        write_rounds(&self.inner, writer)?;
        writer.write_field(self.witness)?;
        Ok(())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn decode_from(
        reader: &mut CodecReader<'_, '_>,
        request: &SpartanRequest<'_>,
    ) -> Result<Self, SpartanError> {
        reader.charge_work(0)?;
        let shape = WireShape::new(request)?;
        let allocation_work = shape.outer.max(1) as u128
            + shape.inner.max(1) as u128
            + 3 * shape.outer as u128
            + 2 * shape.inner as u128;
        shape.check_work(
            size(shape.bytes as u128 + allocation_work)?,
            request,
        )?;
        check_memory(request, shape.storage_bound()?, reader.buffer_len())?;
        reader.charge_work(shape.validation_work)?;
        let proof = Self {
            outer: read_rounds(reader, shape.outer, 3)?,
            triple: [
                reader.read_field()?,
                reader.read_field()?,
                reader.read_field()?,
            ],
            inner: read_rounds(reader, shape.inner, 2)?,
            witness: reader.read_field()?,
        };
        check_memory(request, proof.storage()?, reader.buffer_len())?;
        Ok(proof)
    }
}

struct WireShape {
    outer: usize,
    inner: usize,
    bytes: usize,
    validation_work: usize,
}

impl WireShape {
    fn new(request: &SpartanRequest<'_>) -> Result<Self, SpartanError> {
        request.statement.binding_len(&request.limits.frontend)?;
        let memory = request.caller_memory;
        if memory.retained_bytes > memory.live_bytes {
            return Err(SpartanError::CallerMemory {
                live: memory.live_bytes,
                retained: memory.retained_bytes,
            });
        }
        let dimensions = request.statement.shape().dimensions();
        let outer = dimensions.outer_rounds as usize;
        let inner = dimensions.d_y as usize;
        Ok(Self {
            outer,
            inner,
            bytes: size(16 * (6 + 3 * outer as u128 + 2 * inner as u128))?,
            validation_work: size(8 + 2 * (outer as u128 + inner as u128))?,
        })
    }

    fn storage_bound(&self) -> Result<usize, SpartanError> {
        let rounds = self.outer as u128 + self.inner as u128;
        let fields = 3 * self.outer as u128 + 2 * self.inner as u128;
        size(
            size_of::<SpartanProof>() as u128
                + 2 * rounds * size_of::<Vec<BinaryField128>>() as u128
                + 32 * fields,
        )
    }

    fn check_work(
        &self,
        extra: usize,
        request: &SpartanRequest<'_>,
    ) -> Result<(), SpartanError> {
        limit(
            size(self.validation_work as u128 + extra as u128)?,
            request.limits.max_work_units,
            SpartanQuantity::WorkUnits,
        )
    }
}

fn check_memory(
    request: &SpartanRequest<'_>,
    proof_bytes: usize,
    buffer_bytes: usize,
) -> Result<(), SpartanError> {
    let inputs = input_storage(request)?;
    limit(
        size(
            inputs
                + request.caller_memory.live_bytes as u128
                + proof_bytes as u128
                + buffer_bytes as u128,
        )?,
        request.limits.max_peak_bytes,
        SpartanQuantity::PeakBytes,
    )?;
    limit(
        size(
            inputs
                + request.caller_memory.retained_bytes as u128
                + proof_bytes as u128,
        )?,
        request.limits.max_retained_bytes,
        SpartanQuantity::RetainedBytes,
    )
}

fn write_rounds(
    proof: &RoundProof,
    writer: &mut CodecWriter<'_, '_>,
) -> Result<(), SpartanError> {
    writer.write_field(proof.claimed_sum)?;
    for round in &proof.round_polys {
        for &value in round {
            writer.write_field(value)?;
        }
    }
    Ok(())
}

fn read_rounds(
    reader: &mut CodecReader<'_, '_>,
    rounds: usize,
    width: usize,
) -> Result<RoundProof, SpartanError> {
    let claimed_sum = reader.read_field()?;
    let count = u64::try_from(rounds).map_err(|_| SpartanError::Overflow)?;
    let wire_width = size(width as u128 * 16)?;
    let mut round_polys = reader.allocate(count, count, wire_width)?;
    limit(
        round_polys.capacity(),
        size(2 * rounds as u128)?,
        SpartanQuantity::Capacity,
    )?;
    let count = u64::try_from(width).map_err(|_| SpartanError::Overflow)?;
    for _ in 0..rounds {
        let mut values = reader.allocate(count, count, 16)?;
        limit(
            values.capacity(),
            size(2 * width as u128)?,
            SpartanQuantity::Capacity,
        )?;
        for _ in 0..width {
            values.push(reader.read_field()?);
        }
        round_polys.push(values);
    }
    Ok(RoundProof {
        claimed_sum,
        round_polys,
        pow_witnesses: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        CodecError, CodecLimits, LayoutLimits, TowerBytes,
        TranscriptFrameLimits,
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
    fn canonical_fields_roundtrip_without_consuming_nested_suffix() -> TestResult
    {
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
            assert_eq!(
                proof.encoded_len(&request, &mut budget())?,
                fields * 16
            );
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
            let mut writer = CodecWriter::new(
                &mut output[..input.len() - 1],
                &mut allowance,
            );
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
}
