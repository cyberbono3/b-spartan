#[path = "envelope/capture.rs"]
mod capture;
#[path = "envelope/context.rs"]
mod context;
#[path = "envelope/error.rs"]
mod error;
#[path = "envelope/wire.rs"]
mod wire;

use b_spartan_core::{
    CodecBudget, CodecResource, Transcript, TranscriptAllocation,
};
use b_spartan_pcs::{CallerMemory, CommitmentRoot, PcsProfile};

use crate::r1cs::Statement;
use crate::ring_switch::{
    RingClaim, RingContext, RingLimits, RingOpening, RingRequest,
    verify_ring_opening,
};
use crate::sumcheck::{
    SpartanLimits, SpartanProof, SpartanRequest, WitnessClaim, verify_reduction,
};

use context::Prepared;
use error::{EnvelopeError, Quantity, bound, size};

struct Envelope {
    allocation: TranscriptAllocation,
    root: CommitmentRoot,
    spartan: SpartanProof,
    claim: WitnessClaim,
    ring: RingOpening,
}

struct EnvelopeRequest<'a> {
    statement: &'a Statement<'a>,
    spartan: &'a SpartanLimits,
    ring: &'a RingLimits,
    profile: PcsProfile,
    caller: CallerMemory,
}

impl EnvelopeRequest<'_> {
    fn check_memory(&self, additional: usize) -> Result<(), EnvelopeError> {
        if self.caller.retained_bytes > self.caller.live_bytes {
            return Err(EnvelopeError::CallerMemory);
        }
        bound(
            size(self.caller.live_bytes as u128 + additional as u128)?,
            self.spartan.max_peak_bytes.min(self.ring.max_peak_bytes),
            Quantity::Peak,
        )?;
        bound(
            size(self.caller.retained_bytes as u128 + additional as u128)?,
            self.spartan
                .max_retained_bytes
                .min(self.ring.max_retained_bytes),
            Quantity::Retained,
        )
    }

    fn statement_storage(&self) -> Result<usize, EnvelopeError> {
        size(
            self.statement.circuit().storage_bytes()? as u128
                + self.statement.public_bits().len() as u128
                + self.statement.batch_identity().as_bytes().len() as u128
                + size_of::<Self>() as u128,
        )
    }
}

impl Prepared<'_> {
    fn spartan_request(
        &self,
        extra: usize,
    ) -> Result<SpartanRequest<'_>, EnvelopeError> {
        Ok(SpartanRequest {
            statement: self.request.statement,
            limits: self.request.spartan,
            caller_memory: self.memory(extra)?,
        })
    }

    fn ring_request<'a>(
        &'a self,
        root: CommitmentRoot,
        claim: &'a WitnessClaim,
        extra: usize,
    ) -> Result<RingRequest<'a>, EnvelopeError> {
        Ok(RingRequest {
            context: &self.ring,
            root,
            claim: RingClaim::new(claim.point(), claim.value(), &self.ring)?,
            limits: self.request.ring,
            caller_memory: self.memory(size(
                extra as u128
                    + self.request.statement_storage()? as u128
                    + claim_storage(claim)? as u128,
            )?)?,
        })
    }

    fn memory(&self, extra: usize) -> Result<CallerMemory, EnvelopeError> {
        let extra = extra as u128 + self.header.capacity() as u128;
        Ok(CallerMemory {
            live_bytes: size(self.request.caller.live_bytes as u128 + extra)?,
            retained_bytes: size(
                self.request.caller.retained_bytes as u128 + extra,
            )?,
        })
    }
}

impl Envelope {
    fn verify(
        &self,
        request: &EnvelopeRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Transcript, EnvelopeError> {
        let mut transcript = Transcript::fresh();
        let context =
            self.prepare(request, &transcript.allocation_snapshot(), budget)?;
        let stored = self.storage()?;
        context.bind(self.root, stored, &mut transcript, budget)?;
        let other = size(
            self.ring.component_storage()? as u128
                + claim_storage(&self.claim)? as u128,
        )?;
        let claim = verify_reduction(
            &self.spartan,
            &context.spartan_request(other)?,
            &mut transcript,
            budget,
        )?;
        if claim.point() != self.claim.point()
            || claim.value() != self.claim.value()
        {
            return Err(EnvelopeError::Claim);
        }
        compare_stages(&claim, &self.claim)?;
        let extra = size(
            self.spartan.codec_storage()? as u128
                + claim_storage(&self.claim)? as u128,
        )?;
        verify_ring_opening(
            &self.ring,
            &context.ring_request(self.root, &claim, extra)?,
            &mut transcript,
            budget,
        )?;
        Ok(transcript)
    }

    fn storage(&self) -> Result<usize, EnvelopeError> {
        size(
            size_of::<Self>() as u128
                + self.spartan.codec_storage()? as u128
                + self.ring.component_storage()? as u128
                + claim_storage(&self.claim)? as u128,
        )
    }

    fn prepare<'a>(
        &self,
        request: &'a EnvelopeRequest<'a>,
        transcript: &TranscriptAllocation,
        budget: &mut CodecBudget,
    ) -> Result<Prepared<'a>, EnvelopeError> {
        budget.charge(CodecResource::Work, 0)?;
        let other = size(
            self.ring.component_storage()? as u128
                + claim_storage(&self.claim)? as u128
                + transcript.allocation_bound(0)? as u128,
        )?;
        self.spartan.encoded_len(
            &SpartanRequest {
                statement: request.statement,
                limits: request.spartan,
                caller_memory: CallerMemory {
                    live_bytes: size(
                        request.caller.live_bytes as u128 + other as u128,
                    )?,
                    retained_bytes: size(
                        request.caller.retained_bytes as u128 + other as u128,
                    )?,
                },
            },
            budget,
        )?;
        Prepared::new(request, transcript, self.storage()?, budget)
    }
}

fn claim_storage(claim: &WitnessClaim) -> Result<usize, EnvelopeError> {
    Ok(claim.component_storage()?)
}

fn compare_stages(
    left: &WitnessClaim,
    right: &WitnessClaim,
) -> Result<(), EnvelopeError> {
    let left = left.component_stages().ok_or(EnvelopeError::Claim)?;
    let right = right.component_stages().ok_or(EnvelopeError::Claim)?;
    if left.outer() != right.outer() || left.inner() != right.inner() {
        return Err(EnvelopeError::Claim);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        BinaryField128 as F, CodecError, CodecLimits, LayoutLimits,
        TranscriptFrameLimits,
    };
    use b_spartan_pcs::{
        CommitmentLimits, CommitmentScratch, GeometryLimits, OpeningCodecError,
        OpeningLimits, TranscriptLimits,
    };
    use p3_challenger::CanSample;
    use p3_field::PrimeCharacteristicRing;
    use p3_sumcheck::ring_switch::bits::BitRingSwitchProofError;

    use super::*;
    use crate::r1cs::{
        BatchIdentity, Circuit, CircuitDimensions, CircuitInput,
        FrontendLimits, StatementInput,
    };
    use crate::ring_switch::{
        RingCodecError, RingCommitRequest, RingError, commit_packed,
        prove_ring_opening,
    };
    use crate::sumcheck::{SpartanError, SpartanStage, envelope_fixture};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const IDENTITY: &[u8] = b"pr5-component-case-v1";
    const EXTERNAL_BYTES: usize = 16 << 20;
    const PCS_RETAINED: usize = 64 << 20;

    struct Case {
        elements: usize,
        circuit: Circuit,
        public: Vec<u8>,
        spartan: SpartanLimits,
        ring: RingLimits,
    }

    struct Proven {
        envelope: Envelope,
        transcript: Transcript,
    }

    fn budget() -> TestResult<CodecBudget> {
        Ok(CodecBudget::new(CodecLimits {
            bytes: 256 << 20,
            allocation: 1024 << 20,
            work: usize::try_from(1_000_000_000_000_u64)?,
        }))
    }

    fn layout(elements: usize) -> TestResult<LayoutLimits> {
        Ok(LayoutLimits {
            max_batch_size: elements,
            max_rows: 1,
            max_input_wires: 130,
            max_public_bits: elements,
            max_private_bits: size(128 * elements as u128)?,
            max_table_elements: size(256 * elements as u128)?,
            max_table_bytes: size(4096 * elements as u128)?,
        })
    }

    fn spartan_limits(elements: usize) -> TestResult<SpartanLimits> {
        let work = usize::try_from(1_000_000_000_000_u64)?;
        Ok(SpartanLimits {
            frontend: FrontendLimits {
                layout: layout(elements)?,
                max_raw_entries: 128,
                max_nonzeros: 128,
                max_circuit_bytes: 4096,
                max_batch_identity_bytes: 64,
                max_live_bytes: 512 << 20,
                max_work_units: work,
            },
            max_peak_bytes: 512 << 20,
            max_retained_bytes: 256 << 20,
            max_work_units: work,
            max_transcript_bytes: 2 << 20,
            frames: TranscriptFrameLimits {
                max_frame_bytes: 1 << 20,
                max_frame_capacity_bytes: 2 << 20,
            },
        })
    }

    fn ring_limits(elements: usize) -> TestResult<RingLimits> {
        let work = usize::try_from(1_000_000_000_000_u64)?;
        Ok(RingLimits {
            layout: layout(elements)?,
            pcs: OpeningLimits {
                commitment: CommitmentLimits {
                    geometry: GeometryLimits {
                        max_packed_elements: elements,
                        max_row_width: 256,
                        max_encoded_rows: size(4 * elements as u128)?,
                        max_tree_depth: 16,
                        max_allocation_bytes: 256 << 20,
                        max_work_units: work,
                    },
                    max_peak_bytes: 512 << 20,
                    max_retained_bytes: PCS_RETAINED,
                    max_work_units: work,
                },
                transcript: TranscriptLimits {
                    max_frame_bytes: 1 << 20,
                    max_buffer_bytes: 2 << 20,
                    max_draws: 16_384,
                },
            },
            max_peak_bytes: 512 << 20,
            max_retained_bytes: 256 << 20,
            max_work_units: work,
            max_transcript_bytes: 2 << 20,
            frames: TranscriptFrameLimits {
                max_frame_bytes: 1 << 20,
                max_frame_capacity_bytes: 2 << 20,
            },
        })
    }

    impl Case {
        fn new(n: u32) -> TestResult<Self> {
            let elements =
                1_usize.checked_shl(n).ok_or(EnvelopeError::Overflow)?;
            let spartan = spartan_limits(elements)?;
            let circuit = Circuit::new(
                CircuitInput {
                    dimensions: CircuitDimensions {
                        rows: 1,
                        public_bits: 1,
                        private_bits: 128,
                    },
                    matrices: [&[&[]], &[&[]], &[&[]]],
                },
                &spartan.frontend,
                &mut budget()?,
            )?;
            Ok(Self {
                elements,
                circuit,
                public: vec![0; elements],
                spartan,
                ring: ring_limits(elements)?,
            })
        }

        fn statement<'a>(
            &'a self,
            public: &'a [u8],
            identity: &'a [u8],
        ) -> TestResult<Statement<'a>> {
            Ok(Statement::new(
                &self.circuit,
                StatementInput {
                    batch_size: self.elements,
                    public_bits: public,
                    batch_identity: BatchIdentity::from(identity),
                },
                &self.spartan.frontend,
                &mut budget()?,
            )?)
        }

        fn request<'a>(
            &'a self,
            statement: &'a Statement<'a>,
            extra: usize,
        ) -> TestResult<EnvelopeRequest<'a>> {
            let live = size(EXTERNAL_BYTES as u128 + extra as u128)?;
            Ok(EnvelopeRequest {
                statement,
                spartan: &self.spartan,
                ring: &self.ring,
                profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
                caller: CallerMemory {
                    live_bytes: live,
                    retained_bytes: live,
                },
            })
        }

        fn bits(&self, zero: bool) -> TestResult<Vec<u8>> {
            use b_spartan_core::TowerBytes;
            use p3_binary_field::Ghash128;

            bound(self.elements, 1 << 17, Quantity::Capacity)?;
            let length = size(16 * self.elements as u128)?;
            let mut bits = Vec::new();
            bits.try_reserve_exact(length)?;
            let n = self.elements.ilog2();
            let factor = |index: u128| {
                let value = 0x00b1_2026_1117
                    ^ u128::from(n)
                    ^ index.wrapping_mul(
                        0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03,
                    );
                Ghash128::from_le_bytes(
                    ((1 << 127) | (value & ((1 << 127) - 1))).to_le_bytes(),
                )
            };
            let factors: [Ghash128; 17] =
                core::array::from_fn(|index| factor(index as u128 + 1));
            for index in 0..self.elements {
                let mut value = if zero { Ghash128::ZERO } else { factor(0) };
                for (bit, &coefficient) in
                    factors.iter().enumerate().take(n as usize)
                {
                    if index & (1 << bit) != 0 {
                        value *= coefficient;
                    }
                }
                bits.extend_from_slice(&<[u8; 16]>::from(TowerBytes::from(
                    F::from(value),
                )));
            }
            Ok(bits)
        }

        fn prove(
            &self,
            statement: &Statement<'_>,
            zero: bool,
        ) -> TestResult<Proven> {
            let bits = self.bits(zero)?;
            let request = self.request(statement, bits.capacity())?;
            let mut budget = budget()?;
            let mut transcript = Transcript::fresh();
            let context = Prepared::new(
                &request,
                &transcript.allocation_snapshot(),
                0,
                &mut budget,
            )?;
            let mut scratch = CommitmentScratch::default();
            let state = commit_packed(
                &RingCommitRequest {
                    context: &context.ring,
                    bits: &bits,
                    limits: &self.ring,
                    caller_memory: context
                        .memory(request.statement_storage()?)?,
                },
                &mut scratch,
                &mut budget,
            )?;
            let root = state.root();
            let state_bytes = size(PCS_RETAINED as u128 + bits.len() as u128)?;
            context.bind(root, state_bytes, &mut transcript, &mut budget)?;
            let generated = envelope_fixture::run(
                &context.spartan_request(state_bytes)?,
                &bits,
                &mut transcript,
                &mut budget,
            )?;
            assert_eq!(
                generated.claim.point().len(),
                self.elements.ilog2() as usize + 7
            );
            assert_eq!(generated.claim.value() == F::ZERO, zero);
            let ring = prove_ring_opening(
                state,
                &context.ring_request(
                    root,
                    &generated.claim,
                    generated.storage_bytes,
                )?,
                &mut transcript,
                &mut budget,
            )?;
            Ok(Proven {
                envelope: Envelope {
                    allocation: transcript.allocation_snapshot(),
                    root,
                    spartan: generated.proof,
                    claim: generated.claim,
                    ring,
                },
                transcript,
            })
        }
    }

    #[test]
    fn synthetic_oracle_work_respects_the_current_limit() -> TestResult {
        use crate::sumcheck::SpartanQuantity;
        use b_spartan_core::TranscriptWork;

        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let bits = case.bits(false)?;
        let mut transcript = Transcript::fresh();
        let engine = transcript.allocation_bound(1328)?;
        let driver_work = size(
            40_960
                + TranscriptWork::observe(1328)?
                + 11 * TranscriptWork::draw(engine as u128 + 1360)?,
        )?;
        let mut limits = spartan_limits(case.elements)?;
        limits.max_work_units = driver_work;
        let request = SpartanRequest {
            statement: &statement,
            limits: &limits,
            caller_memory: CallerMemory {
                live_bytes: EXTERNAL_BYTES,
                retained_bytes: EXTERNAL_BYTES,
            },
        };
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 1 << 20,
        });
        assert!(matches!(
            envelope_fixture::run(&request, &bits, &mut transcript, &mut shared),
            Err(SpartanError::Limit { quantity: SpartanQuantity::WorkUnits, actual, limit })
                if limit == driver_work && actual > limit
        ));
        Ok(())
    }

    #[test]
    fn projected_context_work_rejects_before_header_allocation() -> TestResult {
        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let header_bytes = expected_header(&statement)?.len();
        let mut limited = spartan_limits(case.elements)?;
        limited.max_work_units = size(2 * header_bytes as u128 + 2)?;
        let request = EnvelopeRequest {
            spartan: &limited,
            ..case.request(&statement, 0)?
        };
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 1 << 20,
        });
        assert!(matches!(
            Prepared::new(
                &request,
                &Transcript::fresh().allocation_snapshot(),
                0,
                &mut shared
            ),
            Err(EnvelopeError::Limit {
                quantity: Quantity::Work,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn continuous_branches_match_typed_and_byte_verification() -> TestResult {
        for n in [0, 1, 8, 9, 16, 17] {
            let case = Case::new(n)?;
            let statement = case.statement(&case.public, IDENTITY)?;
            let request = case.request(&statement, 0)?;
            let mut proven = case.prove(&statement, false)?;
            let bytes = proven.envelope.encode(&request, &mut budget()?)?;
            let repeated = proven.envelope.encode(&request, &mut budget()?)?;
            assert_eq!(bytes, repeated);
            let mut typed = proven.envelope.verify(&request, &mut budget()?)?;
            let (decoded, mut replay) =
                Envelope::decode_and_verify(&bytes, &request, &mut budget()?)?;
            assert_eq!(decoded.encode(&request, &mut budget()?)?, bytes);
            if n == 9 {
                assert_recursive_eof(bytes.clone(), &request)?;
            }
            assert_eq!(decoded.claim.point(), proven.envelope.claim.point());
            assert_eq!(decoded.claim.value(), proven.envelope.claim.value());
            compare_stages(&decoded.claim, &proven.envelope.claim)?;
            let checkpoints: [F; 4] =
                core::array::from_fn(|_| proven.transcript.sample());
            for checkpoint in checkpoints {
                assert_eq!(CanSample::<F>::sample(&mut typed), checkpoint);
                assert_eq!(CanSample::<F>::sample(&mut replay), checkpoint);
            }
            capture::write_if_requested(
                n,
                &bytes,
                &proven.envelope,
                &checkpoints,
            )?;
        }
        Ok(())
    }

    fn assert_recursive_eof(
        mut bytes: Vec<u8>,
        request: &EnvelopeRequest<'_>,
    ) -> TestResult {
        bytes.push(0);
        assert!(matches!(
            Envelope::decode_and_verify(&bytes, request, &mut budget()?),
            Err(EnvelopeError::RingCodec(RingCodecError::Codec(
                CodecError::TrailingBytes { remaining: 1 }
            )))
        ));
        Ok(())
    }

    fn expected_header(statement: &Statement<'_>) -> TestResult<Vec<u8>> {
        let mut expected = Vec::new();
        expected.try_reserve_exact(256)?;
        expected.extend_from_slice(&1_u32.to_le_bytes());
        expected.extend_from_slice(&0_u32.to_le_bytes());
        expected.extend_from_slice(statement.circuit().digest().as_bytes());
        expected.extend_from_slice(&1_u32.to_le_bytes());
        expected.extend_from_slice(
            &u64::try_from(statement.shape().original().batch_size)?
                .to_le_bytes(),
        );
        expected.extend_from_slice(
            &u64::try_from(statement.batch_identity().as_bytes().len())?
                .to_le_bytes(),
        );
        expected.extend_from_slice(statement.batch_identity().as_bytes());
        expected.extend_from_slice(
            &u64::try_from(statement.public_bits().len())?.to_le_bytes(),
        );
        expected.extend_from_slice(statement.public_bits());
        Ok(expected)
    }

    #[test]
    fn header_matches_independent_fixed_width_bytes() -> TestResult {
        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let proven = case.prove(&statement, false)?;
        let request = case.request(&statement, 0)?;
        let bytes = proven.envelope.encode(&request, &mut budget()?)?;
        let expected = expected_header(&statement)?;
        assert_eq!(&bytes[..expected.len()], expected);
        let root: [u8; 32] = proven.envelope.root.into();
        assert_eq!(&bytes[expected.len()..expected.len() + 32], root);
        Ok(())
    }

    #[test]
    fn altered_header_and_expected_statement_reject() -> TestResult {
        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let request = case.request(&statement, 0)?;
        let proven = case.prove(&statement, false)?;
        let bytes = proven.envelope.encode(&request, &mut budget()?)?;
        Envelope::decode_and_verify(&bytes, &request, &mut budget()?)?;
        for offset in [0, 4, 8, 60, 68 + IDENTITY.len()] {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            assert!(matches!(
                Envelope::decode_and_verify(&changed, &request, &mut budget()?),
                Err(EnvelopeError::Context)
            ));
        }
        let mut changed_public = case.public.clone();
        changed_public[0] = 1;
        for (public, identity) in [
            (changed_public.as_slice(), IDENTITY),
            (case.public.as_slice(), b"pr5-component-case-v2".as_slice()),
        ] {
            let changed = case.statement(public, identity)?;
            let changed_request = case.request(&changed, 0)?;
            assert!(matches!(
                Envelope::decode_and_verify(
                    &bytes,
                    &changed_request,
                    &mut budget()?
                ),
                Err(EnvelopeError::Context)
            ));
            case.prove(&changed, false)?
                .envelope
                .verify(&changed_request, &mut budget()?)?;
        }
        Ok(())
    }

    #[test]
    fn truncation_and_trailing_bytes_are_bounded() -> TestResult {
        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let request = case.request(&statement, 0)?;
        let proven = case.prove(&statement, false)?;
        let bytes = proven.envelope.encode(&request, &mut budget()?)?;
        Envelope::decode_and_verify(&bytes, &request, &mut budget()?)?;
        assert!(matches!(
            Envelope::decode_and_verify(&bytes[..32], &request, &mut budget()?),
            Err(EnvelopeError::Codec(CodecError::Truncated { .. }))
        ));
        let mut truncated_budget = budget()?;
        assert!(matches!(
            Envelope::decode_and_verify(
                &bytes[..bytes.len() - 1],
                &request,
                &mut truncated_budget
            ),
            Err(EnvelopeError::RingCodec(RingCodecError::Pcs(
                OpeningCodecError::Codec(CodecError::Truncated { .. })
            )))
        ));
        assert!(matches!(
            truncated_budget.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        let mut trailing = bytes;
        trailing.push(0);
        assert!(matches!(
            Envelope::decode_and_verify(&trailing, &request, &mut budget()?),
            Err(EnvelopeError::RingCodec(RingCodecError::Ring(
                RingError::Limit {
                    quantity: crate::ring_switch::RingQuantity::Capacity,
                    ..
                }
            )))
        ));
        Ok(())
    }

    #[test]
    fn well_formed_false_initial_claim_and_changed_root_reject() -> TestResult {
        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let request = case.request(&statement, 0)?;
        let proven = case.prove(&statement, false)?;
        let bytes = proven.envelope.encode(&request, &mut budget()?)?;
        Envelope::decode_and_verify(&bytes, &request, &mut budget()?)?;
        let header = expected_header(&statement)?.len();
        let mut false_sum = bytes.clone();
        false_sum[header + 32] ^= 1;
        assert!(matches!(
            Envelope::decode_and_verify(&false_sum, &request, &mut budget()?),
            Err(EnvelopeError::Spartan(SpartanError::InitialClaim {
                stage: SpartanStage::Outer
            }))
        ));
        let mut changed_root = bytes;
        changed_root[header] ^= 1;
        assert!(matches!(
            Envelope::decode_and_verify(
                &changed_root,
                &request,
                &mut budget()?
            ),
            Err(EnvelopeError::RingCodec(RingCodecError::Ring(
                RingError::Reduction(BitRingSwitchProofError::ClaimMismatch)
            )))
        ));
        Ok(())
    }

    #[test]
    fn dropped_transcript_does_not_waive_current_memory_limits() -> TestResult {
        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let Proven {
            envelope,
            transcript,
        } = case.prove(&statement, false)?;
        drop(transcript);
        for (peak, expected) in
            [(true, Quantity::Peak), (false, Quantity::Transcript)]
        {
            let mut limits = ring_limits(case.elements)?;
            if peak {
                limits.max_peak_bytes = 1;
            } else {
                limits.max_transcript_bytes = envelope
                    .allocation
                    .allocation_bound(0)?
                    .checked_sub(1)
                    .ok_or(EnvelopeError::Overflow)?;
            }
            let request = EnvelopeRequest {
                ring: &limits,
                ..case.request(&statement, 0)?
            };
            assert!(matches!(
                envelope.encode(&request, &mut budget()?),
                Err(EnvelopeError::Limit { quantity, .. }) if quantity == expected
            ));
        }
        envelope.encode(&case.request(&statement, 0)?, &mut budget()?)?;
        Ok(())
    }

    #[test]
    fn owned_encoding_survives_the_completed_transcript() -> TestResult {
        for (n, zero) in [(0, true), (9, false)] {
            let case = Case::new(n)?;
            let statement = case.statement(&case.public, IDENTITY)?;
            let request = case.request(&statement, 0)?;
            let Proven {
                envelope,
                transcript,
            } = case.prove(&statement, zero)?;
            let before = envelope.encode(&request, &mut budget()?)?;
            drop(transcript);
            let first = envelope.encode(&request, &mut budget()?)?;
            assert_eq!(before, first);
            assert_eq!(envelope.encode(&request, &mut budget()?)?, first);
            envelope.verify(&request, &mut budget()?)?;
            let (decoded, completed) =
                Envelope::decode_and_verify(&first, &request, &mut budget()?)?;
            drop(completed);
            assert_eq!(decoded.encode(&request, &mut budget()?)?, first);
            compare_stages(&decoded.claim, &envelope.claim)?;
        }
        Ok(())
    }

    #[test]
    fn child_codecs_share_the_enclosing_byte_allowance() -> TestResult {
        use b_spartan_core::CodecWriter;

        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let request = case.request(&statement, 0)?;
        let proven = case.prove(&statement, false)?;
        let envelope = &proven.envelope;
        let context = envelope.prepare(
            &request,
            &proven.envelope.allocation,
            &mut budget()?,
        )?;
        let stored = envelope.spartan.codec_storage()?;
        let length = envelope.ring.encoded_len(
            &context.ring_request(envelope.root, &envelope.claim, stored)?,
            &proven.envelope.allocation,
            &mut budget()?,
        )?;
        let allowance = || {
            CodecBudget::new(CodecLimits {
                bytes: length,
                allocation: 1 << 20,
                work: 1_000_000_000,
            })
        };
        let mut output = vec![0; length];
        envelope.ring.encode_into(
            &context.ring_request(
                envelope.root,
                &envelope.claim,
                size(stored as u128 + output.capacity() as u128)?,
            )?,
            &proven.envelope.allocation,
            &mut output,
            &mut allowance(),
        )?;
        let spartan_request =
            context.spartan_request(envelope.ring.component_storage()?)?;
        let spartan_length = envelope
            .spartan
            .encoded_len(&spartan_request, &mut budget()?)?;
        let mut child_budget = allowance();
        let mut writer =
            CodecWriter::new(&mut output[..spartan_length], &mut child_budget);
        envelope.spartan.encode_to(&mut writer, &spartan_request)?;
        writer.finish()?;
        let mut shared = allowance();
        assert!(matches!(
            envelope.encode(&request, &mut shared),
            Err(EnvelopeError::RingCodec(
                crate::ring_switch::RingCodecError::Codec(
                    CodecError::ResourceLimit {
                        resource: CodecResource::Bytes,
                        ..
                    }
                )
            ))
        ));
        assert!(matches!(
            shared.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        envelope.encode(&request, &mut budget()?)?;
        Ok(())
    }

    #[test]
    fn current_limits_and_failed_budget_do_not_change_owned_proof() -> TestResult
    {
        let case = Case::new(1)?;
        let statement = case.statement(&case.public, IDENTITY)?;
        let request = case.request(&statement, 0)?;
        let Proven {
            envelope,
            transcript,
        } = case.prove(&statement, false)?;
        drop(transcript);
        let bytes = envelope.encode(&request, &mut budget()?)?;
        let mut tightened = ring_limits(case.elements)?;
        tightened.max_retained_bytes = 1;
        let constrained = EnvelopeRequest {
            ring: &tightened,
            ..case.request(&statement, 0)?
        };
        assert!(matches!(
            envelope.encode(&constrained, &mut budget()?),
            Err(EnvelopeError::Limit {
                quantity: Quantity::Retained,
                ..
            })
        ));
        let mut exhausted = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 1 << 20,
            work: 1 << 20,
        });
        assert!(matches!(
            envelope.encode(&request, &mut exhausted),
            Err(EnvelopeError::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Bytes,
                ..
            }))
        ));
        assert!(matches!(
            envelope.encode(&request, &mut exhausted),
            Err(EnvelopeError::Codec(CodecError::Failed))
        ));
        assert_eq!(envelope.encode(&request, &mut budget()?)?, bytes);
        envelope.verify(&request, &mut budget()?)?;
        Ok(())
    }
}
