use b_spartan_core::PackedClaim;
use b_spartan_pcs::component;
use p3_sumcheck::ring_switch::bits::BitRingSwitchProof;

use super::super::{frame, pcs_request};
use super::{
    BinaryField128, BitPacking, BitRingSwitch, BitRingSwitchProofError,
    CanObserve, CanSample, CanSampleBits, Case, CommitmentScratch,
    CountingChallenger, FieldChallenger, GrindingChallenger, OpeningError,
    Point, PrimeCharacteristicRing, Proven, RingError, RingEvents, TestResult,
    TowerBytes, Transcript, assert_complete_roundtrip, bit_mle, budget,
    checkpoint, incoming_point, packed_mle,
};

const B1_SEED: u64 = 0x00b1_2026_1117;

#[derive(Clone, Copy)]
enum Mode {
    FullField,
    MixedBoolean,
    Boundary,
}

impl Mode {
    const fn prefix(self, n: usize) -> usize {
        match self {
            Self::FullField => 0,
            Self::MixedBoolean => n / 2,
            Self::Boundary => n,
        }
    }

    fn point(self, n: usize) -> TestResult<Vec<BinaryField128>> {
        let mut point = incoming_point(n, self.prefix(n))?;
        if matches!(self, Self::FullField) && n > 1 {
            point[n - 1] = TowerBytes::from(
                (u128::from(B1_SEED) << 64 | u128::try_from(n)? << 1)
                    .to_le_bytes(),
            )
            .into();
        }
        if matches!(self, Self::MixedBoolean) {
            for (index, coordinate) in point[n..].iter_mut().enumerate() {
                *coordinate = if index % 2 == 0 {
                    BinaryField128::ZERO
                } else {
                    BinaryField128::ONE
                };
            }
        }
        Ok(point)
    }
}

fn seeded_case(n: usize, mode: Mode) -> TestResult<Case> {
    let mut case = Case::new(n, 0)?;
    let mut state = B1_SEED ^ u64::try_from(n)?;
    for byte in &mut case.bits {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *byte = state.to_le_bytes()[7];
    }
    if matches!(mode, Mode::Boundary) {
        case.bits.fill(0);
        let length =
            case.bits.len().checked_mul(8).ok_or(RingError::Overflow)?;
        for index in [0, 7, 8, 127, 128, length - 1] {
            if index < length {
                case.bits[index / 8] |= 1 << (index % 8);
            }
        }
    }
    Ok(case)
}

#[test]
fn twelve_seeded_modes_match_bit_and_packed_mles_and_canonical_bytes()
-> TestResult {
    let mut accepted = 0;
    for n in [0, 1, 8, 9] {
        for mode in [Mode::FullField, Mode::MixedBoolean, Mode::Boundary] {
            let case = seeded_case(n, mode)?;
            let proven = case
                .prove_point(&mut CommitmentScratch::default(), || {
                    mode.point(n)
                })?;
            if n == 9 && matches!(mode, Mode::MixedBoolean) {
                assert_eq!(proven.point[8], BinaryField128::ZERO);
                assert_ne!(proven.point[4], BinaryField128::ZERO);
                assert_ne!(proven.point[4], BinaryField128::ONE);
            }
            assert_complete_roundtrip(&case, proven, mode.prefix(n))?;
            accepted += 1;
        }
    }
    assert_eq!(accepted, 12);
    Ok(())
}

#[test]
fn real_sixteen_seventeen_transition_preserves_original_root_and_claim()
-> TestResult {
    let mut accepted = 0;
    for n in [16, 17] {
        let mut case = seeded_case(n, Mode::FullField)?;
        case.limits.pcs.commitment.max_retained_bytes = 24 << 20;
        let proven = case
            .prove_point(&mut CommitmentScratch::default(), || {
                Mode::FullField.point(n)
            })?;
        assert_complete_roundtrip(&case, proven, 0)?;
        accepted += 1;
    }
    assert_eq!(accepted, 2);
    Ok(())
}

#[derive(Clone, Copy)]
struct Script {
    tensor: BinaryField128,
    product: BinaryField128,
}

struct Controlled<C> {
    inner: CountingChallenger<C>,
    script: Script,
}

impl<C: CanObserve<BinaryField128>> CanObserve<BinaryField128>
    for Controlled<C>
{
    fn observe(&mut self, value: BinaryField128) {
        self.inner.observe(value);
    }
}

impl<C: CanSample<BinaryField128>> CanSample<BinaryField128> for Controlled<C> {
    fn sample(&mut self) -> BinaryField128 {
        let _sampled = self.inner.sample();
        if self.inner.events.fields <= 7 {
            self.script.tensor
        } else {
            self.script.product
        }
    }
}

impl<C: CanSampleBits<usize>> CanSampleBits<usize> for Controlled<C> {
    fn sample_bits(&mut self, bits: usize) -> usize {
        self.inner.sample_bits(bits)
    }
}

impl<C: FieldChallenger<BinaryField128>> FieldChallenger<BinaryField128>
    for Controlled<C>
{
}

impl<C: GrindingChallenger<Witness = BinaryField128>> GrindingChallenger
    for Controlled<C>
{
    type Witness = BinaryField128;

    fn grind(&mut self, bits: usize) -> Self::Witness {
        self.inner.grind(bits)
    }

    fn supports_pow_bits(bits: usize) -> bool {
        C::supports_pow_bits(bits)
    }

    fn check_witness(&mut self, bits: usize, witness: Self::Witness) -> bool {
        self.inner.check_witness(bits, witness)
    }
}

struct ControlledProof {
    proof: BitRingSwitchProof<BinaryField128>,
    point: Point<BinaryField128>,
    value: BinaryField128,
    transcript: Transcript,
}

struct ControlledReplay {
    result: Result<
        (Point<BinaryField128>, BinaryField128),
        BitRingSwitchProofError,
    >,
    transcript: Transcript,
}

fn prove_controlled(
    case: &Case,
    proven: &Proven,
    script: Script,
) -> TestResult<ControlledProof> {
    let context = case.context()?;
    let request = proven.request(&context, &case.limits)?;
    let mut shared = budget()?;
    let mut transcript =
        case.start_with_budget(&context, proven.root, &mut shared)?;
    frame::append_entry(&request, &mut transcript, &mut shared)?;
    let setup = BitRingSwitch::<BinaryField128>::new(&Point::new(
        proven.point.clone(),
    ))?;
    let packing = BitPacking::new(&case.bits)?;
    let (proof, point, value) = {
        let mut challenger = Controlled {
            inner: CountingChallenger {
                inner: transcript.borrow_challenger(),
                events: RingEvents::default(),
            },
            script,
        };
        let result = setup.prove::<p3_binary_field::Ghash128, _, _>(
            &packing,
            &mut challenger,
        );
        assert_eq!(
            challenger.inner.events,
            RingEvents {
                fields: 7 + request.rounds(),
                ..RingEvents::default()
            }
        );
        result
    };
    assert_eq!(setup.incoming_claim(&proof.tensor), proven.value);
    assert_eq!(value, packed_mle(&case.bits, point.as_slice())?);
    Ok(ControlledProof {
        proof,
        point,
        value,
        transcript,
    })
}

fn verify_controlled(
    case: &Case,
    proven: &Proven,
    proof: &BitRingSwitchProof<BinaryField128>,
    script: Script,
) -> TestResult<ControlledReplay> {
    let context = case.context()?;
    let request = proven.request(&context, &case.limits)?;
    let mut shared = budget()?;
    let mut transcript =
        case.start_with_budget(&context, proven.root, &mut shared)?;
    frame::append_entry(&request, &mut transcript, &mut shared)?;
    let setup = BitRingSwitch::<BinaryField128>::new(&Point::new(
        proven.point.clone(),
    ))?;
    let result = {
        let mut challenger = Controlled {
            inner: CountingChallenger {
                inner: transcript.borrow_challenger(),
                events: RingEvents::default(),
            },
            script,
        };
        let result = setup.verify(proof, proven.value, &mut challenger);
        assert_eq!(
            challenger.inner.events,
            RingEvents {
                fields: 7 + request.rounds(),
                ..RingEvents::default()
            }
        );
        result
    };
    Ok(ControlledReplay { result, transcript })
}

#[test]
fn scripted_zero_one_tensor_and_product_challenges_follow_the_exact_schedule()
-> TestResult {
    let case = seeded_case(1, Mode::FullField)?;
    let proven = case.prove(0, &mut CommitmentScratch::default())?;
    for tensor in [BinaryField128::ZERO, BinaryField128::ONE] {
        for product in [BinaryField128::ZERO, BinaryField128::ONE] {
            let script = Script { tensor, product };
            let mut controlled = prove_controlled(&case, &proven, script)?;
            let mut replay =
                verify_controlled(&case, &proven, &controlled.proof, script)?;
            let (point, value) = replay.result?;
            assert_eq!(point.as_slice(), controlled.point.as_slice());
            assert_eq!(point.as_slice(), &[product]);
            assert_eq!(value, controlled.value);
            assert_eq!(
                checkpoint(&mut replay.transcript),
                checkpoint(&mut controlled.transcript)
            );
        }
    }
    Ok(())
}

fn verify_direct_claim(
    case: &Case,
    proven: &Proven,
    point: &Point<BinaryField128>,
    value: BinaryField128,
    transcript: &mut Transcript,
) -> TestResult<Result<(), OpeningError>> {
    let context = case.context()?;
    let request = proven.request(&context, &case.limits)?;
    let claim = PackedClaim::new(point.as_view(), value, &case.shape)?;
    let pcs = pcs_request(&request, &claim, 1 << 20)?;
    Ok(component::verify(
        &proven.opening.pcs,
        &pcs,
        transcript,
        &mut budget()?,
    ))
}

fn check_controlled_terminal(
    case: &Case,
    proven: &Proven,
    product: BinaryField128,
) -> TestResult {
    let script = Script {
        tensor: BinaryField128::ZERO,
        product,
    };
    let mut controlled = prove_controlled(case, proven, script)?;
    let setup = BitRingSwitch::<BinaryField128>::new(&Point::new(
        proven.point.clone(),
    ))?;
    let batch = setup.batch(&Point::new(vec![BinaryField128::ZERO; 7]))?;
    assert_eq!(
        batch.closing_weight(&controlled.point)?,
        BinaryField128::ONE + product
    );
    let mut accepted =
        verify_controlled(case, proven, &controlled.proof, script)?;
    let (point, value) = accepted.result?;
    verify_direct_claim(
        case,
        proven,
        &point,
        value,
        &mut accepted.transcript,
    )??;
    controlled.proof.final_eval += BinaryField128::ONE;
    let mut rejected =
        verify_controlled(case, proven, &controlled.proof, script)?;
    if product == BinaryField128::ZERO {
        assert!(matches!(
            rejected.result,
            Err(BitRingSwitchProofError::FinalCheck)
        ));
    } else {
        let (point, value) = rejected.result?;
        assert_ne!(value, packed_mle(&case.bits, point.as_slice())?);
        assert!(matches!(
            verify_direct_claim(
                case,
                proven,
                &point,
                value,
                &mut rejected.transcript
            )?,
            Err(OpeningError::DirectValue)
        ));
    }
    Ok(())
}

#[test]
fn zero_closing_factor_keeps_the_original_root_opening_mandatory() -> TestResult
{
    let case = seeded_case(1, Mode::Boundary)?;
    let proven = case.prove_point(&mut CommitmentScratch::default(), || {
        let mut point = incoming_point(1, 0)?;
        point[0] = TowerBytes::from(2_u128.to_le_bytes()).into();
        Ok(point)
    })?;
    assert_eq!(proven.value, bit_mle(&case.bits, &proven.point)?);
    for product in [BinaryField128::ZERO, BinaryField128::ONE] {
        check_controlled_terminal(&case, &proven, product)?;
    }
    Ok(())
}
