use std::collections::{BTreeSet, VecDeque};

use b_spartan_core::TranscriptLabel;
use p3_challenger::{CanObserve, CanSample};

use super::*;

struct LevelBytes([u8; 56]);

impl TryFrom<&LevelGeometry> for LevelBytes {
    type Error = Box<dyn Error>;

    fn try_from(level: &LevelGeometry) -> Result<Self, Self::Error> {
        let words = [
            u64::try_from(level.input_elements)?,
            u64::try_from(level.row_count)?,
            u64::try_from(level.row_width)?,
            u64::from(level.fold_variables),
            u64::try_from(level.encoded_rows)?,
            u64::from(level.tree_depth),
            u64::try_from(level.queries)?,
        ];
        let mut bytes = [0; 56];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words)
        {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        Ok(Self(bytes))
    }
}

struct Reference {
    engine: b_spartan_tests::ReferenceChallenger,
    samples: Vec<BinaryField128>,
}

impl Reference {
    fn fresh() -> TestResult<Self> {
        Ok(Self {
            engine: b_spartan_tests::ReferenceChallenger::new(1 << 20)?,
            samples: Vec::new(),
        })
    }

    fn observe(&mut self, bytes: &[u8]) -> TestResult {
        Ok(self.engine.observe(bytes)?)
    }

    fn frame(&mut self, label: &[u8], payload: &[u8]) -> TestResult {
        Ok(self.engine.frame(label, payload)?)
    }

    fn sample(&mut self) -> TestResult<BinaryField128> {
        let field = BinaryField128::from_le_bytes(self.engine.sample()?);
        self.samples.push(field);
        Ok(field)
    }

    fn context(&mut self, request: &OpeningRequest<'_>) -> TestResult {
        let mut payload = b"\x11\0\0\0pcs-s3-opening-v1\x1a\0\0\0binary-spartan/research-v1\x22\0\0\0ligerito-native-gf128-extension-v2\x22\0\0\0row-major/point-msb/pack-lsb128-v1\x18\0\0\0tower128-ghash-native-v1".to_vec();
        let branch = match request.geometry.branch() {
            PcsBranch::Direct => 0_u64,
            PcsBranch::SmallRecursive => 1,
            PcsBranch::LargeRecursive => 2,
        };
        for word in [
            branch,
            u64::try_from(request.geometry.packed_elements())?,
            u64::try_from(request.geometry.terminal_elements())?,
            u64::try_from(request.geometry.levels().len())?,
        ] {
            payload.extend_from_slice(&word.to_le_bytes());
        }
        for level in request.geometry.levels() {
            payload.extend_from_slice(&LevelBytes::try_from(level)?.0);
        }
        payload.extend_from_slice(&<[u8; 32]>::from(request.root));
        let point = request.claim.point().into_slice();
        payload.extend_from_slice(&u64::try_from(point.len())?.to_le_bytes());
        for coordinate in point {
            payload.extend_from_slice(&coordinate.to_repr().to_le_bytes());
        }
        payload
            .extend_from_slice(&request.claim.value().to_repr().to_le_bytes());
        self.frame(b"pcs/opening/context", &payload)
    }

    fn level(&mut self, index: usize, level: &LevelGeometry) -> TestResult {
        let mut payload = u64::try_from(index)?.to_le_bytes().to_vec();
        payload.extend_from_slice(&LevelBytes::try_from(level)?.0);
        self.frame(b"pcs/opening/level", &payload)
    }

    fn field(&mut self, value: BinaryElem128) -> TestResult {
        let tower =
            BinaryField128::from(Ghash128::from_repr(value.poly().value()));
        self.observe(&tower.to_repr().to_le_bytes())
    }

    fn terminal(&mut self, table: &[BinaryElem128]) -> TestResult {
        let mut payload = u64::try_from(table.len())?.to_le_bytes().to_vec();
        for value in table {
            let tower =
                BinaryField128::from(Ghash128::from_repr(value.poly().value()));
            payload.extend_from_slice(&tower.to_repr().to_le_bytes());
        }
        self.frame(b"pcs/opening/terminal", &payload)
    }

    fn queries(&mut self, domain: usize) -> TestResult {
        let mut distinct = BTreeSet::new();
        for _ in 0..4096 {
            let value = self.sample()?.to_repr();
            distinct.insert(
                usize::try_from(value & u128::from(u32::MAX))? % domain,
            );
            if distinct.len() == 160 {
                return Ok(());
            }
        }
        Err("independent query stream exhausted".into())
    }

    fn replay(
        &mut self,
        request: &OpeningRequest<'_>,
        proof: &OpeningProof,
        stop_query: Option<usize>,
    ) -> TestResult {
        self.context(request)?;
        match proof {
            OpeningProof::Direct(proof) => self.terminal(&proof.table),
            OpeningProof::Recursive(proof) => {
                self.recursive(request.geometry, proof, stop_query)
            }
        }
    }

    fn recursive(
        &mut self,
        geometry: &CandidateGeometry,
        proof: &RecursiveOpening,
        stop_query: Option<usize>,
    ) -> TestResult {
        let _initial_coefficient = self.sample()?;
        for (index, (level, opening)) in
            geometry.levels().iter().zip(&proof.levels).enumerate()
        {
            self.level(index, level)?;
            let mut folds = Vec::new();
            for &(constant, linear, quadratic) in &opening.rounds {
                self.field(constant)?;
                self.field(linear)?;
                self.field(quadratic)?;
                folds.push(self.sample()?);
            }
            match opening.next_root {
                Some(root) => self.observe(&<[u8; 32]>::from(root))?,
                None => self.terminal(&proof.terminal)?,
            }
            if stop_query == index.checked_add(1) {
                return Ok(());
            }
            self.queries(level.encoded_rows)?;
            if opening.next_root.is_some() {
                let alpha = self.sample()?;
                let sum = folded_batch(&opening.rows, &folds, alpha);
                self.observe(&sum.to_repr().to_le_bytes())?;
                let _beta = self.sample()?;
            }
        }
        Ok(())
    }
}

fn folded_batch(
    rows: &[Vec<BinaryElem128>],
    folds: &[BinaryField128],
    alpha: BinaryField128,
) -> BinaryField128 {
    let one = BinaryField128::from_repr(1);
    let mut power = one;
    let mut sum = BinaryField128::from_repr(0);
    for row in rows {
        let mut values: Vec<_> = row
            .iter()
            .map(|value| {
                BinaryField128::from(Ghash128::from_repr(value.poly().value()))
            })
            .collect();
        for &coordinate in folds {
            values = values
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| (one + coordinate) * pair[0] + coordinate * pair[1])
                .collect();
        }
        sum += power * values[0];
        power *= alpha;
    }
    sum
}

fn prefix(
    engine: &mut Transcript,
    reference: &mut Reference,
    payload: &[u8],
) -> TestResult {
    engine.append_message(
        &TranscriptLabel::from(b"s4/component-prefix".as_slice()),
        payload,
        128,
    )?;
    reference.frame(b"s4/component-prefix", payload)?;
    for bytes in [[0; 16], [0xa7; 16]] {
        engine.observe(BinaryField128::from_le_bytes(bytes));
        reference.observe(&bytes)?;
    }
    for _ in 0..3 {
        assert_eq!(
            CanSample::<BinaryField128>::sample(engine),
            reference.sample()?
        );
    }
    reference.samples.clear();
    Ok(())
}

fn suffix(engine: &mut Transcript, reference: &mut Reference) -> TestResult {
    for _ in 0..3 {
        assert_eq!(
            CanSample::<BinaryField128>::sample(engine),
            reference.sample()?
        );
    }
    engine.append_message(
        &TranscriptLabel::from(b"s4/component-suffix".as_slice()),
        &[0x39; 17],
        128,
    )?;
    reference.frame(b"s4/component-suffix", &[0x39; 17])?;
    for _ in 0..3 {
        assert_eq!(
            CanSample::<BinaryField128>::sample(engine),
            reference.sample()?
        );
    }
    Ok(())
}

fn check_continuation(variables: u32, preceding: &[u8]) -> TestResult {
    let limits = limits();
    let table = table(variables, DataMode::FullField);
    let geometry =
        CandidateGeometry::new(table.len(), &limits.commitment.geometry)?;
    let mut scratch = CommitmentScratch::default();
    let state = commit_for_opening(
        &mut scratch,
        CommitmentRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &geometry,
            table: &table,
            limits: &limits.commitment,
        },
    )?;
    let root = state.root();
    let point = point(variables, DataMode::FullField);
    let shape = shape(variables)?;
    let claim =
        PackedClaim::new(PointView::new(&point), mle(&table, &point), &shape)?;
    let request = OpeningRequest {
        caller_memory: crate::CallerMemory {
            live_bytes: 0,
            retained_bytes: 0,
        },
        wire_version: crate::OpeningWireVersion::V1,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &geometry,
        root,
        claim: &claim,
        limits: &limits,
    };
    let mut engine = Transcript::fresh();
    let mut reference = Reference::fresh()?;
    prefix(&mut engine, &mut reference, preceding)?;
    let mut budget = limits.budget();
    let (proof, probe) = {
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        let proof = open_for_test(state, &request, &mut transcript)?;
        (proof, transcript.probe)
    };
    reference.replay(&request, &proof, None)?;
    assert_eq!(probe.samples, reference.samples);
    assert!(probe.script.is_empty());
    if variables <= 8 {
        assert!(probe.samples.is_empty());
    }
    suffix(&mut engine, &mut reference)?;

    let mut engine = Transcript::fresh();
    let mut reference = Reference::fresh()?;
    prefix(&mut engine, &mut reference, preceding)?;
    let mut budget = limits.budget();
    let verified = {
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        proof.verify_inner(&request, &mut transcript)?;
        transcript.probe
    };
    reference.replay(&request, &proof, None)?;
    assert_eq!(verified.samples, reference.samples);
    assert_eq!(verified.samples, probe.samples);
    assert_eq!(verified.calls, probe.calls);
    suffix(&mut engine, &mut reference)
}

struct RetainedCoreVerification {
    probe: TranscriptProbe,
    diagnostic_samples: [BinaryField128; 4],
    allocation: b_spartan_core::TranscriptAllocation,
}

fn verify_retaining_core(
    case: &Case,
    limits: &TestOpeningLimits,
) -> TestResult<RetainedCoreVerification> {
    assert!(case.initial_alpha.is_none());
    let claim = case.claim()?;
    let request = case.request(&claim, limits);
    let mut engine = Transcript::fresh();
    let mut budget = limits.budget();
    let (result, probe) = {
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        let result = case.proof.verify_inner(&request, &mut transcript);
        (result, transcript.probe)
    };
    let diagnostic_samples = std::array::from_fn(|_| {
        CanSample::<BinaryField128>::sample(&mut engine)
    });
    result?;
    Ok(RetainedCoreVerification {
        probe,
        diagnostic_samples,
        allocation: engine.allocation_snapshot(),
    })
}

fn check_unscripted_retained_core(variables: u32) -> TestResult {
    let limits = limits();
    let case = Case::new(variables, DataMode::FullField, &limits)?;
    let control = case.attempt(&limits, None)?;
    control.result?;
    let verified = verify_retaining_core(&case, &limits)?;
    assert!(verified.probe.script.is_empty());
    assert!(verified.probe.failure.is_none());
    assert_eq!(verified.probe.calls, control.probe.calls);
    assert_eq!(verified.probe.samples, control.probe.samples);
    let claim = case.claim()?;
    let request = case.request(&claim, &limits);
    let mut reference = Reference::fresh()?;
    reference.replay(&request, &case.proof, None)?;
    assert_eq!(verified.probe.samples, reference.samples);
    for actual in verified.diagnostic_samples {
        assert_eq!(actual, reference.sample()?);
    }
    capture_unscripted_case(&case, &verified, &limits)
}

fn capture_unscripted_case(
    case: &Case,
    verified: &RetainedCoreVerification,
    limits: &TestOpeningLimits,
) -> TestResult {
    use std::io::Write;

    use sha2::{Digest, Sha256};

    let Some(directory) = std::env::var_os("B_SPARTAN_PCS_CAPTURE_DIR") else {
        return Ok(());
    };
    let directory = std::path::PathBuf::from(directory);
    let variables = case.geometry.packed_elements().ilog2();
    if !directory.is_absolute() || ![9, 17].contains(&variables) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput).into());
    }
    std::fs::create_dir(&directory)?;
    let mut digest = Sha256::new();
    for value in table(variables, DataMode::FullField) {
        digest.update(value.to_repr().to_le_bytes());
    }
    let mut context = std::fs::File::create_new(directory.join("context.bin"))?;
    context.write_all(b"pcs-capture-v1/core-fresh-v1")?;
    context.write_all(&variables.to_le_bytes())?;
    context.write_all(&digest.finalize())?;
    context.write_all(&<[u8; 32]>::from(case.root))?;
    for value in case.point.iter().chain(std::iter::once(&case.value)) {
        context.write_all(&value.to_repr().to_le_bytes())?;
    }
    write_capture_fields(&directory, "samples.bin", &verified.probe.samples)?;
    write_capture_fields(
        &directory,
        "continuation.bin",
        &verified.diagnostic_samples,
    )?;
    let bytes = capture_proof_bytes(case, verified, limits)?;
    std::fs::File::create_new(directory.join("proof.bin"))?.write_all(&bytes)?;
    Ok(())
}

fn write_capture_fields(
    directory: &std::path::Path,
    filename: &str,
    fields: &[BinaryField128],
) -> TestResult {
    use std::io::Write;

    if fields.len() > 20_000 {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
    }
    let mut output = std::fs::File::create_new(directory.join(filename))?;
    for value in fields {
        output.write_all(&value.to_repr().to_le_bytes())?;
    }
    Ok(())
}

fn capture_proof_bytes(
    case: &Case,
    verified: &RetainedCoreVerification,
    limits: &TestOpeningLimits,
) -> TestResult<Vec<u8>> {
    use b_spartan_core::{CodecLimits, CodecWriter};

    let claim = case.claim()?;
    let mut request = case.request(&claim, limits);
    request.caller_memory.live_bytes = 8 << 20;
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 2 << 20,
        allocation: 8 << 20,
        work: 1 << 32,
    });
    let length = wire::encoded_len(
        &case.proof,
        &request,
        &verified.allocation,
        &mut budget,
    )?;
    if length > 1 << 20 {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
    }
    let count = u64::try_from(length)?;
    let mut bytes = budget.allocate::<u8>(count, count)?;
    if bytes.capacity() > 2 << 20 {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
    }
    bytes.resize(length, 0);
    let mut writer = CodecWriter::new(&mut bytes, &mut budget);
    wire::encode_into(&case.proof, &request, &verified.allocation, &mut writer)?;
    writer.finish()?;
    Ok(bytes)
}

#[test]
fn s4_unscripted_verifier_retains_core_n9() -> TestResult {
    check_unscripted_retained_core(9)
}

#[test]
fn s4_unscripted_verifier_retains_core_n17() -> TestResult {
    check_unscripted_retained_core(17)
}

#[test]
fn s4_pcs_continuation_vectors() -> TestResult {
    for variables in [0, 1, 8, 9, 16, 17] {
        check_continuation(variables, &[0xc3; 17])?;
    }
    Ok(())
}

#[test]
fn s4_framing_and_pending_output_vectors() -> TestResult {
    for length in [0, 1, 15, 16, 17, 31, 32, 33] {
        check_continuation(0, &vec![0x53; length])?;
    }
    Ok(())
}

#[test]
fn s4_context_changes_have_independent_checkpoints() -> TestResult {
    let limits = limits();
    let mut checkpoints = Vec::new();
    for variant in 0..6 {
        let variables = u32::from(variant == 4) + 1;
        let shape = shape(variables)?;
        let geometry = CandidateGeometry::new(
            1_usize << variables,
            &limits.commitment.geometry,
        )?;
        let coordinate =
            BinaryField128::from_repr(if variant == 3 { 8 } else { 7 });
        let point = vec![coordinate; variables as usize];
        let value =
            BinaryField128::from_repr(if variant == 2 { 11 } else { 9 });
        let claim = PackedClaim::new(PointView::new(&point), value, &shape)?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &geometry,
            root: CommitmentRoot::from([if variant == 1 { 4 } else { 3 }; 32]),
            claim: &claim,
            limits: &limits,
        };
        let mut engine = Transcript::fresh();
        let mut reference = Reference::fresh()?;
        prefix(&mut engine, &mut reference, &[u8::from(variant == 5)])?;
        let mut budget = limits.budget();
        let actual = {
            let mut transcript = PcsTranscript::new(
                &mut engine,
                &mut budget,
                &limits.transcript,
            )?;
            transcript.context(&request)?;
            transcript.challenge()?;
            transcript.probe.samples[0]
        };
        reference.context(&request)?;
        assert_eq!(actual, reference.sample()?);
        assert!(!checkpoints.contains(&actual));
        checkpoints.push(actual);
    }
    Ok(())
}

pub(crate) struct ExhaustionScript {
    pub(crate) script: VecDeque<BinaryField128>,
    prefix_calls: usize,
    prefix_draws: usize,
}

impl ExhaustionScript {
    pub(crate) fn assert_exhausted(
        &self,
        actual: &TranscriptProbe,
        accepted: &TranscriptProbe,
    ) {
        assert_eq!(actual.calls.len(), self.prefix_calls + 4096);
        assert_eq!(actual.samples.len(), self.prefix_draws + 4096);
        assert_eq!(
            actual.calls[..self.prefix_calls],
            accepted.calls[..self.prefix_calls]
        );
        assert!(
            actual.calls[self.prefix_calls..]
                .iter()
                .all(|&call| call == TranscriptCall::Challenge)
        );
        assert_eq!(
            actual.samples[..self.prefix_draws],
            accepted.samples[..self.prefix_draws]
        );
        assert!(
            actual.samples[self.prefix_draws..]
                .iter()
                .all(|value| *value == BinaryField128::from_repr(0))
        );
        assert!(actual.script.is_empty());
    }
}

pub(crate) fn exhaustion_script(
    probe: &TranscriptProbe,
    query_occurrence: usize,
) -> TestResult<ExhaustionScript> {
    let selected = query_occurrence
        .checked_sub(1)
        .ok_or("zero query occurrence")?;
    let query = probe
        .calls
        .iter()
        .enumerate()
        .filter(|(_, call)| **call == TranscriptCall::Queries)
        .nth(selected)
        .map(|(index, _)| index)
        .ok_or("query occurrence absent from accepted control")?;
    let prefix_draws = probe.calls[..query]
        .iter()
        .filter(|&&call| call == TranscriptCall::Challenge)
        .count();
    let mut script: VecDeque<_> =
        probe.samples[..prefix_draws].iter().copied().collect();
    script.extend(std::iter::repeat_n(BinaryField128::from_repr(0), 4096));
    Ok(ExhaustionScript {
        script,
        prefix_calls: query.checked_add(1).ok_or("query prefix overflow")?,
        prefix_draws,
    })
}

#[test]
fn s4_verifier_query_exhaustion_propagates_and_recovers() -> TestResult {
    let limits = limits();
    let case = Case::new(9, DataMode::FullField, &limits)?;
    let control = case.attempt(&limits, None)?;
    control.result?;
    let claim = case.claim()?;
    let request = case.request(&claim, &limits);
    for occurrence in [1, case.geometry.levels().len()] {
        let mut script = exhaustion_script(&control.probe, occurrence)?;
        let mut engine = Transcript::fresh();
        let mut budget = limits.budget();
        {
            let mut transcript = PcsTranscript::new(
                &mut engine,
                &mut budget,
                &limits.transcript,
            )?;
            transcript.probe.script = std::mem::take(&mut script.script);
            assert!(matches!(
                case.proof.verify_inner(&request, &mut transcript),
                Err(OpeningError::Transcript(
                    PcsTranscriptError::QueryExhausted {
                        requested: 160,
                        found: 1,
                        draws: 4096,
                    }
                ))
            ));
            script.assert_exhausted(&transcript.probe, &control.probe);
        }
        let mut reference = Reference::fresh()?;
        reference.replay(&request, &case.proof, Some(occurrence))?;
        assert_eq!(reference.samples.len(), script.prefix_draws);
        assert_eq!(
            reference.samples,
            control.probe.samples[..script.prefix_draws]
        );
        for _ in 0..4096 {
            let _consumed = reference.sample()?;
        }
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut engine),
            reference.sample()?
        );
    }
    Case::new(9, DataMode::MixedPoint, &limits)?;
    Ok(())
}
