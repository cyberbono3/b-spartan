use super::{Caps, Case, Corpus, Expected, FixtureError, TestResult, execute};
use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecReader,
    CodecResource, PackedClaim, TowerBytes, Transcript,
};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, OpeningCodecError, OpeningError,
    OpeningHeaderField, OpeningRequest, OpeningWireVersion, PcsProfile,
    component,
};
use p3_multilinear_util::point::PointView;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
enum Mutation {
    Revision,
    Profile,
    Branch,
    Flags,
    SiblingCount,
    Truncation,
    Trailing,
    Field,
    Allocation,
    Work,
    Bytes,
}

impl Mutation {
    const ALL: [Self; 11] = [
        Self::Revision,
        Self::Profile,
        Self::Branch,
        Self::Flags,
        Self::SiblingCount,
        Self::Truncation,
        Self::Trailing,
        Self::Field,
        Self::Allocation,
        Self::Work,
        Self::Bytes,
    ];

    fn slot(self, sample: u64) -> TestResult<usize> {
        let (first, count) = match self {
            Self::SiblingCount => (9, 9),
            Self::Trailing | Self::Field => (0, 3),
            Self::Revision
            | Self::Profile
            | Self::Branch
            | Self::Flags
            | Self::Truncation
            | Self::Allocation
            | Self::Work
            | Self::Bytes => (0, 18),
        };
        Ok(first + usize::try_from(sample % count)?)
    }
}

pub(crate) fn run_stress(cycles: usize) -> TestResult {
    let mut corpus = Corpus::load()?;
    controls(&corpus)?;
    let mut counts = [0_usize; 11];
    for cycle in 0..cycles {
        for (index, mutation) in Mutation::ALL.into_iter().enumerate() {
            let sample = sample(cycle, index)?;
            let slot = mutation.slot(sample)?;
            let case = corpus
                .manifest
                .cases
                .iter()
                .find(|case| {
                    case.slot == slot && case.expected == Expected::Accept
                })
                .ok_or(FixtureError::Record { line: 0 })?;
            exercise(case, &mut corpus.proofs[slot], mutation, cycle, sample)?;
            counts[index] += 1;
        }
    }
    assert_eq!(counts, [cycles; 11]);
    assert_eq!(counts[..8].iter().sum::<usize>(), cycles * 8);
    assert_eq!(counts[8..].iter().sum::<usize>(), cycles * 3);
    controls(&corpus)
}

fn controls(corpus: &Corpus) -> TestResult {
    let mut accepted = 0;
    for case in corpus
        .manifest
        .cases
        .iter()
        .filter(|case| case.expected == Expected::Accept)
    {
        execute(case, &corpus.proofs[case.slot], None)?;
        accepted += 1;
    }
    assert_eq!(accepted, 18);
    Ok(())
}

fn sample(cycle: usize, family: usize) -> TestResult<u64> {
    let mut hash = Sha256::new();
    hash.update(0x00b1_2026_1117_u64.to_le_bytes());
    hash.update(u64::try_from(cycle)?.to_le_bytes());
    hash.update(u64::try_from(family)?.to_le_bytes());
    Ok(u64::from_le_bytes(hash.finalize()[..8].try_into()?))
}

fn exercise(
    case: &Case,
    bytes: &mut Vec<u8>,
    mutation: Mutation,
    cycle: usize,
    sample: u64,
) -> TestResult {
    let caps = Caps::new(case.n)?;
    let limits = caps.opening();
    let geometry = CandidateGeometry::new(
        1_usize
            .checked_shl(u32::try_from(case.n)?)
            .ok_or(FixtureError::Overflow)?,
        &limits.commitment.geometry,
    )?;
    let shape = caps.shape()?;
    let mut point = [BinaryField128::from(TowerBytes::from([0; 16])); 17];
    for (coordinate, &encoded) in point.iter_mut().zip(&case.point) {
        *coordinate = TowerBytes::from(encoded).into();
    }
    let claim = PackedClaim::new(
        PointView::new(&point[..case.n]),
        TowerBytes::from(case.value).into(),
        &shape,
    )?;
    let request = OpeningRequest {
        wire_version: OpeningWireVersion::V1,
        caller_memory: CallerMemory {
            live_bytes: 20_971_520,
            retained_bytes: 20_971_520,
        },
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &geometry,
        root: case.root.into(),
        claim: &claim,
        limits,
    };
    match mutation {
        Mutation::Revision => {
            header(bytes, &request, cycle, 0, OpeningHeaderField::Revision)
        }
        Mutation::Profile => {
            header(bytes, &request, cycle, 4, OpeningHeaderField::Profile)
        }
        Mutation::Branch => {
            header(bytes, &request, cycle, 8, OpeningHeaderField::Branch)
        }
        Mutation::Flags => {
            header(bytes, &request, cycle, 12, OpeningHeaderField::Flags)
        }
        Mutation::SiblingCount => siblings(bytes, &request, cycle, sample),
        Mutation::Truncation => truncated(bytes, &request, sample),
        Mutation::Trailing => trailing(bytes, &request, &caps, sample),
        Mutation::Field => field(bytes, &request, &caps, cycle, sample),
        Mutation::Allocation => {
            policy(bytes, &request, CodecResource::Allocation)
        }
        Mutation::Work => policy(bytes, &request, CodecResource::Work),
        Mutation::Bytes => policy(bytes, &request, CodecResource::Bytes),
    }
}

fn replace<const N: usize>(
    bytes: &mut [u8],
    offset: usize,
    replacement: [u8; N],
) -> TestResult<[u8; N]> {
    let end = offset.checked_add(N).ok_or(FixtureError::Overflow)?;
    let target = bytes
        .get_mut(offset..end)
        .ok_or(FixtureError::Record { line: 0 })?;
    let original = (&*target).try_into()?;
    target.copy_from_slice(&replacement);
    Ok(original)
}

fn failure(
    bytes: &[u8],
    request: &OpeningRequest<'_>,
    limits: CodecLimits,
) -> TestResult<OpeningCodecError> {
    let mut budget = CodecBudget::new(limits);
    let mut reader = CodecReader::new(bytes, &mut budget);
    let Err(error) =
        component::decode_from(&mut reader, request, &Transcript::fresh())
    else {
        return Err(FixtureError::Outcome {
            case: "parser-stress".into(),
        }
        .into());
    };
    if matches!(
        error,
        OpeningCodecError::Codec(
            CodecError::Truncated { .. } | CodecError::ResourceLimit { .. }
        )
    ) {
        assert!(matches!(reader.read_u32(), Err(CodecError::Failed)));
    }
    Ok(error)
}

fn parse_limits() -> CodecLimits {
    CodecLimits {
        bytes: 1 << 20,
        allocation: 0,
        work: 1 << 30,
    }
}

fn header(
    bytes: &mut [u8],
    request: &OpeningRequest<'_>,
    cycle: usize,
    offset: usize,
    field: OpeningHeaderField,
) -> TestResult {
    let actual = u32::try_from(cycle)? | (1 << 31);
    let original = replace(bytes, offset, actual.to_le_bytes())?;
    let expected = u32::from_le_bytes(original);
    let result = failure(bytes, request, parse_limits());
    replace(bytes, offset, original)?;
    assert!(matches!(
        result?,
        OpeningCodecError::Header { field: actual_field, expected: actual_expected, actual: actual_value }
            if actual_field == field && actual_expected == expected && actual_value == actual
    ));
    Ok(())
}

fn sibling_offset(
    bytes: &[u8],
    geometry: &CandidateGeometry,
    selected: usize,
) -> TestResult<(usize, u64)> {
    let mut offset = 16_usize;
    for (index, level) in geometry.levels().iter().enumerate() {
        let rounds = usize::try_from(level.fold_variables)?
            .checked_mul(48)
            .ok_or(FixtureError::Overflow)?;
        let rows = level
            .queries
            .checked_mul(level.row_width)
            .and_then(|count| count.checked_mul(16))
            .ok_or(FixtureError::Overflow)?;
        let root = usize::from(index + 1 < geometry.levels().len()) * 32;
        offset = offset
            .checked_add(rounds)
            .and_then(|value| value.checked_add(root))
            .and_then(|value| value.checked_add(rows))
            .ok_or(FixtureError::Overflow)?;
        let maximum = u64::try_from(level.queries)?
            .checked_mul(u64::from(level.tree_depth))
            .ok_or(FixtureError::Overflow)?;
        if index == selected {
            return Ok((offset, maximum));
        }
        let end = offset.checked_add(8).ok_or(FixtureError::Overflow)?;
        let word = bytes
            .get(offset..end)
            .ok_or(FixtureError::Record { line: 0 })?;
        let count = usize::try_from(u64::from_le_bytes(word.try_into()?))?;
        offset = count
            .checked_mul(32)
            .and_then(|length| end.checked_add(length))
            .ok_or(FixtureError::Overflow)?;
    }
    Err(FixtureError::Record { line: 0 }.into())
}

fn siblings(
    bytes: &mut [u8],
    request: &OpeningRequest<'_>,
    cycle: usize,
    sample: u64,
) -> TestResult {
    let selected = usize::try_from(
        sample % u64::try_from(request.geometry.levels().len())?,
    )?;
    let (offset, maximum) = sibling_offset(bytes, request.geometry, selected)?;
    let count = u64::try_from(cycle)? | (1 << 63);
    let original = replace(bytes, offset, count.to_le_bytes())?;
    let result = failure(bytes, request, parse_limits());
    replace(bytes, offset, original)?;
    assert!(matches!(
        result?,
        OpeningCodecError::Codec(CodecError::CountLimit { count: actual_count, maximum: actual_maximum })
            if actual_count == count && actual_maximum == maximum
    ));
    Ok(())
}

fn truncated(
    bytes: &[u8],
    request: &OpeningRequest<'_>,
    sample: u64,
) -> TestResult {
    let length = usize::try_from(sample % u64::try_from(bytes.len())?)?;
    assert!(matches!(
        failure(&bytes[..length], request, parse_limits())?,
        OpeningCodecError::Codec(CodecError::Truncated { .. })
    ));
    Ok(())
}

fn trailing(
    bytes: &mut Vec<u8>,
    request: &OpeningRequest<'_>,
    caps: &Caps,
    sample: u64,
) -> TestResult {
    bytes.try_reserve_exact(1)?;
    bytes.push(sample.to_le_bytes()[0]);
    let mut budget = caps.budget(1)?;
    let mut reader = CodecReader::new(bytes, &mut budget);
    let proof =
        component::decode_from(&mut reader, request, &Transcript::fresh())?;
    assert!(matches!(
        reader.finish(),
        Err(CodecError::TrailingBytes { remaining: 1 })
    ));
    drop(proof);
    bytes.pop();
    Ok(())
}

fn field(
    bytes: &mut [u8],
    request: &OpeningRequest<'_>,
    caps: &Caps,
    cycle: usize,
    sample: u64,
) -> TestResult {
    let mut replacement: [u8; 16] = bytes[16..32].try_into()?;
    let delta = (u128::from(sample) << 64)
        | u128::try_from(cycle)?
            .checked_add(1)
            .ok_or(FixtureError::Overflow)?;
    for (byte, mask) in replacement.iter_mut().zip(delta.to_le_bytes()) {
        *byte ^= mask;
    }
    let original = replace(bytes, 16, replacement)?;
    let mut budget = caps.budget(0)?;
    let mut transcript = Transcript::fresh();
    let mut reader = CodecReader::new(bytes, &mut budget);
    let proof = component::decode_from(&mut reader, request, &transcript)?;
    reader.finish()?;
    assert!(matches!(
        component::verify(&proof, request, &mut transcript, &mut budget),
        Err(OpeningError::DirectRoot)
    ));
    replace(bytes, 16, original)?;
    Ok(())
}

fn policy(
    bytes: &[u8],
    request: &OpeningRequest<'_>,
    resource: CodecResource,
) -> TestResult {
    let mut limits = parse_limits();
    match resource {
        CodecResource::Bytes => limits.bytes = 0,
        CodecResource::Allocation => {}
        CodecResource::Work => limits.work = 0,
    }
    assert!(matches!(
        failure(bytes, request, limits)?,
        OpeningCodecError::Codec(CodecError::ResourceLimit { resource: actual, .. })
            if actual == resource
    ));
    Ok(())
}
