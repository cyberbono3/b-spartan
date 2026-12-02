use super::{
    FILE_CAP, FixtureError, assets,
    caps::Caps,
    cuts,
    manifest::{Case, Expected, Manifest},
};
use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecReader,
    CodecWriter, PackedClaim, TowerBytes, Transcript,
};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, OpeningCodecError, OpeningRequest,
    OpeningWireVersion, PcsProfile, component,
};
use p3_challenger::CanSample;
use p3_multilinear_util::point::PointView;
use std::path::Path;

mod stress;

pub(crate) use stress::run_stress;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Corpus {
    manifest: Manifest,
    proofs: Vec<Vec<u8>>,
    offsets: Vec<Vec<u8>>,
}

impl Corpus {
    fn load() -> TestResult<Self> {
        let (root, text) = assets::root()?;
        let manifest = Manifest::parse(std::str::from_utf8(&text)?)?;
        let proofs = load_proofs(&root, &manifest)?;
        let offsets = load_cuts(&root, &manifest, &proofs)?;
        let bytes = proofs.iter().chain(&offsets).try_fold(
            text.capacity(),
            |sum, bytes| {
                sum.checked_add(bytes.capacity())
                    .ok_or(FixtureError::Overflow)
            },
        )?;
        if bytes > 1 << 24 {
            return Err(FixtureError::Size {
                actual: bytes as u64,
                maximum: 1 << 24,
            }
            .into());
        }
        Ok(Self {
            manifest,
            proofs,
            offsets,
        })
    }
}

fn load_proofs(root: &Path, manifest: &Manifest) -> TestResult<Vec<Vec<u8>>> {
    let mut proofs = Vec::new();
    proofs.try_reserve_exact(30)?;
    for slot in 0..30 {
        let case = manifest
            .cases
            .iter()
            .find(|case| case.slot == slot)
            .ok_or(FixtureError::Record { line: 0 })?;
        let caps = Caps::new(case.n)?;
        let limits = caps.opening();
        let geometry =
            CandidateGeometry::new(1 << case.n, &limits.commitment.geometry)?;
        let upper = wire_bound(&geometry)?;
        if case.length > upper {
            return Err(FixtureError::Size {
                actual: case.length as u64,
                maximum: upper,
            }
            .into());
        }
        proofs.push(assets::checked(
            root,
            &format!("proofs/{slot:03}.bin"),
            case.length,
            case.hash,
        )?);
    }
    Ok(proofs)
}

fn wire_bound(geometry: &CandidateGeometry) -> Result<usize, FixtureError> {
    let mut length = 16_usize + 16 * geometry.terminal_elements();
    for (index, level) in geometry
        .levels()
        .iter()
        .enumerate()
        .filter(|(_, level)| level.queries != 0)
    {
        let root = usize::from(index + 1 < geometry.levels().len()) * 32;
        let block = level.fold_variables as usize * 48
            + root
            + 160 * level.row_width * 16
            + 8
            + 160 * level.tree_depth as usize * 32;
        length = length.checked_add(block).ok_or(FixtureError::Overflow)?;
    }
    Ok(length.min(FILE_CAP))
}

fn load_cuts(
    root: &Path,
    manifest: &Manifest,
    proofs: &[Vec<u8>],
) -> TestResult<Vec<Vec<u8>>> {
    let mut offsets = Vec::new();
    offsets.try_reserve_exact(18)?;
    for slot in 0..18 {
        let cutset = manifest
            .cuts
            .iter()
            .find(|cutset| cutset.slot == slot)
            .ok_or(FixtureError::Record { line: 0 })?;
        let case = manifest
            .cases
            .iter()
            .find(|case| case.id == cutset.parent)
            .ok_or(FixtureError::Record { line: 0 })?;
        let caps = Caps::new(case.n)?;
        let geometry = CandidateGeometry::new(
            1 << case.n,
            &caps.opening().commitment.geometry,
        )?;
        let bytes = assets::checked(
            root,
            &format!("cuts/{slot:03}.u64le"),
            cutset.count * 8,
            cutset.hash,
        )?;
        cuts::validate(case, &geometry, &proofs[case.slot], cutset, &bytes)?;
        offsets.push(bytes);
    }
    Ok(offsets)
}

pub(crate) fn run(accepted: bool, truncations: bool) -> TestResult {
    let corpus = Corpus::load()?;
    let mut executed = 0;
    for case in corpus
        .manifest
        .cases
        .iter()
        .filter(|case| (case.expected == Expected::Accept) == accepted)
    {
        execute(
            case,
            &corpus.proofs[case.slot],
            if truncations {
                Some(&corpus.offsets[case.slot])
            } else {
                None
            },
        )?;
        executed += 1;
    }
    assert_eq!(executed, if accepted { 18 } else { 41 });
    Ok(())
}

fn execute(case: &Case, bytes: &[u8], offsets: Option<&[u8]>) -> TestResult {
    let caps = Caps::new(case.n)?;
    let limits = caps.opening();
    let geometry =
        CandidateGeometry::new(1 << case.n, &limits.commitment.geometry)?;
    let shape = caps.shape()?;
    let mut point = [BinaryField128::from(TowerBytes::from([0; 16])); 17];
    for (slot, &bytes) in point.iter_mut().zip(&case.point) {
        *slot = TowerBytes::from(bytes).into();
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
    let mut transcript = Transcript::fresh();
    let mut budget = caps.budget(if case.expected == Expected::Accept {
        bytes.len()
    } else {
        0
    })?;
    let mut reader = CodecReader::new(bytes, &mut budget);
    let proof = component::decode_from(&mut reader, &request, &transcript)?;
    reader.finish()?;
    if case.expected == Expected::Accept {
        let length = component::encoded_len(
            &proof,
            &request,
            &transcript.allocation_snapshot(),
            &mut budget,
        )?;
        assert_eq!(length, bytes.len(), "{}", case.id);
        let mut output = budget
            .allocate::<u8>(u64::try_from(length)?, u64::try_from(length)?)?;
        if output.capacity()
            > length.checked_mul(2).ok_or(FixtureError::Overflow)?
        {
            return Err(FixtureError::Size {
                actual: output.capacity() as u64,
                maximum: length * 2,
            }
            .into());
        }
        output.resize(length, 0);
        let mut writer = CodecWriter::new(&mut output, &mut budget);
        component::encode_into(
            &proof,
            &request,
            &transcript.allocation_snapshot(),
            &mut writer,
        )?;
        writer.finish()?;
        assert_eq!(output, bytes, "{}", case.id);
    }
    if !case.expected.matches(&component::verify(
        &proof,
        &request,
        &mut transcript,
        &mut budget,
    )) {
        return Err(FixtureError::Outcome {
            case: case.id.clone(),
        }
        .into());
    }
    drop(proof);
    if let Some(offsets) = offsets {
        prefixes(bytes, offsets, &request)?;
    }
    Ok(())
}

fn prefixes(
    bytes: &[u8],
    offsets: &[u8],
    request: &OpeningRequest<'_>,
) -> TestResult {
    for word in offsets.as_chunks::<8>().0 {
        let cut = usize::try_from(u64::from_le_bytes(*word))?;
        let mut transcript = Transcript::fresh();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: bytes.len(),
            allocation: 0,
            work: request.limits.commitment.max_work_units,
        });
        let mut reader = CodecReader::new(&bytes[..cut], &mut budget);
        assert!(
            matches!(
                component::decode_from(&mut reader, request, &transcript),
                Err(OpeningCodecError::Codec(CodecError::Truncated { .. }))
            ),
            "cut {cut}"
        );
        assert!(matches!(reader.read_u32(), Err(CodecError::Failed)));
        let actual: BinaryField128 = transcript.sample();
        let expected: BinaryField128 = Transcript::fresh().sample();
        assert_eq!(actual, expected, "cut {cut}");
    }
    Ok(())
}
