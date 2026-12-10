use std::io::{self, Write};
use std::path::{Path, PathBuf};

use b_spartan_core::{CodecBudget, CodecLimits, CodecResource, CodecWriter};
use p3_binary_field::TowerLevel;
use sha2::{Digest, Sha256};

use super::{Attempt, Control, TestResult};
use crate::opening::tests::TestOpeningLimits;
use crate::opening::{OpeningRequest, wire};
use crate::transcript::TranscriptCall;
use crate::{
    CallerMemory, OpeningProof, OpeningWireVersion, PcsBranch, PcsProfile,
};

pub(super) struct Observation<'a> {
    pub(super) control: &'a Control,
    pub(super) limits: &'a TestOpeningLimits,
    pub(super) attempt: &'a Attempt,
    pub(super) allocation: b_spartan_core::TranscriptAllocation,
    pub(super) initial_script_len: usize,
    pub(super) initial_scratch_capacity: usize,
    pub(super) final_scratch_capacity: usize,
    pub(super) resource: Option<CodecResource>,
    pub(super) budget_limits: CodecLimits,
}

pub(super) fn record(observation: &Observation<'_>) -> TestResult {
    let Some(directory) = std::env::var_os("B_SPARTAN_PCS_LIFECYCLE_DIR")
    else {
        return Ok(());
    };
    let directory = next_directory(&PathBuf::from(directory))?;
    write_context(&directory, observation)?;
    write_diagnostics(&directory, observation)?;
    write_transcript(&directory, observation)?;
    if let Ok(proof) = &observation.attempt.result {
        write_proof(&directory, observation, proof)?;
    }
    std::fs::File::create_new(directory.join("COMPLETE"))?
        .write_all(b"pcs-lifecycle-v1/complete\n")?;
    Ok(())
}

fn next_directory(root: &Path) -> TestResult<PathBuf> {
    if !root.is_absolute() || !root.is_dir() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let mut occupied = [false; 64];
    let mut count = 0_usize;
    for entry in std::fs::read_dir(root)?.take(65) {
        let entry = entry?;
        let name = entry.file_name();
        let text = name
            .to_str()
            .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
        if text.len() != 3
            || !text.bytes().all(|byte| byte.is_ascii_digit())
            || !entry.file_type()?.is_dir()
        {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        let index = text
            .parse::<usize>()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        if index >= 64 {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        occupied[index] = true;
        count = count
            .checked_add(1)
            .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
    }
    if count >= 64 || !occupied[..count].iter().all(|&present| present) {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    let directory = root.join(format!("{count:03}"));
    std::fs::create_dir(&directory)?;
    Ok(directory)
}

fn write_context(
    directory: &Path,
    observation: &Observation<'_>,
) -> TestResult {
    let control = observation.control;
    if control.table.len() > 1 << 17 || control.point.len() > 17 {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    let mut digest = Sha256::new();
    for value in &control.table {
        digest.update(value.to_repr().to_le_bytes());
    }
    let mut output = std::fs::File::create_new(directory.join("context.bin"))?;
    output.write_all(
        b"pcs-lifecycle-v1/core-fresh-v1/wire-v1/ligerito-native-gf128-extension-v2",
    )?;
    output.write_all(
        b"row-major/point-msb/pack-lsb128-v1/tower128-ghash-native-v1",
    )?;
    let branch = match control.geometry.branch() {
        PcsBranch::Direct => 0,
        PcsBranch::SmallRecursive => 1,
        PcsBranch::LargeRecursive => 2,
    };
    write_sizes(
        &mut output,
        &[
            control.table.len(),
            control.point.len(),
            branch,
            control.geometry.terminal_elements(),
        ],
    )?;
    output.write_all(&digest.finalize())?;
    output.write_all(&<[u8; 32]>::from(observation.attempt.root))?;
    for value in control.point.iter().chain(control.table.first()) {
        output.write_all(&value.to_repr().to_le_bytes())?;
    }
    write_sizes(&mut output, &[control.geometry.levels().len()])?;
    for level in control.geometry.levels() {
        write_sizes(
            &mut output,
            &[
                level.input_elements,
                level.row_count,
                level.row_width,
                usize::try_from(level.fold_variables)?,
                level.encoded_rows,
                usize::try_from(level.tree_depth)?,
                level.queries,
            ],
        )?;
    }
    write_limits(&mut output, observation)
}

fn write_sizes(output: &mut std::fs::File, values: &[usize]) -> TestResult {
    for &value in values {
        output.write_all(&u64::try_from(value)?.to_le_bytes())?;
    }
    Ok(())
}

fn write_limits(
    output: &mut std::fs::File,
    observation: &Observation<'_>,
) -> TestResult {
    let limits = observation.limits;
    let geometry = &limits.commitment.geometry;
    write_sizes(
        output,
        &[
            geometry.max_packed_elements,
            geometry.max_row_width,
            geometry.max_encoded_rows,
            geometry.max_tree_depth,
            geometry.max_allocation_bytes,
            geometry.max_work_units,
            limits.commitment.max_peak_bytes,
            limits.commitment.max_retained_bytes,
            limits.commitment.max_work_units,
            limits.transcript.max_frame_bytes,
            limits.transcript.max_buffer_bytes,
            limits.transcript.max_draws,
            observation.budget_limits.bytes,
            observation.budget_limits.allocation,
            observation.budget_limits.work,
            observation.initial_script_len,
            observation.initial_scratch_capacity,
            observation.final_scratch_capacity,
        ],
    )
}

fn write_diagnostics(
    directory: &Path,
    observation: &Observation<'_>,
) -> TestResult {
    let mut storage = [0_u8; 8192];
    let mut output = io::Cursor::new(storage.as_mut_slice());
    writeln!(output, "failure={:?}", observation.attempt.probe.failure)?;
    writeln!(output, "resource={:?}", observation.resource)?;
    writeln!(output, "spent={:?}", observation.attempt.spent)?;
    writeln!(
        output,
        "allocation_bound={:?}",
        observation.allocation.allocation_bound(0)
    )?;
    match &observation.attempt.result {
        Ok(_) => writeln!(output, "outcome=accepted")?,
        Err(error) => writeln!(output, "outcome={error:?}")?,
    }
    let length = usize::try_from(output.position())?;
    std::fs::File::create_new(directory.join("diagnostics.txt"))?
        .write_all(&storage[..length])?;
    Ok(())
}

fn write_transcript(
    directory: &Path,
    observation: &Observation<'_>,
) -> TestResult {
    let probe = &observation.attempt.probe;
    if probe.calls.len() > 20_000
        || probe.samples.len() > 20_000
        || observation.initial_script_len > 20_000
    {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    let mut calls = std::fs::File::create_new(directory.join("calls.bin"))?;
    for call in &probe.calls {
        let tag = match call {
            TranscriptCall::Context => 0,
            TranscriptCall::Level => 1,
            TranscriptCall::Root => 2,
            TranscriptCall::Terminal => 3,
            TranscriptCall::Field => 4,
            TranscriptCall::Challenge => 5,
            TranscriptCall::Queries => 6,
        };
        calls.write_all(&[tag])?;
    }
    let mut samples = std::fs::File::create_new(directory.join("samples.bin"))?;
    for value in &probe.samples {
        samples.write_all(&value.to_repr().to_le_bytes())?;
    }
    let consumed = observation
        .initial_script_len
        .checked_sub(probe.script.len())
        .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
    let initial = probe
        .samples
        .get(..consumed)
        .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
    let mut script = std::fs::File::create_new(directory.join("script.bin"))?;
    for value in initial.iter().chain(&probe.script) {
        script.write_all(&value.to_repr().to_le_bytes())?;
    }
    let mut continuation =
        std::fs::File::create_new(directory.join("continuation.bin"))?;
    if let Some(value) = observation.attempt.continuation {
        continuation.write_all(&value.to_repr().to_le_bytes())?;
    }
    Ok(())
}

fn write_proof(
    directory: &Path,
    observation: &Observation<'_>,
    proof: &OpeningProof,
) -> TestResult {
    let claim = observation.control.claim()?;
    let request = OpeningRequest {
        caller_memory: CallerMemory {
            live_bytes: 8 << 20,
            retained_bytes: 0,
        },
        wire_version: OpeningWireVersion::V1,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &observation.control.geometry,
        root: observation.attempt.root,
        claim: &claim,
        limits: observation.limits,
    };
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 2 << 20,
        allocation: 8 << 20,
        work: 1 << 32,
    });
    let length = wire::encoded_len(
        proof,
        &request,
        &observation.allocation,
        &mut budget,
    )?;
    if length > 1 << 20 {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    let count = u64::try_from(length)?;
    let mut bytes = budget.allocate::<u8>(count, count)?;
    if bytes.capacity() > 2 << 20 {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    bytes.resize(length, 0);
    let mut writer = CodecWriter::new(&mut bytes, &mut budget);
    wire::encode_into(proof, &request, &observation.allocation, &mut writer)?;
    writer.finish()?;
    std::fs::File::create_new(directory.join("proof.bin"))?
        .write_all(&bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use b_spartan_core::{BinaryField128, Transcript};

    use super::*;
    use crate::opening::OpeningError;
    use crate::opening::tests::limits;
    use crate::transcript::TranscriptProbe;

    fn temporary_directory(label: &str) -> TestResult<PathBuf> {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "b-spartan-lifecycle-{label}-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&path)?;
        Ok(path)
    }

    fn assert_io_error<T>(
        result: TestResult<T>,
        kind: io::ErrorKind,
    ) -> TestResult {
        let Err(error) = result else {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        };
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(kind)
        );
        Ok(())
    }

    #[test]
    fn capture_directory_requires_contiguous_bounded_new_attempts() -> TestResult
    {
        let root = temporary_directory("directories")?;
        assert_io_error(
            next_directory(Path::new("relative")),
            io::ErrorKind::InvalidInput,
        )?;
        assert_io_error(
            next_directory(&root.join("missing")),
            io::ErrorKind::InvalidInput,
        )?;
        for name in ["00", "x00", "064", "001"] {
            let entry = root.join(name);
            std::fs::create_dir(&entry)?;
            assert_io_error(next_directory(&root), io::ErrorKind::InvalidData)?;
            std::fs::remove_dir(entry)?;
        }
        let file = root.join("000");
        std::fs::File::create_new(&file)?;
        assert_io_error(next_directory(&root), io::ErrorKind::InvalidData)?;
        std::fs::remove_file(file)?;
        for index in 0..64 {
            assert_eq!(
                next_directory(&root)?,
                root.join(format!("{index:03}"))
            );
        }
        assert_io_error(next_directory(&root), io::ErrorKind::InvalidData)?;
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn capture_reconstructs_partial_full_and_empty_scripts() -> TestResult {
        let root = temporary_directory("scripts")?;
        let control = Control::new(0, 3)?;
        let limits = limits();
        let fields =
            [BinaryField128::from_repr(7), BinaryField128::from_repr(11)];
        for (script_len, consumed) in [(0, 0), (2, 0), (2, 1), (2, 2)] {
            let directory = next_directory(&root)?;
            let attempt = Attempt {
                root: [0; 32].into(),
                result: Err(OpeningError::StateRoot),
                probe: TranscriptProbe {
                    calls: vec![TranscriptCall::Challenge; consumed],
                    script: fields[consumed..script_len]
                        .iter()
                        .copied()
                        .collect(),
                    samples: fields[..consumed].to_vec(),
                    ..TranscriptProbe::default()
                },
                spent: None,
                continuation: Some(fields[0]),
            };
            let mut observation = Observation {
                control: &control,
                limits: &limits,
                attempt: &attempt,
                allocation: Transcript::fresh().allocation_snapshot(),
                initial_script_len: script_len,
                initial_scratch_capacity: 0,
                final_scratch_capacity: 0,
                resource: None,
                budget_limits: CodecLimits {
                    bytes: 0,
                    allocation: 0,
                    work: 0,
                },
            };
            write_transcript(&directory, &observation)?;
            let expected: Vec<u8> = fields[..script_len]
                .iter()
                .flat_map(|value| value.to_repr().to_le_bytes())
                .collect();
            assert_eq!(std::fs::read(directory.join("script.bin"))?, expected);
            assert_eq!(
                std::fs::read(directory.join("continuation.bin"))?,
                fields[0].to_repr().to_le_bytes()
            );
            write_diagnostics(&directory, &observation)?;
            assert!(
                std::fs::metadata(directory.join("diagnostics.txt"))?.len()
                    <= 8192
            );
            for initial in [20_001, 3] {
                observation.initial_script_len = initial;
                let invalid = next_directory(&root)?;
                assert_io_error(
                    write_transcript(&invalid, &observation),
                    io::ErrorKind::InvalidData,
                )?;
            }
            if consumed < script_len {
                observation.initial_script_len = 0;
                let invalid = next_directory(&root)?;
                assert_io_error(
                    write_transcript(&invalid, &observation),
                    io::ErrorKind::InvalidData,
                )?;
            }
        }
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
