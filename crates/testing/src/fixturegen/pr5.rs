use std::{fmt::Write, path::Path};

use super::{
    GeneratorError, input as bounded, model::hex, oracle::FieldMap, provenance,
};

mod input;
mod replay;

pub(crate) const INPUT_PATH: &str = ".codex/reports/protocol-3-implementation/pr5-20261126/continuation/capture.tsv";
pub(crate) const OUTPUT_PATH: &str =
    ".codex/reports/protocol-3-implementation/pr5-20261126/continuation/oracle";

pub(crate) fn replay(
    input_path: &Path,
    output: &Path,
) -> Result<(), GeneratorError> {
    let input_bytes = bounded::read(input_path)?;
    let capture = input::Capture::try_from(std::str::from_utf8(&input_bytes)?)?;
    let directory = input_path.parent().ok_or(GeneratorError::Path {
        path: input_path.to_owned(),
    })?;
    let map = FieldMap::new()?;
    provenance::directory(output)?;
    let mut report = String::new();
    report.try_reserve_exact(16_384)?;
    writeln!(report, "format\tpr5-independent-continuation-v1")?;
    writeln!(
        report,
        "capture\t{}",
        hex(&provenance::digest(&input_bytes))
    )?;
    writeln!(
        report,
        "source\t{}\t{}\t{}",
        hex(&capture.tree),
        hex(&capture.source[0]),
        hex(&capture.source[1])
    )?;
    for case in &capture.cases {
        let path = directory.join(format!("n{:02}.bin", case.case.variables()));
        let proof = bounded::read(&path)?;
        if proof.len() != case.length || provenance::digest(&proof) != case.hash
        {
            return Err(GeneratorError::AssetIntegrity { path });
        }
        let result = replay::replay(case, &capture.identity, &proof, &map)?;
        write_case(output, case.case.variables(), &result, &mut report)?;
    }
    provenance::write(&output.join("results.tsv"), report.as_bytes())
}

fn write_case(
    output: &Path,
    n: u32,
    result: &replay::Replayed,
    report: &mut String,
) -> Result<(), GeneratorError> {
    for (role, bytes) in [
        ("header", &result.header),
        ("outer-seed", &result.outer_seed),
        ("inner-seed", &result.inner_seed),
    ] {
        provenance::write(&output.join(format!("n{n:02}.{role}.bin")), bytes)?;
        writeln!(
            report,
            "bytes\t{n}\t{role}\t{}\t{}",
            bytes.len(),
            hex(&provenance::digest(bytes))
        )?;
    }
    for (role, frame) in ["application-context", "ring-context"]
        .into_iter()
        .zip(&result.frames)
    {
        for (kind, bytes) in
            [("frame", &frame.frame), ("observed", &frame.observed)]
        {
            provenance::write(
                &output.join(format!("n{n:02}.{role}.{kind}.bin")),
                bytes,
            )?;
            writeln!(
                report,
                "bytes\t{n}\t{role}.{kind}\t{}\t{}",
                bytes.len(),
                hex(&provenance::digest(bytes))
            )?;
        }
    }
    writeln!(
        report,
        "case\t{n}\t{}\t{}",
        result.work,
        hex(&result.native_value.to_le_bytes())
    )?;
    for (index, field) in result.native_point.iter().enumerate() {
        writeln!(
            report,
            "native-point-lsb\t{n}\t{index}\t{}",
            hex(&field.to_le_bytes())
        )?;
    }
    for (index, field) in result.trace.checkpoints.iter().enumerate() {
        writeln!(report, "checkpoint\t{n}\t{index}\t{}", hex(field))?;
    }
    for event in &result.trace.events {
        writeln!(
            report,
            "suffix-event\t{n}\t{}\t{}\t{}\t{}",
            event.stage.label(),
            event.offset,
            event.observed_fields,
            event.draws
        )?;
    }
    Ok(())
}
