use super::super::{
    input::{Input, Records},
    model::parse_hex,
};
use super::{
    GeneratorError,
    config::{self, CASES},
    model,
};
use std::fmt::Write as _;

pub(super) fn parse(text: &str) -> Result<Input, GeneratorError> {
    let mut records = Records::new(text)?;
    records.fixed(["format", "b1-ring-fixturegen-input-v1"])?;
    records.fixed(["scope", "ring-component"])?;
    records.fixed(["corpus", "ring-opening-fixtures-v1"])?;
    records.fixed([
        "contract",
        "pr4-ring-consumer-v1",
        config::CONTRACT_HASH,
    ])?;
    let source = records.next::<4>("source")?;
    let commit = parse_hex(source[1])?;
    let tree = parse_hex(source[2])?;
    let lock = parse_hex(source[3])?;
    records.fixed(["target", "aarch64-apple-darwin", "1.98.1"])?;
    records.fixed(["wire", "1", "1", "ligerito-native-gf128-extension-v2"])?;
    records.fixed([
        "layout",
        "row-major/point-msb/pack-lsb128-v1",
        "tower128-ghash-native-v1",
    ])?;
    records.fixed(["seed", "0xb120261117"])?;
    records.fixed(["derivation", "ring-factored-table-v1"])?;
    records.fixed(["shape", "s3-numeric-shell-v1"])?;
    records.fixed(["transcript", "core-fresh-ring-component-context-v1"])?;
    let limits = records.next::<3>("limits")?;
    if limits[1] != "pr4-ring-fixture-limits-v1" {
        return Err(GeneratorError::Record {
            line: 13,
            column: 1,
        });
    }
    let limits_hash = parse_hex(limits[2])?;
    let mut cases = Vec::new();
    cases.try_reserve_exact(CASES.len())?;
    for case in CASES {
        records.fixed(["case", &case.n.to_string(), case.mode_name()])?;
        cases.push(model(case)?);
    }
    records.finish()?;
    Ok(Input {
        commit,
        tree,
        lock,
        limits_hash,
        cases,
    })
}

pub(super) fn limits_text() -> Result<String, GeneratorError> {
    let mut text = String::from("format\tpr4-ring-fixture-limits-v1\n");
    for case in CASES {
        let limits = config::limits(case)?;
        let codec = config::codec_limits()?;
        let geometry = &limits.pcs.commitment.geometry;
        let values = [
            config::CALLER_BYTES,
            config::ORACLE_BYTES,
            config::ORACLE_WORK,
            limits.max_peak_bytes,
            limits.max_retained_bytes,
            limits.pcs.commitment.max_peak_bytes,
            limits.pcs.commitment.max_retained_bytes,
            limits.max_transcript_bytes,
            limits.max_work_units,
            codec.bytes,
            codec.allocation,
            usize::try_from(config::GENERATION_DEADLINE.as_millis())
                .map_err(|_| GeneratorError::Overflow)?,
            limits.pcs.transcript.max_frame_bytes,
            limits.pcs.transcript.max_draws,
            geometry.max_packed_elements,
            geometry.max_row_width,
            geometry.max_encoded_rows,
            geometry.max_tree_depth,
            geometry.max_allocation_bytes,
            geometry.max_work_units,
            limits.layout.max_table_elements,
            limits.layout.max_table_bytes,
            limits.frames.max_frame_bytes,
            limits.frames.max_frame_capacity_bytes,
        ];
        write!(text, "case\t{}", case.id())?;
        for value in values {
            write!(text, "\t{value}")?;
        }
        text.push('\n');
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::super::{digest, hex};
    use super::*;

    fn canonical() -> Result<String, GeneratorError> {
        let mut text = format!(
            "format\tb1-ring-fixturegen-input-v1\nscope\tring-component\ncorpus\tring-opening-fixtures-v1\ncontract\tpr4-ring-consumer-v1\t{}\nsource\t{}\t{}\t{}\ntarget\taarch64-apple-darwin\t1.98.1\nwire\t1\t1\tligerito-native-gf128-extension-v2\nlayout\trow-major/point-msb/pack-lsb128-v1\ttower128-ghash-native-v1\nseed\t0xb120261117\nderivation\tring-factored-table-v1\nshape\ts3-numeric-shell-v1\ntranscript\tcore-fresh-ring-component-context-v1\nlimits\tpr4-ring-fixture-limits-v1\t{}\n",
            config::CONTRACT_HASH,
            "11".repeat(20),
            "22".repeat(20),
            "33".repeat(32),
            hex(&digest(limits_text()?.as_bytes()))
        );
        for case in CASES {
            writeln!(text, "case\t{}\t{}", case.n, case.mode_name())?;
        }
        Ok(text)
    }

    #[test]
    fn reviewed_ring_inventory_and_resource_values_are_exact()
    -> Result<(), GeneratorError> {
        let text = canonical()?;
        let input = parse(&text)?;
        assert_eq!(input.cases.len(), 14);
        assert_eq!(input.commit, [0x11; 20]);
        assert_eq!(
            hex(&input.limits_hash),
            "eb9a1fdd22bb04ef5a48f48e30439ee89964431534384ed092d58ab9521bd7f3"
        );
        for (before, after) in [
            ("ring-component", "pcs-only"),
            ("pr4-ring-consumer-v1", "pr4-ring-consumer-v2"),
            ("wire\t1\t1", "wire\t2\t1"),
            ("pr4-ring-fixture-limits-v1", "pr4-ring-fixture-limits-v2"),
            ("case\t17\tfull_field", "case\t17\tboundary_unit"),
        ] {
            assert!(matches!(
                parse(&text.replacen(before, after, 1)),
                Err(GeneratorError::Record { .. })
            ));
        }
        assert!(matches!(
            parse(&format!("{text}case\t0\tfull_field\n")),
            Err(GeneratorError::Record { .. })
        ));
        Ok(())
    }
}
