use super::super::{
    input as file,
    manifest,
    oracle::FieldMap,
    provenance::{self, Provenance},
};
use super::{
    GeneratorError,
    config::{self, CASES},
    digest, hex, input, oracle,
    record::{self, Mutation, Record},
    verify,
};
use std::{fmt::Write as _, path::Path, time::Instant};

pub(crate) fn generate(
    input_path: &Path,
    output: &Path,
) -> Result<(), GeneratorError> {
    let input = input::parse(std::str::from_utf8(&file::read(input_path)?)?)?;
    let limits = file::read(&input_path.with_file_name("limits.tsv"))?;
    if limits != input::limits_text()?.as_bytes()
        || digest(&limits) != input.limits_hash
    {
        return Err(GeneratorError::Negative);
    }
    let source = Provenance::collect_ring(&input)?;
    let mut manifest = header(&input, &source)?;
    provenance::directory(output)?;
    provenance::write(
        &output.join("INCOMPLETE"),
        b"format\tring-opening-candidate-incomplete-v1\n",
    )?;
    provenance::directory(&output.join("proofs"))?;
    source.store(output)?;
    provenance::write(&output.join("provenance/limits.tsv"), &limits)?;
    drop(source);
    let start = Instant::now();
    let map = FieldMap::new()?;
    let mut records = Vec::new();
    records.try_reserve_exact(32)?;
    let mut observations =
        String::from("format\tring-opening-oracle-results-v1\n");
    for (index, case) in CASES.into_iter().enumerate() {
        deadline(start)?;
        let (record, proof, trace, work) = oracle::positive(case, index, &map)?;
        provenance::write(&output.join(&record.path), &proof)?;
        writeln!(
            observations,
            "case\t{}\t{work}\t{}\t{}",
            case.id(),
            hex(&record.root),
            hex(&record.outgoing_value)
        )?;
        for event in trace.events {
            writeln!(
                observations,
                "event\t{}\t{}\t{}\t{}\t{}",
                case.id(),
                event.stage.label(),
                event.offset,
                event.observed_fields,
                event.draws
            )?;
        }
        let native_point: String = record
            .outgoing
            .iter()
            .rev()
            .map(|&coordinate| hex(&map.polynomial(coordinate).to_le_bytes()))
            .collect();
        writeln!(
            observations,
            "native\t{}\tpolynomial128-le/point-lsb-v1\t{}\t{}",
            case.id(),
            if native_point.is_empty() {
                "-"
            } else {
                &native_point
            },
            hex(&map.polynomial(record.outgoing_value).to_le_bytes())
        )?;
        records.push(record);
    }
    negatives(&mut records, output, &map, start)?;
    for ((case, mutation), record) in
        record::inventory().into_iter().zip(&records)
    {
        let line = record.line()?;
        let row: Vec<_> = line.trim_end().split('\t').collect();
        Record::parse(
            &row.try_into().map_err(|_| GeneratorError::Negative)?,
            case,
            mutation,
        )?;
        manifest.push_str(&line);
    }
    Provenance::identity(&input)?;
    provenance::write(&output.join("manifest.tsv"), manifest.as_bytes())?;
    provenance::write(
        &output.join("provenance/oracle-results.tsv"),
        observations.as_bytes(),
    )?;
    finish(output, &manifest, &observations, input.limits_hash, start)
}

fn deadline(start: Instant) -> Result<(), GeneratorError> {
    if start.elapsed() > config::GENERATION_DEADLINE {
        Err(GeneratorError::Deadline)
    } else {
        Ok(())
    }
}

fn header(
    input: &super::super::input::Input,
    source: &Provenance,
) -> Result<String, GeneratorError> {
    let mut text = String::new();
    writeln!(
        text,
        "format\tring-opening-manifest-v1\ncorpus\tring-opening-fixtures-v1\ncontract\tpr4-ring-consumer-v1\t{}\nsource\t{}\t{}\t{}\nlock\t{}\ntarget\taarch64-apple-darwin\t1.98.1\nfeatures\t{}\t{}\nwire\t1\t1\tligerito-native-gf128-extension-v2\nlayout\trow-major/point-msb/pack-lsb128-v1\ttower128-ghash-native-v1\nseed\t0xb120261117\nderivation\tring-factored-table-v1\nshape\ts3-numeric-shell-v1\ntranscript\tcore-fresh-ring-component-context-v1\nlimits\tpr4-ring-fixture-limits-v1\t{}",
        config::CONTRACT_HASH,
        hex(&input.commit),
        hex(&input.tree),
        hex(&digest(&source.source_manifest)),
        hex(&input.lock),
        hex(&digest(&source.generation_graph)),
        hex(&digest(&source.verifier_graph)),
        hex(&input.limits_hash)
    )?;
    manifest::dependency_footer(&mut text, source)?;
    Ok(text)
}

fn negatives(
    records: &mut Vec<Record>,
    output: &Path,
    map: &FieldMap,
    start: Instant,
) -> Result<(), GeneratorError> {
    let mut next_asset = 14_usize;
    let mut inventory = record::inventory().into_iter().skip(14).peekable();
    while let Some(&(case, _)) = inventory.peek() {
        deadline(start)?;
        let parent = records
            .iter()
            .find(|record| {
                record.case == case && record.mutation == Mutation::Accept
            })
            .cloned()
            .ok_or(GeneratorError::Negative)?;
        let accepted = file::read(&output.join(&parent.path))?;
        if accepted.len() != parent.length || digest(&accepted) != parent.hash {
            return Err(GeneratorError::Negative);
        }
        config::check_caller(&[accepted.capacity()])?;
        verify::verify(&parent, &accepted)?;
        config::check_caller(&[accepted.capacity(), accepted.len()])?;
        let mut proof = Vec::new();
        proof.try_reserve_exact(accepted.len())?;
        config::check_caller(&[accepted.capacity(), proof.capacity()])?;
        while let Some((_, mutation)) =
            inventory.next_if(|(candidate, _)| *candidate == case)
        {
            deadline(start)?;
            proof.clear();
            proof.extend_from_slice(&accepted);
            let mut record = parent.clone();
            record.mutation = mutation;
            mutate(&mut record, &mut proof)?;
            if mutation == Mutation::Semantic {
                oracle::semantic(&record, &proof, map)?;
            }
            verify::verify(&record, &proof)?;
            if mutation != Mutation::WrongValue {
                record.path = format!("proofs/{next_asset:03}.bin");
                next_asset = next_asset
                    .checked_add(1)
                    .ok_or(GeneratorError::Overflow)?;
                record.hash = digest(&proof);
                provenance::write(&output.join(&record.path), &proof)?;
            }
            records.push(record);
        }
    }
    if records.len() != 32 || next_asset != 28 {
        return Err(GeneratorError::Negative);
    }
    Ok(())
}

pub(super) fn mutate(
    record: &mut Record,
    proof: &mut [u8],
) -> Result<(), GeneratorError> {
    let offset = match record.mutation {
        Mutation::WrongValue => {
            record.value[0] ^= 1;
            return Ok(());
        }
        Mutation::RingVersion => 0,
        Mutation::PcsVersion => record.case.boundary(),
        Mutation::Semantic => record.case.boundary() + 16,
        Mutation::Accept => return Err(GeneratorError::Negative),
    };
    let byte = proof.get_mut(offset).ok_or(GeneratorError::Negative)?;
    if record.mutation == Mutation::Semantic {
        *byte ^= 1;
    } else {
        *byte = 2;
    }
    Ok(())
}

fn finish(
    output: &Path,
    manifest: &str,
    observations: &str,
    limits: [u8; 32],
    start: Instant,
) -> Result<(), GeneratorError> {
    let paths = (0..28).map(|i| format!("proofs/{i:03}.bin")).chain(
        [
            "manifest.tsv",
            "provenance/source.tsv",
            "provenance/generation-features.txt",
            "provenance/verifier-features.txt",
            "provenance/oracle-results.tsv",
            "provenance/limits.tsv",
        ]
        .map(str::to_owned),
    );
    let total = paths
        .map(|path| file::read(&output.join(path)).map(|bytes| bytes.len()))
        .try_fold(0_usize, |sum, length| {
            sum.checked_add(length?).ok_or(GeneratorError::Overflow)
        })?;
    if total > (32 << 20) - config::FILE_CAP {
        return Err(GeneratorError::Size {
            actual: total,
            maximum: (32 << 20) - config::FILE_CAP,
        });
    }
    deadline(start)?;
    let complete = format!(
        "format\tring-opening-candidate-complete-v1\nmanifest\t{}\nlimits\t{}\noracle\t{}\ncases\t32\nproofs\t28\nelapsed_ms\t{}\n",
        hex(&digest(manifest.as_bytes())),
        hex(&limits),
        hex(&digest(observations.as_bytes())),
        start.elapsed().as_millis()
    );
    provenance::write(&output.join("COMPLETE.tsv"), complete.as_bytes())?;
    let marker = output.join("INCOMPLETE");
    std::fs::remove_file(&marker).map_err(|source| {
        super::error::FixtureError::Io {
            path: marker,
            source,
        }
        .into()
    })
}
