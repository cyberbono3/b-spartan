use b_spartan_core::{
    BinaryField128, CodecBudget, CodecReader, CodecWriter, PackedClaim,
    TowerBytes, Transcript,
};
use b_spartan_pcs::{
    CallerMemory, CommitmentRequest, CommitmentScratch, OpeningProof,
    OpeningRequest, OpeningWireVersion, PcsProfile, component,
};
use p3_multilinear_util::point::PointView;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fmt::Write as _,
    io::Write as _,
    path::Path,
    time::{Duration, Instant},
};

use super::{
    GeneratorError,
    error::{OracleCheckpoint, ProvenanceItem},
    input::{self, Input, Options},
    limits::CaseLimits,
    manifest::{self, Cuts, Expected, Record},
    model::{Case, Mode, hex},
    oracle::{self, Arithmetic, FactoredTable, FieldMap},
    provenance::{self, Provenance, digest},
    view::{self, Context, View},
};

const METADATA_CEILING: usize = 2 << 20;

pub(crate) fn run(
    arguments: impl Iterator<Item = OsString>,
) -> Result<(), GeneratorError> {
    match Options::parse(arguments)? {
        Options::Help => std::io::stderr().write_all(b"b1_fixturegen --input .codex/reports/b1-finalization/fixture-inputs/pcs-opening-v1/generation.tsv --output .codex/reports/b1-finalization/fixture-candidates/pcs-opening-v1\n").map_err(|source| GeneratorError::Io { path: "stderr".into(), source }),
        Options::Generate { input, output } if input == Path::new(super::ring::INPUT_PATH) => super::ring::generate(&input, &output),
        Options::Generate { input, output } if input == Path::new(super::pr5::INPUT_PATH) => super::pr5::replay(&input, &output),
        Options::Generate { input, output } => generate(&input, &output),
    }
}

fn generate(input_path: &Path, output: &Path) -> Result<(), GeneratorError> {
    let input =
        Input::try_from(std::str::from_utf8(&input::read(input_path)?)?)?;
    let limit_bytes = input::read(&input_path.with_file_name("limits.tsv"))?;
    if digest(&limit_bytes) != input.limits_hash {
        return Err(GeneratorError::Provenance {
            item: ProvenanceItem::Limits,
        });
    }
    let limits =
        CaseLimits::inventory(std::str::from_utf8(&limit_bytes)?, &input)?;
    drop(limit_bytes);
    let provenance = Provenance::collect(&input)?;
    let mut manifest = manifest::header(&input, &provenance)?;
    provenance::directory(output)?;
    provenance::write(
        &output.join("INCOMPLETE"),
        b"format\tpcs-opening-candidate-incomplete-v1\n",
    )?;
    for name in ["proofs", "cuts"] {
        provenance::directory(&output.join(name))?;
    }
    provenance.store(output)?;
    drop(provenance);
    let map = FieldMap::new()?;
    let start = Instant::now();
    let mut records = Vec::new();
    records.try_reserve_exact(59)?;
    let mut cuts = Vec::new();
    cuts.try_reserve_exact(18)?;
    let mut observations = String::new();
    observations.try_reserve_exact(65_536)?;
    observations.push_str("format\tpcs-opening-oracle-results-v1\n");
    for (index, (&case, limits)) in input.cases.iter().zip(&limits).enumerate()
    {
        deadline(start, limits)?;
        let begun = Instant::now();
        let (record, cut, work) = positive(case, limits, &map, output, index)?;
        deadline(start, limits)?;
        writeln!(
            observations,
            "case\t{}\t{}\t{}\t{}\t{}\t{}",
            case.id(),
            hex(&record.root),
            hex(&record.value),
            work,
            begun.elapsed().as_millis(),
            limits.oracle_bytes()
        )?;
        records.push(record);
        cuts.push(cut);
    }
    negatives(&mut records, &limits, &map, output, start)?;
    deadline(start, &limits[0])?;
    if records.len() != 59 || cuts.len() != 18 {
        return Err(GeneratorError::Negative);
    }
    records.sort_unstable_by_key(Record::id);
    cuts.sort_unstable_by(|left, right| left.parent.cmp(&right.parent));
    for record in records {
        record.line(&mut manifest)?;
    }
    for cut in cuts {
        cut.line(&mut manifest)?;
    }
    Provenance::identity(&input)?;
    provenance::write(&output.join("manifest.tsv"), manifest.as_bytes())?;
    provenance::write(
        &output.join("provenance/oracle-results.tsv"),
        observations.as_bytes(),
    )?;
    corpus_size(output)?;
    deadline(start, &limits[0])?;
    let completion = format!(
        "format\tpcs-opening-candidate-complete-v1\nmanifest\t{}\nlimits\t{}\ncases\t59\nproofs\t30\ncuts\t18\nelapsed_ms\t{}\n",
        hex(&digest(manifest.as_bytes())),
        hex(&input.limits_hash),
        start.elapsed().as_millis()
    );
    provenance::write(&output.join("COMPLETE.tsv"), completion.as_bytes())?;
    let marker = output.join("INCOMPLETE");
    std::fs::remove_file(&marker).map_err(|source| GeneratorError::Io {
        path: marker,
        source,
    })
}

fn corpus_size(output: &Path) -> Result<(), GeneratorError> {
    let mut total = 0_usize;
    let names = (0..30)
        .map(|index| format!("proofs/{index:03}.bin"))
        .chain((0..18).map(|index| format!("cuts/{index:03}.u64le")))
        .chain(
            [
                "manifest.tsv",
                "provenance/source.tsv",
                "provenance/generation-features.txt",
                "provenance/verifier-features.txt",
                "provenance/oracle-results.tsv",
                "INCOMPLETE",
            ]
            .into_iter()
            .map(str::to_owned),
        );
    for name in names {
        total = total
            .checked_add(input::read(&output.join(name))?.len())
            .ok_or(GeneratorError::Overflow)?;
    }
    if total > (64 << 20) - input::FILE_CAP {
        return Err(GeneratorError::Size {
            actual: total,
            maximum: (64 << 20) - input::FILE_CAP,
        });
    }
    Ok(())
}

fn deadline(start: Instant, limits: &CaseLimits) -> Result<(), GeneratorError> {
    if start.elapsed()
        > Duration::from_millis(
            u64::try_from(limits.timeout_ms())
                .map_err(|_| GeneratorError::Overflow)?,
        )
    {
        return Err(GeneratorError::Deadline);
    }
    Ok(())
}

fn caller(
    limits: &CaseLimits,
    bytes: usize,
) -> Result<CallerMemory, GeneratorError> {
    let live = METADATA_CEILING
        .checked_add(bytes)
        .ok_or(GeneratorError::Overflow)?;
    if live > limits.caller_ceiling() {
        return Err(GeneratorError::Size {
            actual: live,
            maximum: limits.caller_ceiling(),
        });
    }
    Ok(CallerMemory {
        live_bytes: live,
        retained_bytes: live,
    })
}

fn positive(
    case: Case,
    limits: &CaseLimits,
    map: &FieldMap,
    output: &Path,
    index: usize,
) -> Result<(Record, Cuts, usize), GeneratorError> {
    let geometry = limits.geometry(case)?;
    let model = FactoredTable::new(case);
    let mut arithmetic = Arithmetic::new(limits.oracle_work());
    let root = model.root(geometry.levels()[0].row_width, &mut arithmetic)?;
    let table = model.materialize(&mut arithmetic)?;
    let fields = oracle::public_fields(&table, map)?;
    check_oracle_storage(limits, table.capacity() + fields.capacity())?;
    let mut budget = limits.budget();
    let opening_limits = limits.opening();
    let mut scratch = CommitmentScratch::default();
    let state = component::commit(
        &mut scratch,
        CommitmentRequest {
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &geometry,
            table: &fields,
            limits: &opening_limits.commitment,
            caller_memory: caller(
                limits,
                (table.capacity() + fields.capacity()) * 16,
            )?,
        },
        &mut budget,
    )?;
    if <[u8; 32]>::from(state.root()) != root {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Root,
        });
    }
    drop(fields);
    let point = FactoredTable::point(case);
    let value = model.evaluate(&point, &mut arithmetic)?;
    if oracle::mle(table, &point, &mut arithmetic)? != value {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    let public_point = oracle::public_fields(&point, map)?;
    let tower_point = point
        .iter()
        .map(|&value| map.tower(value))
        .collect::<Result<Vec<_>, _>>()?;
    let shape = CaseLimits::shape(case)?;
    let value = map.tower(value)?;
    let claim = PackedClaim::new(
        PointView::new(&public_point),
        BinaryField128::from(TowerBytes::from(value)),
        &shape,
    )?;
    let mut transcript = Transcript::fresh();
    let mut request = OpeningRequest {
        wire_version: OpeningWireVersion::V1,
        caller_memory: caller(
            limits,
            (point.capacity()
                + public_point.capacity()
                + tower_point.capacity())
                * 16,
        )?,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &geometry,
        root: root.into(),
        claim: &claim,
        limits: opening_limits,
    };
    let proof = component::open(state, &request, &mut transcript, &mut budget)?;
    drop(scratch);
    component::verify(
        &proof,
        &request,
        &mut Transcript::fresh(),
        &mut limits.budget(),
    )?;
    let bytes = encode(&proof, &mut request, &transcript, &mut budget, limits)?;
    drop(proof);
    drop(transcript);
    let record = Record {
        case,
        suffix: None,
        expected: Expected::Accept,
        path: format!("proofs/{index:03}.bin"),
        length: bytes.len(),
        hash: digest(&bytes),
        root,
        point: tower_point,
        value,
    };
    verify(&record, &bytes, limits)?;
    let context = Context {
        geometry: &geometry,
        root,
        point: &record.point,
        value,
    };
    let view = View::new(&bytes, &geometry)?;
    view::replay(case, &context, &view, map, &mut arithmetic, true)?;
    provenance::write(&output.join(&record.path), &bytes)?;
    let cuts = cutset(case, &view, output, index)?;
    Ok((record, cuts, arithmetic.used()))
}

fn check_oracle_storage(
    limits: &CaseLimits,
    elements: usize,
) -> Result<(), GeneratorError> {
    let live = elements
        .checked_mul(16)
        .and_then(|bytes| bytes.checked_add(METADATA_CEILING))
        .ok_or(GeneratorError::Overflow)?;
    if live > limits.oracle_bytes() {
        return Err(GeneratorError::OracleMemory);
    }
    Ok(())
}

fn encode(
    proof: &OpeningProof,
    request: &mut OpeningRequest<'_>,
    transcript: &Transcript,
    budget: &mut CodecBudget,
    limits: &CaseLimits,
) -> Result<Vec<u8>, GeneratorError> {
    let length = component::encoded_len(
        proof,
        request,
        &transcript.allocation_snapshot(),
        budget,
    )?;
    let mut bytes = budget.allocate::<u8>(
        u64::try_from(length).map_err(|_| GeneratorError::Overflow)?,
        input::FILE_CAP as u64,
    )?;
    if bytes.capacity()
        > length.checked_mul(2).ok_or(GeneratorError::Overflow)?
    {
        return Err(GeneratorError::Size {
            actual: bytes.capacity(),
            maximum: length * 2,
        });
    }
    bytes.resize(length, 0);
    request.caller_memory = caller(
        limits,
        request.caller_memory.live_bytes - METADATA_CEILING + bytes.capacity(),
    )?;
    let mut writer = CodecWriter::new(&mut bytes, budget);
    component::encode_into(
        proof,
        request,
        &transcript.allocation_snapshot(),
        &mut writer,
    )?;
    writer.finish()?;
    Ok(bytes)
}

fn verify(
    record: &Record,
    bytes: &Vec<u8>,
    limits: &CaseLimits,
) -> Result<(), GeneratorError> {
    let geometry = limits.geometry(record.case)?;
    let shape = CaseLimits::shape(record.case)?;
    let point: Vec<_> = record
        .point
        .iter()
        .map(|&value| BinaryField128::from(TowerBytes::from(value)))
        .collect();
    let claim = PackedClaim::new(
        PointView::new(&point),
        BinaryField128::from(TowerBytes::from(record.value)),
        &shape,
    )?;
    let opening_limits = limits.opening();
    let request = OpeningRequest {
        wire_version: OpeningWireVersion::V1,
        caller_memory: caller(
            limits,
            bytes.capacity() + point.capacity() * 16,
        )?,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &geometry,
        root: record.root.into(),
        claim: &claim,
        limits: opening_limits,
    };
    let mut transcript = Transcript::fresh();
    let mut budget = limits.budget();
    let mut reader = CodecReader::new(bytes, &mut budget);
    let proof = component::decode_from(&mut reader, &request, &transcript)?;
    reader.finish()?;
    record.expected.check(component::verify(
        &proof,
        &request,
        &mut transcript,
        &mut budget,
    ))
}

fn cutset(
    case: Case,
    view: &View<'_>,
    output: &Path,
    index: usize,
) -> Result<Cuts, GeneratorError> {
    let cuts = view.cuts(case)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(
        cuts.len().checked_mul(8).ok_or(GeneratorError::Overflow)?,
    )?;
    let mut coverage = Sha256::new();
    for &(offset, labels) in &cuts {
        let word = u64::try_from(offset)
            .map_err(|_| GeneratorError::Overflow)?
            .to_le_bytes();
        bytes.extend_from_slice(&word);
        coverage.update(word);
        coverage.update([labels]);
    }
    let path = format!("cuts/{index:03}.u64le");
    provenance::write(&output.join(&path), &bytes)?;
    Ok(Cuts {
        parent: case.id(),
        path,
        count: cuts.len(),
        hash: digest(&bytes),
        coverage: coverage.finalize().into(),
    })
}

#[derive(Clone, Copy)]
enum Mutation {
    Value,
    Root,
    Point,
    Table,
    Row,
    Sibling,
    Terminal,
}

impl Mutation {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Value => "value-plus-one",
            Self::Root => "root-from-mixed",
            Self::Point => "point-first-plus-one",
            Self::Table => "table-first-plus-one",
            Self::Row => "level0-row0-field0-plus-one",
            Self::Sibling => "level0-sibling0-bit0",
            Self::Terminal => "terminal-first-plus-one",
        }
    }
    const fn serialized(self) -> bool {
        matches!(
            self,
            Self::Table | Self::Row | Self::Sibling | Self::Terminal
        )
    }
}

fn negatives(
    records: &mut Vec<Record>,
    limits: &[CaseLimits],
    map: &FieldMap,
    output: &Path,
    start: Instant,
) -> Result<(), GeneratorError> {
    let mut slot = 18;
    for index in 0..18 {
        let parent = records[index].clone();
        let limits = &limits[index];
        deadline(start, limits)?;
        let mut mutations = vec![Mutation::Value];
        if parent.case.mode() == Mode::FullField {
            mutations.push(Mutation::Root);
            if parent.case.variables() != 0 {
                mutations.push(Mutation::Point);
            }
            if parent.case.variables() <= 8 {
                mutations.push(Mutation::Table);
            } else {
                mutations.extend([
                    Mutation::Row,
                    Mutation::Sibling,
                    Mutation::Terminal,
                ]);
            }
        }
        for mutation in mutations {
            let mut bytes = input::read(&output.join(&parent.path))?;
            check_parent(&parent, &bytes)?;
            let mut record = parent.clone();
            record.suffix = Some(mutation.suffix());
            let mixed = records.get(index + 1).map(|record| record.root);
            mutate(&mut record, &mut bytes, mutation, mixed, limits, map)?;
            record.hash = digest(&bytes);
            verify(&record, &bytes, limits)?;
            deadline(start, limits)?;
            if mutation.serialized() {
                record.path = format!("proofs/{slot:03}.bin");
                provenance::write(&output.join(&record.path), &bytes)?;
                slot += 1;
            }
            records.push(record);
        }
    }
    if slot != 30 {
        return Err(GeneratorError::Negative);
    }
    Ok(())
}

fn check_parent(parent: &Record, bytes: &[u8]) -> Result<(), GeneratorError> {
    if bytes.len() != parent.length || digest(bytes) != parent.hash {
        return Err(GeneratorError::AssetIntegrity {
            path: parent.path.clone().into(),
        });
    }
    Ok(())
}

fn mutate(
    record: &mut Record,
    bytes: &mut [u8],
    mutation: Mutation,
    mixed: Option<[u8; 32]>,
    limits: &CaseLimits,
    map: &FieldMap,
) -> Result<(), GeneratorError> {
    let geometry = limits.geometry(record.case)?;
    let view = View::new(bytes, &geometry)?;
    let offset = match mutation {
        Mutation::Value => {
            record.value[0] ^= 1;
            None
        }
        Mutation::Root => {
            let root = mixed.ok_or(GeneratorError::Negative)?;
            if root == record.root {
                return Err(GeneratorError::Negative);
            }
            record.root = root;
            None
        }
        Mutation::Point => {
            record.point.first_mut().ok_or(GeneratorError::Negative)?[0] ^= 1;
            changed_point(record, limits, map)?;
            None
        }
        Mutation::Table => {
            let changed = FactoredTable::new(record.case).changed_direct_root(
                &mut Arithmetic::new(limits.oracle_work()),
            )?;
            if changed == record.root {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Root,
                });
            }
            Some(view.terminal_offset)
        }
        Mutation::Terminal => Some(view.terminal_offset),
        Mutation::Row => Some(view.levels[0].row_offset),
        Mutation::Sibling => {
            if view.levels[0].siblings == 0 {
                return Err(GeneratorError::Negative);
            }
            Some(view.levels[0].sibling_offset)
        }
    };
    drop(view);
    if let Some(offset) = offset {
        *bytes.get_mut(offset).ok_or(GeneratorError::Negative)? ^= 1;
    }
    record.expected = expectation(record, bytes, mutation, limits, map)?;
    Ok(())
}

fn changed_point(
    record: &Record,
    limits: &CaseLimits,
    map: &FieldMap,
) -> Result<(), GeneratorError> {
    let point: Vec<_> = record
        .point
        .iter()
        .map(|&bytes| map.polynomial(bytes))
        .collect();
    let actual = FactoredTable::new(record.case)
        .evaluate(&point, &mut Arithmetic::new(limits.oracle_work()))?;
    if actual == map.polynomial(record.value) {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    Ok(())
}

fn expectation(
    record: &Record,
    bytes: &[u8],
    mutation: Mutation,
    limits: &CaseLimits,
    map: &FieldMap,
) -> Result<Expected, GeneratorError> {
    if record.case.variables() <= 8 {
        return Ok(match mutation {
            Mutation::Value | Mutation::Point => Expected::DirectValue,
            Mutation::Root | Mutation::Table => Expected::DirectRoot,
            Mutation::Row | Mutation::Sibling | Mutation::Terminal => {
                return Err(GeneratorError::Negative);
            }
        });
    }
    let geometry = limits.geometry(record.case)?;
    let view = View::new(bytes, &geometry)?;
    let context = Context {
        geometry: &geometry,
        root: record.root,
        point: &record.point,
        value: record.value,
    };
    let mut arithmetic = Arithmetic::new(limits.oracle_work());
    match mutation {
        Mutation::Value | Mutation::Root | Mutation::Point => {
            if !view::first_round_rejects(
                &context,
                &view,
                map,
                &mut arithmetic,
            )? {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Round,
                });
            }
            Ok(Expected::Sumcheck)
        }
        Mutation::Row | Mutation::Sibling => {
            let queries = view::initial_queries(
                record.case,
                &context,
                &view,
                map,
                &mut arithmetic,
            )?;
            if !super::authentication::rejects(
                &context, &view, bytes, 0, &queries, map,
            )? {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Authentication,
                });
            }
            Ok(Expected::Authentication(0))
        }
        Mutation::Terminal => {
            let queries = view::replay(
                record.case,
                &context,
                &view,
                map,
                &mut arithmetic,
                false,
            )?;
            let level = geometry.levels().len() - 1;
            let expected =
                siblings(&queries, geometry.levels()[level].tree_depth);
            let actual = view.levels[level].siblings;
            if expected == actual {
                if !super::authentication::rejects(
                    &context, &view, bytes, level, &queries, map,
                )? {
                    return Err(GeneratorError::Oracle {
                        checkpoint: OracleCheckpoint::Authentication,
                    });
                }
                return Ok(Expected::Authentication(level));
            }
            Ok(Expected::Siblings { expected, actual })
        }
        Mutation::Table => Err(GeneratorError::Negative),
    }
}

fn siblings(queries: &[usize], depth: u32) -> usize {
    let mut missing = 0;
    for height in 0..depth {
        let mut previous = None;
        for &query in queries {
            let node = query >> height;
            if previous != Some(node)
                && !queries.iter().any(|other| other >> height == node ^ 1)
            {
                missing += 1;
            }
            previous = Some(node);
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::super::{input::Records, model::parse_hex};
    use super::*;

    fn installed_n9_record(bytes: &[u8]) -> Result<Record, GeneratorError> {
        const MANIFEST: &str =
            include_str!("../../../pcs/tests/fixtures/opening-v1/manifest.tsv");
        assert_eq!(
            digest(MANIFEST.as_bytes()),
            parse_hex::<32>(
                "a04c76387c28d0fd69d495a70241ed7376c8a5a93e5da1aaec5dccc6102dc8c0"
            )?
        );
        let line = MANIFEST
            .lines()
            .find(|line| {
                line.starts_with("case\tpcs/opening-v1/n9/full_field\t")
            })
            .ok_or(GeneratorError::Record { line: 0, column: 1 })?;
        let text = format!("{line}\n");
        let mut records = Records::new(&text)?;
        let row = records.next::<24>("case")?;
        records.finish()?;
        let case = Case::new(9, Mode::FullField)?;
        assert_eq!(row[1], case.id());
        assert_eq!(&row[2..5], ["9", "full_field", "small_recursive"]);
        assert_eq!(
            &row[14..19],
            ["-", "-", "accept", "pcs.terminal", "proofs/009.bin"]
        );
        assert_eq!(row[22].len(), 9 * 32);
        let point = row[22]
            .as_bytes()
            .as_chunks::<32>()
            .0
            .iter()
            .map(|word| parse_hex(std::str::from_utf8(word)?))
            .collect::<Result<Vec<_>, GeneratorError>>()?;
        let record = Record {
            case,
            suffix: None,
            expected: Expected::Accept,
            path: row[18].into(),
            length: super::super::model::decimal(row[19], 0)?,
            hash: parse_hex(row[20])?,
            root: parse_hex(row[21])?,
            point,
            value: parse_hex(row[23])?,
        };
        check_parent(&record, bytes)?;
        Ok(record)
    }

    #[test]
    fn unchanged_accepted_proof_cannot_be_labeled_as_a_semantic_negative()
    -> Result<(), GeneratorError> {
        let bytes = include_bytes!(
            "../../../pcs/tests/fixtures/opening-v1/proofs/009.bin"
        )
        .to_vec();
        let record = installed_n9_record(&bytes)?;
        let limits = CaseLimits::n9_fixture();
        verify(&record, &bytes, &limits)?;
        let map = FieldMap::new()?;
        for (mutation, expected) in [
            (Mutation::Value, OracleCheckpoint::Round),
            (Mutation::Root, OracleCheckpoint::Round),
            (Mutation::Point, OracleCheckpoint::Round),
            (Mutation::Row, OracleCheckpoint::Authentication),
            (Mutation::Sibling, OracleCheckpoint::Authentication),
            (Mutation::Terminal, OracleCheckpoint::Authentication),
        ] {
            assert!(matches!(
                expectation(&record, &bytes, mutation, &limits, &map),
                Err(GeneratorError::Oracle { checkpoint }) if checkpoint == expected
            ));
        }
        Ok(())
    }

    #[test]
    fn installed_row_mutation_matches_oracle_and_native_authentication()
    -> Result<(), GeneratorError> {
        let accepted = include_bytes!(
            "../../../pcs/tests/fixtures/opening-v1/proofs/009.bin"
        )
        .to_vec();
        let mut record = installed_n9_record(&accepted)?;
        let limits = CaseLimits::n9_fixture();
        verify(&record, &accepted, &limits)?;
        let changed = include_bytes!(
            "../../../pcs/tests/fixtures/opening-v1/proofs/021.bin"
        )
        .to_vec();
        assert_eq!(
            digest(&changed),
            parse_hex::<32>(
                "9937a0ada5ecb96de3d1f7ca44523b88b0c04d2c25574cf6dc90f1074713cf88"
            )?
        );
        let expected = expectation(
            &record,
            &changed,
            Mutation::Row,
            &limits,
            &FieldMap::new()?,
        )?;
        assert_eq!(expected, Expected::Authentication(0));
        record.expected = expected;
        verify(&record, &changed, &limits)
    }

    #[test]
    fn parent_integrity_rejects_changed_and_short_snapshots()
    -> Result<(), GeneratorError> {
        let parent = Record {
            case: Case::new(0, Mode::FullField)?,
            suffix: None,
            expected: Expected::Accept,
            path: "proofs/000.bin".into(),
            length: 3,
            hash: super::super::model::parse_hex(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )?,
            root: [0; 32],
            point: Vec::new(),
            value: [0; 16],
        };
        check_parent(&parent, b"abc")?;
        for bytes in [b"abd".as_slice(), b"ab".as_slice()] {
            assert!(matches!(
                check_parent(&parent, bytes),
                Err(GeneratorError::AssetIntegrity { .. })
            ));
        }
        Ok(())
    }

    #[test]
    fn independent_sibling_inventory_covers_shared_subtrees() {
        assert_eq!(siblings(&[0, 1], 1), 0);
        assert_eq!(siblings(&[0], 3), 3);
        assert_eq!(siblings(&[0, 1], 3), 2);
        assert_eq!(siblings(&[0, 2, 3, 7], 3), 3);
        assert_eq!(siblings(&(0..8).collect::<Vec<_>>(), 3), 0);
    }
}
