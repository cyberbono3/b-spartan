use super::super::{
    error::OracleCheckpoint,
    oracle::{Arithmetic, FactoredTable, FieldMap, mle},
    ring_trace::{self, Trace, TraceRequest},
};
use super::{
    GeneratorError,
    config::{self, Case},
    model, prover,
    record::Record,
};
use b_spartan_pcs::CandidateGeometry;

pub(crate) fn incoming(
    table: Vec<u128>,
    point: &[u128],
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<u128, GeneratorError> {
    let n = point.len() - 7;
    let mut weights = [0_u128; 128];
    for (index, weight) in weights.iter_mut().enumerate() {
        *weight = 1;
        for (bit, &coordinate) in point[n..].iter().enumerate() {
            *weight = arithmetic.mul(
                *weight,
                if index & (1 << (6 - bit)) == 0 {
                    1 ^ coordinate
                } else {
                    coordinate
                },
            )?;
        }
    }
    let mut selected = Vec::new();
    selected.try_reserve_exact(table.len())?;
    if table
        .capacity()
        .checked_add(selected.capacity())
        .and_then(|fields| fields.checked_mul(16))
        .ok_or(GeneratorError::Overflow)?
        > config::ORACLE_BYTES
    {
        return Err(GeneratorError::OracleMemory);
    }
    for word in table {
        let bits = u128::from_le_bytes(map.tower(word)?);
        selected.push(
            weights
                .iter()
                .enumerate()
                .filter(|(bit, _)| bits & (1 << bit) != 0)
                .fold(0, |sum, (_, &weight)| sum ^ weight),
        );
    }
    mle(selected, &point[..n], arithmetic)
}

pub(super) fn positive(
    case: Case,
    index: usize,
    map: &FieldMap,
) -> Result<(Record, Vec<u8>, Trace, usize), GeneratorError> {
    let shape = config::shape(case)?;
    let limits = config::limits(case)?;
    let geometry = CandidateGeometry::new(
        case.elements(),
        &limits.pcs.commitment.geometry,
    )?;
    let model_case = model(case)?;
    let model = FactoredTable::new(model_case);
    let mut arithmetic = Arithmetic::new(config::ORACLE_WORK);
    let root = model.root(geometry.levels()[0].row_width, &mut arithmetic)?;
    let point: Vec<_> = (0..case.n as usize + 7)
        .map(|i| super::data::point_polynomial(case, i))
        .collect();
    let value = incoming(
        model.materialize(&mut arithmetic)?,
        &point,
        map,
        &mut arithmetic,
    )?;
    let (record, proof) = prover::prove(case, index)?;
    if record.root != root
        || record.value != map.tower(value)?
        || record
            .point
            .iter()
            .copied()
            .map(|field| map.polynomial(field))
            .ne(point)
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    let trace = ring_trace::replay(
        &TraceRequest {
            case: model_case,
            shape: &shape,
            geometry: &geometry,
            root,
            point: &record.point,
            value: record.value,
            proof: &proof,
        },
        map,
        &mut arithmetic,
    )?;
    if trace.point != record.outgoing
        || trace.value != record.outgoing_value
        || trace.checkpoints != record.checkpoints
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Terminal,
        });
    }
    let outgoing: Vec<_> = trace
        .point
        .iter()
        .copied()
        .map(|field| map.polynomial(field))
        .collect();
    if model.evaluate(&outgoing, &mut arithmetic)?
        != map.polynomial(trace.value)
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    Ok((record, proof, trace, arithmetic.used()))
}

pub(super) fn semantic(
    record: &Record,
    proof: &[u8],
    map: &FieldMap,
) -> Result<(), GeneratorError> {
    let limits = config::limits(record.case)?;
    let shape = config::shape(record.case)?;
    let geometry = CandidateGeometry::new(
        record.case.elements(),
        &limits.pcs.commitment.geometry,
    )?;
    let _view = super::super::view::View::new(
        &proof[record.case.boundary()..],
        &geometry,
    )?;
    if record.case.n > 8
        && !ring_trace::first_round_rejects(
            &TraceRequest {
                case: model(record.case)?,
                shape: &shape,
                geometry: &geometry,
                root: record.root,
                point: &record.point,
                value: record.value,
                proof,
            },
            map,
            &mut Arithmetic::new(config::ORACLE_WORK),
        )?
    {
        return Err(GeneratorError::Negative);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{
        bounded, generate,
        record::{self, Mutation},
        verify,
    };
    use super::*;
    use sha2::{Digest, Sha256};

    const INPUT_HASHES: [(&str, &str); 14] = [
        (
            "133c9161de46cad98bac4153c7580a4452dca2299b80818ea2e71bd2e244f646",
            "74c3bf8a83460a754a8a5c9ef1fae243c4de71f2feedfbab54f55ddefb614264",
        ),
        (
            "7e81ea2c457815679137228743b84c8a486e0ee6ad996c0777299405195d34d4",
            "bd9789da897dc2782a99adfe37428ad54cb44f1707f4c790fe371d5caa707ed9",
        ),
        (
            "5ca7e72fee67c003a794d43c76f04dc14ad28c19db85e590e911495b141f9b53",
            "72ee3e28924f13ac3efe727897bf526011d6b3c94ba0c4b93f4d20d8b476a102",
        ),
        (
            "3ee065b318331fdcd98fcfd809b1d94397691ea37454a83df68080ab1814e72c",
            "54dc802d0e4565c8828790d70ca995dfcb639761a7720758d75eced25ccf0c94",
        ),
        (
            "03dbca39623a0963a84b0b9728af14c28213703e632f0bf84f2080e8a5c03d37",
            "c5d4e183d79f4ed4e965e7b762b3f406f8ecd2a06ec03e6ea1d32707e11e3b57",
        ),
        (
            "19b6d220119a0bfdd4261a40aacee3d140add138545f88eb93a0194e8364e9ba",
            "8b257a82a94bb3b61703239a6d428e3a51742a38fa2c0a4934a0e1f90be42531",
        ),
        (
            "c0728de4f1b6b0a8fae4fedbefd65e01f8c6f908bf8cc3b700d6eae4cb3fff4a",
            "0e504572d7c0a4a9af18d6d3cba7db8a1f0d9e9729805efde4c673caba41829f",
        ),
        (
            "b10e9e09ed0547a5dd290272d827f7ad4f406c0fe0af8b4e56a018b528a43001",
            "b3e5e412b14f0fdbe3f9fa8d7e6b8d647bafc9bcb96d3fb9cea973dd38fedd47",
        ),
        (
            "29a3749c2f6489de07c75f629014ae0c53ab2c32f4e68b661a43ce698f5329ba",
            "92c32162e6765216f1ca789ef210afd6cbc09ef2356527e14f801de830f9f22b",
        ),
        (
            "8419e896dbc2f90c354ef789e9a32ed0475dc13a8fca6f0876607219285960fe",
            "a9e80df06e664c363e0833eefe2fdbf1700e7e435e5a35021ed7fefc6679c48a",
        ),
        (
            "c8ff200aa34f8e88ab3cfc098d2f95b03944f5bc38096922e91c17d5ca46fad4",
            "41f57db055cfa97a6fd0c6cc848117a4d5653d15fe3c8b786e7c3d9c3bb8b871",
        ),
        (
            "06fb3d53c3fe622aa4254cdac4a7e43fc013d130bd1ac76489225058aabf7893",
            "80b22d674e055ebef39ad88ea8de53f1e62545b420ca4c51e78ef877633c2f8f",
        ),
        (
            "28124d8dec27d60a312f77297238b7421c75f1f68a89aac328ed7ba42a3545a6",
            "3710fcc9e6f182c8471823c75f41017bde075795ad262ebbad4b284f2e0b3122",
        ),
        (
            "d3554a42e74aa2ff6318f93eed2ac4fcb8f01d949ad2be0045fa6c49c1ea8cd7",
            "2ecab57031ba12658c7a21bc33a61b5214b7ffa2d51c29c20bc1a450cff56215",
        ),
    ];

    #[test]
    fn borrowed_reference_continues_existing_context_without_rebinding()
    -> Result<(), GeneratorError> {
        let case = config::CASES[0];
        let map = FieldMap::new()?;
        let (record, proof, _, _) = positive(case, 0, &map)?;
        let shape = config::shape(case)?;
        let limits = config::limits(case)?;
        let geometry = CandidateGeometry::new(
            case.elements(),
            &limits.pcs.commitment.geometry,
        )?;
        let request = TraceRequest {
            case: model(case)?,
            shape: &shape,
            geometry: &geometry,
            root: record.root,
            point: &record.point,
            value: record.value,
            proof: &proof,
        };
        let mut reference = b_spartan_tests::ReferenceChallenger::new(65_536)?;
        ring_trace::bind_public_context(&request, &mut reference)?;
        let trace = ring_trace::replay_with_reference(
            &request,
            &mut reference,
            &map,
            &mut Arithmetic::new(config::ORACLE_WORK),
        )?;
        assert_eq!(trace.point, record.outgoing);
        assert_eq!(trace.value, record.outgoing_value);
        assert_eq!(trace.checkpoints, record.checkpoints);
        Ok(())
    }

    #[test]
    fn frozen_table_and_point_inputs() -> Result<(), GeneratorError> {
        let map = FieldMap::new()?;
        for (case, (expected_table, expected_point)) in
            config::CASES.into_iter().zip(INPUT_HASHES)
        {
            let table = FactoredTable::new(model(case)?)
                .materialize(&mut Arithmetic::new(config::ORACLE_WORK))?;
            let mut table_hash = Sha256::new();
            for word in table {
                table_hash.update(map.tower(word)?);
            }
            let mut point_hash = Sha256::new();
            for i in 0..case.n as usize + 7 {
                point_hash.update(
                    map.tower(super::super::data::point_polynomial(case, i))?,
                );
            }
            assert_eq!(
                super::super::hex(&table_hash.finalize()),
                expected_table,
                "{} table",
                case.id()
            );
            assert_eq!(
                super::super::hex(&point_hash.finalize()),
                expected_point,
                "{} point",
                case.id()
            );
        }
        Ok(())
    }

    #[test]
    fn independent_ring_continuation_matches_real_public_components()
    -> Result<(), GeneratorError> {
        let map = FieldMap::new()?;
        for (index, case) in config::CASES.into_iter().enumerate() {
            let (record, proof, trace, work) = positive(case, index, &map)?;
            assert_eq!(trace.events[2].offset, record.case.boundary());
            assert!(work > 0);
            eprintln!(
                "ring-qualified\t{}\t{}\t{}\t{}\t{}",
                case.id(),
                proof.len(),
                work,
                trace.events[3].observed_fields,
                trace.events[3].draws
            );
            if case.mode == 0 {
                // Positive generation already verified this exact record and proof.
                bounded::check_accepted(&record, &proof)?;
            }
            for (_, mutation) in
                record::inventory()
                    .into_iter()
                    .filter(|&(parent, mutation)| {
                        parent == case && mutation != Mutation::Accept
                    })
            {
                let mut altered = record.clone();
                let mut bytes = proof.clone();
                altered.mutation = mutation;
                generate::mutate(&mut altered, &mut bytes)?;
                if mutation == Mutation::Semantic {
                    semantic(&altered, &bytes, &map)?;
                }
                verify::verify(&altered, &bytes)?;
            }
        }
        Ok(())
    }
}
