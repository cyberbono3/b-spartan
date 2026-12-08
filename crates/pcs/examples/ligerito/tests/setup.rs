use super::*;
use crate::test_support::TestResult;

use b_spartan_core::{CodecError, Transcript};
use b_spartan_pcs::{
    CommitmentError, CommitmentQuantity, CommitmentScratch, OpeningError,
    OpeningProof, PcsBranch, PcsTranscriptError, component,
};
use p3_multilinear_util::point::PointView;

fn verify_fresh(
    proof: &OpeningProof,
    request: &OpeningRequest<'_>,
) -> Result<(), DemoError> {
    Ok(component::verify(
        proof,
        request,
        &mut Transcript::fresh(),
        &mut attempt_budget()?,
    )?)
}

fn evaluate_table(
    table: Vec<BinaryField128>,
    point: &[BinaryField128],
    setup: &Demo,
    budget: &mut CodecBudget,
) -> Result<BinaryField128, DemoError> {
    evaluate(setup.polynomial(table)?, point, budget)
}

fn field(value: u128) -> BinaryField128 {
    TowerBytes::from(value.to_le_bytes()).into()
}

fn literal(value: &str) -> Result<BinaryField128, std::num::ParseIntError> {
    Ok(TowerBytes::from(u128::from_str_radix(value, 16)?.to_be_bytes()).into())
}

#[test]
fn table_hashes_match_independent_tower_byte_literals() -> TestResult {
    for (index, expected) in [
        (0, "31154f3c229d563c1cde2c4a5df8c3ff"),
        (1, "540b20ac0c7763d768f4b06eeb82042e"),
        (2, "941b4e374fb9426e7cf5d3240a4985ac"),
        (3, "1950e316c5ab57a50e138c0f2d04bc22"),
        (256, "af0e387b20b31841355d48a0336ba8e3"),
        (131_071, "c0553a3c7a31a8dccd7ebe9696e91ce5"),
    ] {
        assert_eq!(derived_value(TABLE_DOMAIN, index), literal(expected)?);
    }
    Ok(())
}

#[test]
fn generators_preserve_prefixes_positions_and_scalar_shape() -> TestResult {
    let maximum = Demo::new(Dimension::new(17)?)?;
    let reference = maximum.table(&mut attempt_budget()?)?;
    let reference_point =
        maximum.point(capacity_bytes(&reference)?, &mut attempt_budget()?)?;
    for (index, expected) in [
        (0, "00000000000000000000000000000000"),
        (1, "01000000000000000000000000000000"),
        (2, "3f7821f0f2e2b14a997de922b4ef4015"),
        (8, "ff3c0682d5308ac577858c3a4455a797"),
        (16, "7e6b4cf9e1be90eee0517dee6289372a"),
    ] {
        assert_eq!(reference_point[index], literal(expected)?);
    }
    for dimension in [0, 1, 2, 3, 9, 17] {
        let setup = Demo::new(Dimension::new(dimension)?)?;
        let table = setup.table(&mut attempt_budget()?)?;
        let point =
            setup.point(capacity_bytes(&table)?, &mut attempt_budget()?)?;
        assert_eq!(table.len(), power_of_two(dimension)?);
        assert_eq!(table, reference[..table.len()]);
        assert_eq!(point.len(), usize::try_from(dimension)?);
        assert_eq!(point, reference_point[..point.len()]);
        assert!(dimension == 0 || table[0] != table[table.len() - 1]);
        assert!(
            point
                .iter()
                .skip(2)
                .all(|value| *value != field(0) && *value != field(1))
        );
    }
    Ok(())
}

#[test]
fn checked_shapes_select_exact_branch_boundaries() -> TestResult {
    for (dimension, branch, folds, terminal) in [
        (0, PcsBranch::Direct, &[0][..], 1),
        (1, PcsBranch::Direct, &[0][..], 2),
        (8, PcsBranch::Direct, &[0][..], 256),
        (9, PcsBranch::SmallRecursive, &[1, 1][..], 128),
        (16, PcsBranch::SmallRecursive, &[8, 1][..], 128),
        (17, PcsBranch::LargeRecursive, &[8, 1][..], 256),
    ] {
        let setup = Demo::new(Dimension::new(dimension)?)?;
        assert_eq!(
            setup.shape.dimensions().packed_elements,
            setup.geometry.packed_elements()
        );
        assert_eq!(setup.shape.dimensions().n_p, dimension);
        assert_eq!(setup.geometry.branch(), branch);
        assert_eq!(setup.geometry.terminal_elements(), terminal);
        let actual: Vec<_> = setup
            .geometry
            .levels()
            .iter()
            .map(|level| level.fold_variables)
            .collect();
        assert_eq!(actual, folds);
        let queries = if branch == PcsBranch::Direct { 0 } else { 160 };
        assert!(
            setup
                .geometry
                .levels()
                .iter()
                .all(|level| level.queries == queries)
        );
    }
    Ok(())
}

#[test]
fn ordinary_folding_matches_hand_calculations_in_msb_order() -> TestResult {
    let scalar = Demo::new(Dimension::new(0)?)?;
    assert_eq!(
        evaluate_table(vec![field(7)], &[], &scalar, &mut attempt_budget()?)?,
        field(7)
    );
    let pair = Demo::new(Dimension::new(1)?)?;
    for coordinate in [field(0), field(1), field(2)] {
        assert_eq!(
            evaluate_table(
                vec![field(3), field(5)],
                &[coordinate],
                &pair,
                &mut attempt_budget()?
            )?,
            field(3) + coordinate * (field(3) + field(5))
        );
    }
    let four = Demo::new(Dimension::new(2)?)?;
    let table = vec![field(3), field(5), field(7), field(11)];
    assert_eq!(
        evaluate_table(
            table.clone(),
            &[field(1), field(0)],
            &four,
            &mut attempt_budget()?
        )?,
        field(7)
    );
    assert_eq!(
        evaluate_table(
            table.clone(),
            &[field(0), field(1)],
            &four,
            &mut attempt_budget()?
        )?,
        field(5)
    );
    let x = field(2);
    let y = field(3);
    let expected = (field(1) + x) * (field(1) + y) * field(3)
        + (field(1) + x) * y * field(5)
        + x * (field(1) + y) * field(7)
        + x * y * field(11);
    assert_eq!(
        evaluate_table(table, &[x, y], &four, &mut attempt_budget()?)?,
        expected
    );
    Ok(())
}

#[test]
fn folding_rejects_dimensions_before_dependency_assertions() -> TestResult {
    let setup = Demo::new(Dimension::new(1)?)?;
    for table in [vec![], vec![field(1)], vec![field(1); 3]] {
        assert!(matches!(
            evaluate_table(table, &[field(0)], &setup, &mut attempt_budget()?),
            Err(DemoError::TableLength { expected: 2, .. })
        ));
    }
    assert!(matches!(
        evaluate_table(vec![field(1); 2], &[], &setup, &mut attempt_budget()?),
        Err(DemoError::PointLength {
            expected: 1,
            actual: 0
        })
    ));
    Ok(())
}

#[test]
fn generators_charge_actual_allocations_exactly_once() -> TestResult {
    let setup = Demo::new(Dimension::new(3)?)?;
    let allowance = 4096;
    for point in [false, true] {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 4096,
            allocation: allowance,
            work: 1 << 20,
        });
        let values = if point {
            setup.point(0, &mut budget)?
        } else {
            setup.table(&mut budget)?
        };
        let charged = capacity_bytes(&values)?;
        drop(values);
        budget.charge(
            CodecResource::Allocation,
            allowance
                .checked_sub(charged)
                .ok_or(DemoError::SizeOverflow)?,
        )?;
        assert!(matches!(
            budget.charge(CodecResource::Allocation, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                requested: 1,
                remaining: 0
            })
        ));
    }
    Ok(())
}

#[test]
fn setup_work_and_allocation_exhaustion_persist() -> TestResult {
    let setup = Demo::new(Dimension::new(1)?)?;
    for resource in [CodecResource::Allocation, CodecResource::Work] {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 4096,
            allocation: if resource == CodecResource::Allocation {
                0
            } else {
                4096
            },
            work: if resource == CodecResource::Work {
                0
            } else {
                1 << 20
            },
        });
        assert!(
            matches!(setup.table(&mut budget), Err(DemoError::Codec(CodecError::ResourceLimit { resource: actual, .. })) if actual == resource)
        );
        assert!(matches!(
            setup.table(&mut budget),
            Err(DemoError::Codec(CodecError::Failed))
        ));
        assert!(matches!(
            setup.point(0, &mut budget),
            Err(DemoError::Codec(CodecError::Failed))
        ));
    }
    let mut zero = CodecBudget::new(CodecLimits {
        bytes: 4096,
        allocation: 4096,
        work: 0,
    });
    assert!(matches!(
        evaluate_table(vec![field(1); 2], &[field(0)], &setup, &mut zero),
        Err(DemoError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    Ok(())
}

#[test]
fn current_memory_limits_are_independent_of_cumulative_allowance() -> TestResult
{
    let mut setup = Demo::new(Dimension::new(1)?)?;
    setup.limits.commitment.max_peak_bytes = STRUCTURAL_BYTES;
    assert!(matches!(
        setup.table(&mut attempt_budget()?),
        Err(DemoError::CurrentMemory { .. })
    ));
    setup.limits.commitment.max_peak_bytes = power_of_two(26)?;
    assert!(matches!(
        setup.point(32, &mut attempt_budget()?),
        Err(DemoError::CurrentMemory { .. })
    ));
    setup.limits.commitment.max_peak_bytes = power_of_two(27)?;
    setup.limits.commitment.max_retained_bytes = 0;
    assert!(matches!(
        setup.table(&mut attempt_budget()?),
        Err(DemoError::CurrentRetained {
            actual: 32,
            limit: 0
        })
    ));
    assert!(matches!(power_of_two(64), Err(DemoError::SizeOverflow)));
    assert!(matches!(
        bytes_for(usize::MAX),
        Err(DemoError::SizeOverflow)
    ));
    assert!(matches!(
        setup.memory(usize::MAX, 0),
        Err(DemoError::SizeOverflow)
    ));
    assert!(matches!(
        product(usize::MAX, 2),
        Err(DemoError::SizeOverflow)
    ));
    Ok(())
}

#[test]
fn actual_direct_proof_rejects_changed_expected_context() -> TestResult {
    let setup = Demo::new(Dimension::new(1)?)?;
    let mut scratch = CommitmentScratch::default();
    let mut budget = attempt_budget()?;
    let table = [field(3), field(5)];
    let state = component::commit(
        &mut scratch,
        setup.commitment_request(&table, 32)?,
        &mut budget,
    )?;
    let root = state.root();
    let point = [field(0)];
    let claim = PackedClaim::new(
        PointView::new(point.as_slice()),
        field(3),
        &setup.shape,
    )?;
    let mut request = setup.request(root, &claim, 16)?;
    let mut transcript = Transcript::fresh();
    let proof = component::open(state, &request, &mut transcript, &mut budget)?;
    drop(scratch);
    let snapshot = transcript.allocation_snapshot();
    drop(transcript);
    assert_eq!(
        component::encoded_len(&proof, &request, &snapshot, &mut budget)?,
        48
    );
    verify_fresh(&proof, &request)?;
    request.root = CommitmentRoot::from([0; 32]);
    assert!(matches!(
        verify_fresh(&proof, &request),
        Err(DemoError::Opening(OpeningError::DirectRoot))
    ));
    request.root = root;
    let wrong_value = PackedClaim::new(
        PointView::new(point.as_slice()),
        field(4),
        &setup.shape,
    )?;
    request.claim = &wrong_value;
    assert!(matches!(
        verify_fresh(&proof, &request),
        Err(DemoError::Opening(OpeningError::DirectValue))
    ));
    let other_point = [field(1)];
    let wrong_point = PackedClaim::new(
        PointView::new(other_point.as_slice()),
        field(3),
        &setup.shape,
    )?;
    request.claim = &wrong_point;
    assert_eq!(table[1], field(5));
    assert_ne!(table[1], claim.value());
    assert!(matches!(
        verify_fresh(&proof, &request),
        Err(DemoError::Opening(OpeningError::DirectValue))
    ));
    let correct_other = PackedClaim::new(
        PointView::new(other_point.as_slice()),
        field(5),
        &setup.shape,
    )?;
    request.claim = &correct_other;
    verify_fresh(&proof, &request)?;
    Ok(())
}

#[test]
fn real_commit_and_open_enforce_current_limits_and_recover() -> TestResult {
    let mut setup = Demo::new(Dimension::new(0)?)?;
    let table = [field(3)];
    let mut scratch = CommitmentScratch::default();
    setup.limits.commitment.max_work_units = 0;
    assert!(matches!(
        component::commit(
            &mut scratch,
            setup.commitment_request(&table, 16)?,
            &mut attempt_budget()?
        ),
        Err(CommitmentError::LimitExceeded {
            quantity: CommitmentQuantity::WorkUnits,
            ..
        })
    ));
    setup.limits.commitment.max_work_units = power_of_two(38)?;
    let mut budget = attempt_budget()?;
    let state = component::commit(
        &mut scratch,
        setup.commitment_request(&table, 16)?,
        &mut budget,
    )?;
    let claim =
        PackedClaim::new(PointView::new(&[][..]), field(3), &setup.shape)?;
    let root = state.root();
    setup.limits.transcript.max_buffer_bytes = 0;
    let request = setup.request(root, &claim, 0)?;
    assert!(matches!(
        component::open(state, &request, &mut Transcript::fresh(), &mut budget),
        Err(OpeningError::Transcript(
            PcsTranscriptError::BufferLimit { .. }
        ))
    ));
    let state = component::commit(
        &mut scratch,
        setup.commitment_request(&table, 16)?,
        &mut attempt_budget()?,
    )?;
    assert_eq!(state.root(), root);
    state.release(&setup.limits.commitment)?;
    Ok(())
}
