use super::*;
use crate::component::resources::{component_budget, component_limits};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn check_recipe(recipe: &Recipe, index: usize) -> TestResult {
    assert_eq!(recipe.destination, 512 + index * 32);
    for word in &recipe.operands {
        for wire in word.0 {
            if let Some(column) = wire.column()? {
                assert!(column <= 256 || column >= PRIVATE_START);
                assert!(column < PRIVATE_START + recipe.destination);
            }
        }
    }
    Ok(())
}

fn check_feed_forward(
    builder: &Builder<'_>,
    state: &[WordWires; 8],
) -> TestResult {
    let matrix = &builder.matrices[0];
    for (index, word) in state.iter().enumerate() {
        let row = ROWS - 256 + index * 32;
        let entries =
            &matrix.entries[matrix.offsets[row]..matrix.offsets[row + 1]];
        let expected = [
            WordWires::public(index * 32)?.0[0],
            word.0[0],
            WordWires::public(256 + index * 32)?.0[0],
        ];
        assert_eq!(entries.len(), expected.len());
        for (entry, wire) in entries.iter().zip(expected) {
            assert_eq!(Some(entry.column), wire.column()?);
        }
    }
    Ok(())
}

#[test]
fn topology_has_unique_ordered_destinations_and_original_feed_forward()
-> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    let state = builder.compress()?;
    builder.check_counts()?;
    for (index, recipe) in builder.recipes.iter().enumerate() {
        check_recipe(recipe, index)?;
    }
    check_feed_forward(&builder, &state)?;
    assert_eq!(builder.rows, ROWS);
    assert_eq!(builder.next_private, PRIVATE_BITS);
    Ok(())
}

#[test]
fn builder_rejects_incomplete_shape_recipes_and_raw_matrices() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    assert!(matches!(
        builder.check_counts(),
        Err(Sha256Error::CircuitShape {
            rows: 0,
            private_bits: 512
        })
    ));
    builder.compress()?;
    let recipe = builder.recipes.pop().ok_or(Sha256Error::RecipeCount {
        actual: 0,
        expected: RECIPES,
    })?;
    assert!(matches!(
        builder.check_counts(),
        Err(Sha256Error::RecipeCount { .. })
    ));
    push(&mut builder.recipes, recipe)?;
    let entry =
        builder.matrices[0]
            .entries
            .pop()
            .ok_or(Sha256Error::MatrixCount {
                matrix: MatrixId::A,
                actual: 0,
                expected: RAW_ENTRIES[0],
            })?;
    assert!(matches!(
        builder.check_counts(),
        Err(Sha256Error::MatrixCount {
            matrix: MatrixId::A,
            ..
        })
    ));
    push(&mut builder.matrices[0].entries, entry)?;
    builder.check_counts()?;
    Ok(())
}

#[test]
fn row_and_private_capacity_checks_precede_buffer_use() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    builder.rows = ROWS;
    assert!(matches!(
        builder.row([&[], &[], &[]]),
        Err(Sha256Error::Capacity { capacity: ROWS, .. })
    ));
    builder.next_private = PRIVATE_BITS;
    assert!(matches!(
        builder.allocate(),
        Err(Sha256Error::Capacity {
            capacity: PRIVATE_BITS,
            ..
        })
    ));
    builder.next_private = usize::MAX;
    assert!(matches!(builder.allocate(), Err(Sha256Error::Overflow)));
    builder.rows = usize::MAX;
    assert!(matches!(
        builder.row([&[], &[], &[]]),
        Err(Sha256Error::Overflow)
    ));
    Ok(())
}
