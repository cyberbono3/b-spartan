use super::*;
use crate::sha256::component::resources::{component_budget, component_limits};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn wire_adapter_preserves_zero_terms_and_bounded_failures() -> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut budget = component_budget();
    let mut matrix = RawMatrix::new(1, 1, &mut memory, &mut budget)?;
    append_wires(&mut matrix, &[WireId::ZERO, WireId::ONE])?;
    assert_eq!(matrix.entry_count(), 1);
    let invalid = WireId(u32::try_from(INPUT_COLUMNS)?);
    assert!(matches!(
        append_wires(&mut matrix, &[invalid]),
        Err(Sha256Error::Wire {
            column: INPUT_COLUMNS
        })
    ));
    assert!(matches!(
        append_wires(&mut matrix, &[WireId::ONE]),
        Err(Sha256Error::Capacity {
            required: 2,
            capacity: 1
        })
    ));
    assert!(matches!(
        append_wires(&mut matrix, &[]),
        Err(Sha256Error::Capacity {
            required: 3,
            capacity: 2
        })
    ));
    let views = matrix.views(1, &mut memory, &mut budget)?;
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].len(), 1);
    assert_eq!(views[0][0].column, 0);
    assert_eq!(views[0][0].coefficient, 1);
    Ok(())
}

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
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let views = matrix.views(ROWS, &mut memory, &mut component_budget())?;
    for (index, word) in state.iter().enumerate() {
        let row = ROWS - 256 + index * 32;
        let entries = views[row];
        let expected = [
            Some(1 + index * 32),
            word.0[0].column()?,
            Some(257 + index * 32),
        ];
        assert_eq!(entries.len(), expected.len());
        for (entry, column) in entries.iter().zip(expected) {
            assert_eq!(Some(entry.column), column);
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
    let replacement =
        RawMatrix::new(0, 0, &mut builder.memory, builder.budget)?;
    let complete = std::mem::replace(&mut builder.matrices[0], replacement);
    assert!(matches!(
        builder.check_counts(),
        Err(Sha256Error::MatrixCount {
            matrix: MatrixId::A,
            actual: 0,
            ..
        })
    ));
    builder.matrices[0] = complete;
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
