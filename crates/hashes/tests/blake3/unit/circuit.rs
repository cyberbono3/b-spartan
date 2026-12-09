use super::*;
use crate::blake3::component::resources::{component_budget, component_limits};

type TestResult = Result<(), Box<dyn std::error::Error>>;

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
        Err(Blake3Error::Wire {
            column: INPUT_COLUMNS
        })
    ));
    assert!(matches!(
        append_wires(&mut matrix, &[WireId::ONE]),
        Err(Blake3Error::Capacity {
            required: 2,
            capacity: 1
        })
    ));
    assert!(matches!(
        append_wires(&mut matrix, &[]),
        Err(Blake3Error::Capacity {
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

#[test]
fn finalization_rejects_incomplete_rows_and_private_wires() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let builder = Builder::new(&limits, &mut budget)?;
    assert!(matches!(
        builder.finish(&[WordWires::ZERO; 16]),
        Err(Blake3Error::CircuitShape {
            rows: 0,
            private_bits: 512
        })
    ));
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    let state = builder.compress()?;
    builder.next_private -= 1;
    assert!(matches!(
        builder.finish(&state),
        Err(Blake3Error::CircuitShape { rows: ROWS, private_bits })
            if private_bits == PRIVATE_BITS - 1
    ));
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
        Err(Blake3Error::Capacity { capacity: ROWS, .. })
    ));
    builder.next_private = PRIVATE_BITS;
    assert!(matches!(
        builder.allocate(1),
        Err(Blake3Error::Capacity {
            capacity: PRIVATE_BITS,
            ..
        })
    ));
    builder.rows = usize::MAX;
    assert!(matches!(
        builder.row([&[], &[], &[]]),
        Err(Blake3Error::Overflow)
    ));
    builder.next_private = usize::MAX;
    assert!(matches!(builder.allocate(1), Err(Blake3Error::Overflow)));
    Ok(())
}
