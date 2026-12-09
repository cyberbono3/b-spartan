use b_spartan::r1cs::{FrontendError, FrontendLimits, FrontendQuantity};
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};

use super::{
    CANONICAL_NONZEROS, CIRCUIT_BYTES, INPUT_COLUMNS, MAX_BATCH, PRIVATE_BITS,
    PUBLIC_BITS, ROWS,
};
use crate::blake3::error::Blake3Error;
pub(super) use crate::resource::{
    Limits as ExampleLimits, LiveInventory, bytes, checked, push, total,
};

pub(super) fn component_limits() -> ExampleLimits {
    ExampleLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: MAX_BATCH,
                max_rows: 32_768,
                max_input_wires: INPUT_COLUMNS,
                max_public_bits: PUBLIC_BITS * MAX_BATCH,
                max_private_bits: PRIVATE_BITS * MAX_BATCH,
                max_table_elements: 1_048_576,
                max_table_bytes: 16_777_216,
            },
            max_raw_entries: 145_632,
            max_nonzeros: 145_632,
            max_circuit_bytes: 3_000_000,
            max_batch_identity_bytes: 64,
            max_live_bytes: 64 * 1024 * 1024,
            max_work_units: 2_000_000_000,
        },
        max_live_bytes: 64 * 1024 * 1024,
        external_live_bytes: 0,
    }
}

pub(super) fn component_budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 64 * 1024 * 1024,
        allocation: 512 * 1024 * 1024,
        work: 2_000_000_000,
    })
}

pub(super) fn check_shape(
    limits: &ExampleLimits,
    batch_size: usize,
) -> Result<(), Blake3Error> {
    PackedShape::new(
        OriginalDimensions {
            batch_size,
            rows: ROWS,
            public_bits: PUBLIC_BITS,
            private_bits: PRIVATE_BITS,
        },
        &limits.frontend.layout,
    )
    .map_err(FrontendError::from)?;
    Ok(())
}

pub(super) fn check_construction(
    limits: &ExampleLimits,
) -> Result<(), Blake3Error> {
    check_shape(limits, 1)?;
    for (actual, limit, quantity) in [
        (
            CANONICAL_NONZEROS,
            limits.frontend.max_raw_entries,
            FrontendQuantity::RawEntries,
        ),
        (
            CANONICAL_NONZEROS,
            limits.frontend.max_nonzeros,
            FrontendQuantity::Nonzeros,
        ),
        (
            CIRCUIT_BYTES,
            limits.frontend.max_circuit_bytes,
            FrontendQuantity::CircuitBytes,
        ),
    ] {
        if actual > limit {
            return Err(FrontendError::Limit {
                quantity,
                actual,
                limit,
            }
            .into());
        }
    }
    Ok(())
}

pub(super) fn check_batch(actual: usize) -> Result<(), Blake3Error> {
    if actual == 0 || actual > MAX_BATCH {
        return Err(Blake3Error::BatchSize {
            actual,
            maximum: MAX_BATCH,
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/blake3/unit/resources.rs"]
mod tests;
