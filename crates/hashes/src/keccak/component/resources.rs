use b_spartan::r1cs::{FrontendError, FrontendLimits, FrontendQuantity};
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};

use super::{
    CANONICAL_NONZEROS, CIRCUIT_BYTES, INPUT_COLUMNS, MAX_BATCH, PRIVATE_BITS,
    PUBLIC_BITS, RAW_ENTRIES, ROWS,
};
use crate::keccak::error::KeccakError;
pub(super) use crate::resource::{
    Limits as ComponentLimits, LiveInventory, bytes, checked, push, total,
};

pub(super) fn component_limits() -> ComponentLimits {
    ComponentLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: MAX_BATCH,
                max_rows: 131_072,
                max_input_wires: INPUT_COLUMNS,
                max_public_bits: PUBLIC_BITS * MAX_BATCH,
                max_private_bits: PRIVATE_BITS * MAX_BATCH,
                max_table_elements: 4_194_304,
                max_table_bytes: 67_108_864,
            },
            max_raw_entries: CANONICAL_NONZEROS,
            max_nonzeros: CANONICAL_NONZEROS,
            max_circuit_bytes: CIRCUIT_BYTES,
            max_batch_identity_bytes: 64,
            max_live_bytes: 256 * 1024 * 1024,
            max_work_units: 4_000_000_000,
        },
        max_live_bytes: 256 * 1024 * 1024,
        external_live_bytes: 0,
    }
}

pub(super) fn component_budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 512 * 1024 * 1024,
        work: 4_000_000_000,
    })
}

pub(super) fn check_shape(
    limits: &ComponentLimits,
    batch_size: usize,
) -> Result<(), KeccakError> {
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
    limits: &ComponentLimits,
) -> Result<(), KeccakError> {
    check_shape(limits, 1)?;
    for (actual, limit, quantity) in [
        (
            3_189_973_477,
            limits.frontend.max_work_units,
            FrontendQuantity::WorkUnits,
        ),
        (
            RAW_ENTRIES.iter().sum(),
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

pub(super) fn check_batch(actual: usize) -> Result<(), KeccakError> {
    if actual == 0 || actual > MAX_BATCH {
        return Err(KeccakError::BatchSize {
            actual,
            maximum: MAX_BATCH,
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/keccak/unit/resources.rs"]
mod tests;
