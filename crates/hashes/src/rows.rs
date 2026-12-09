use b_spartan::r1cs::SparseEntry;
use b_spartan_core::CodecBudget;

use crate::resource::{LiveInventory, ResourceError, checked, push};

pub(crate) struct RawMatrix {
    entries: Vec<SparseEntry>,
    offsets: Vec<usize>,
}

impl RawMatrix {
    pub(crate) fn new(
        rows: usize,
        entries: usize,
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Self, ResourceError> {
        let entries = memory.allocate(entries, budget)?;
        let mut offsets =
            memory.allocate(checked(rows.checked_add(1))?, budget)?;
        push(&mut offsets, 0)?;
        Ok(Self { entries, offsets })
    }

    pub(crate) fn push_column(
        &mut self,
        column: usize,
        input_columns: usize,
    ) -> Result<(), ResourceError> {
        if column >= input_columns {
            return Err(ResourceError::Wire { column });
        }
        push(
            &mut self.entries,
            SparseEntry {
                column,
                coefficient: 1,
            },
        )
    }

    pub(crate) fn finish_row(&mut self) -> Result<(), ResourceError> {
        push(&mut self.offsets, self.entries.len())
    }

    pub(crate) fn append_columns(
        &mut self,
        columns: &[usize],
        input_columns: usize,
    ) -> Result<(), ResourceError> {
        for &column in columns {
            self.push_column(column, input_columns)?;
        }
        self.finish_row()
    }

    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn views<'a>(
        &'a self,
        rows: usize,
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Vec<&'a [SparseEntry]>, ResourceError> {
        let mut output = memory.allocate(rows, budget)?;
        for offsets in self.offsets.windows(2) {
            let row = self.entries.get(offsets[0]..offsets[1]).ok_or(
                ResourceError::Capacity {
                    required: offsets[1],
                    capacity: self.entries.len(),
                },
            )?;
            push(&mut output, row)?;
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use b_spartan::r1cs::FrontendLimits;
    use b_spartan_core::{CodecLimits, LayoutLimits};

    use super::*;
    use crate::resource::Limits;

    fn limits() -> Limits {
        Limits {
            frontend: FrontendLimits {
                layout: LayoutLimits {
                    max_batch_size: 1,
                    max_rows: 4,
                    max_input_wires: 4,
                    max_public_bits: 4,
                    max_private_bits: 4,
                    max_table_elements: 256,
                    max_table_bytes: 4096,
                },
                max_raw_entries: 8,
                max_nonzeros: 8,
                max_circuit_bytes: 1024,
                max_batch_identity_bytes: 8,
                max_live_bytes: 4096,
                max_work_units: 1024,
            },
            max_live_bytes: 4096,
            external_live_bytes: 0,
        }
    }

    fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 4096,
            work: 1024,
        })
    }

    #[test]
    fn rows_preserve_order_duplicates_and_empty_rows()
    -> Result<(), ResourceError> {
        let caps = limits();
        let mut memory = LiveInventory::new(&caps, 0)?;
        let mut budget = budget();
        let mut matrix = RawMatrix::new(3, 3, &mut memory, &mut budget)?;
        matrix.append_columns(&[2, 0, 2], 4)?;
        matrix.append_columns(&[], 4)?;
        matrix.append_columns(&[], 4)?;
        let rows = matrix.views(3, &mut memory, &mut budget)?;
        assert_eq!(matrix.entry_count(), 3);
        assert_eq!(
            rows[0].iter().map(|entry| entry.column).collect::<Vec<_>>(),
            [2, 0, 2]
        );
        assert!(rows[0].iter().all(|entry| entry.coefficient == 1));
        assert!(rows[1].is_empty());
        assert!(rows[2].is_empty());
        Ok(())
    }

    #[test]
    fn raw_rows_reject_invalid_columns_capacity_and_offsets()
    -> Result<(), ResourceError> {
        let mut matrix = RawMatrix {
            entries: Vec::with_capacity(1),
            offsets: vec![0],
        };
        assert!(matches!(
            matrix.append_columns(&[4], 4),
            Err(ResourceError::Wire { column: 4 })
        ));
        matrix.push_column(0, 4)?;
        assert!(matches!(
            matrix.append_columns(&[1], 4),
            Err(ResourceError::Capacity {
                required: 2,
                capacity: 1
            })
        ));
        assert!(matches!(
            matrix.append_columns(&[], 4),
            Err(ResourceError::Capacity {
                required: 2,
                capacity: 1
            })
        ));
        matrix.offsets.push(2);
        let caps = limits();
        let mut memory = LiveInventory::new(&caps, 0)?;
        assert!(matches!(
            matrix.views(1, &mut memory, &mut budget()),
            Err(ResourceError::Capacity {
                required: 2,
                capacity: 1
            })
        ));
        matrix.offsets[0] = 1;
        matrix.offsets[1] = 0;
        assert!(matches!(
            matrix.views(1, &mut memory, &mut budget()),
            Err(ResourceError::Capacity {
                required: 0,
                capacity: 1
            })
        ));
        Ok(())
    }

    #[test]
    fn row_counts_and_failed_allocations_remain_bounded()
    -> Result<(), ResourceError> {
        let caps = limits();
        let mut memory = LiveInventory::new(&caps, 0)?;
        assert!(matches!(
            RawMatrix::new(usize::MAX, 0, &mut memory, &mut budget()),
            Err(ResourceError::Overflow)
        ));
        let mut matrix = RawMatrix::new(1, 0, &mut memory, &mut budget())?;
        matrix.finish_row()?;
        assert!(matches!(
            matrix.views(0, &mut memory, &mut budget()),
            Err(ResourceError::Capacity {
                required: 1,
                capacity: 0
            })
        ));
        let mut exhausted = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 1024,
        });
        assert!(matches!(
            RawMatrix::new(1, 1, &mut memory, &mut exhausted),
            Err(ResourceError::Codec(
                b_spartan_core::CodecError::ResourceLimit {
                    resource: b_spartan_core::CodecResource::Allocation,
                    ..
                }
            ))
        ));
        assert!(matches!(
            RawMatrix::new(1, 1, &mut memory, &mut exhausted),
            Err(ResourceError::Codec(b_spartan_core::CodecError::Failed))
        ));
        Ok(())
    }
}
