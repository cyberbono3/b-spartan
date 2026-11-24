use std::mem::size_of;

use b_spartan_core::{
    CodecBudget, CodecReader, CodecWriter, CryptographicHasher, Keccak256Hash,
    PackedShape,
};

use super::circuit::{CircuitData, SparseMatrix};
use super::resources::{bound, checked, count, work};
use super::{
    Circuit, CircuitDimensions, FrontendError, FrontendLimits,
    FrontendQuantity, MatrixId, Statement,
};

const VERSION: u32 = 1;
const LAYOUT: u32 = 1;
const BASIS: u32 = 1;
const CIRCUIT_DOMAIN: &[u8] = b"binary-spartan/circuit/core-1-s3-v1";

/// A domain-separated identity of the canonical candidate circuit encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CircuitDigest([u8; 32]);

impl CircuitDigest {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(super) fn compute(
        data: &CircuitData,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<Self, FrontendError> {
        let length = circuit_length(data.dimensions.rows, data.nonzeros())?;
        bound(
            length,
            limits.max_circuit_bytes,
            FrontendQuantity::CircuitBytes,
        )?;
        work(hash_work(length)?, limits, budget)?;
        Ok(Self(Keccak256Hash.hash_iter(
            CIRCUIT_DOMAIN.iter().copied().chain(circuit_bytes(data)),
        )))
    }
}

impl Circuit {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn encoded_len(
        &self,
        limits: &FrontendLimits,
    ) -> Result<usize, FrontendError> {
        self.check_limits(limits)?;
        let length = circuit_length(self.dimensions().rows, self.nonzeros())?;
        bound(
            length,
            limits.max_circuit_bytes,
            FrontendQuantity::CircuitBytes,
        )?;
        Ok(length)
    }

    #[tracing::instrument(skip_all)]
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn encode_into(
        &self,
        output: &mut [u8],
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), FrontendError> {
        let length = self.encoded_len(limits)?;
        count(output.len(), length, FrontendQuantity::CircuitBytes)?;
        let live = checked(self.storage_bytes()?.checked_add(output.len()))?;
        bound(live, limits.max_live_bytes, FrontendQuantity::LiveBytes)?;
        bound(length, limits.max_work_units, FrontendQuantity::WorkUnits)?;
        let mut writer = CodecWriter::new(output, budget);
        write_dimensions(&mut writer, self.dimensions())?;
        for matrix in &self.data.matrices {
            write_matrix(&mut writer, matrix)?;
        }
        writer.write_u32(LAYOUT)?;
        writer.write_u32(BASIS)?;
        writer.finish()?;
        Ok(())
    }

    #[tracing::instrument(skip_all)]
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn decode(
        input: &[u8],
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<Self, FrontendError> {
        bound(
            input.len(),
            limits.max_circuit_bytes,
            FrontendQuantity::CircuitBytes,
        )?;
        bound(
            input.len(),
            limits.max_live_bytes,
            FrontendQuantity::LiveBytes,
        )?;
        let maximum_work = checked(
            checked(input.len().checked_add(CIRCUIT_DOMAIN.len()))?
                .checked_mul(40),
        )?;
        bound(
            maximum_work,
            limits.max_work_units,
            FrontendQuantity::WorkUnits,
        )?;
        let scan = scan_circuit(input, limits, budget)?;
        scan.preflight(input.len(), limits)?;
        let data = read_circuit(input, &scan, limits, budget)?;
        let digest = CircuitDigest::compute(&data, limits, budget)?;
        Ok(Self { data, digest })
    }
}

impl Statement<'_> {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn binding_len(
        &self,
        limits: &FrontendLimits,
    ) -> Result<usize, FrontendError> {
        self.check_limits(limits)?;
        checked(
            checked(
                28_usize.checked_add(self.batch_identity.as_bytes().len()),
            )?
            .checked_add(self.public_bits.len()),
        )
    }

    #[tracing::instrument(skip_all)]
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn encode_binding_into(
        &self,
        output: &mut [u8],
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), FrontendError> {
        let length = self.binding_len(limits)?;
        count(output.len(), length, FrontendQuantity::BindingBytes)?;
        bound(
            self.live_bytes(output.len())?,
            limits.max_live_bytes,
            FrontendQuantity::LiveBytes,
        )?;
        let empty_work = usize::from(self.batch_identity.as_bytes().is_empty())
            + usize::from(self.public_bits.is_empty());
        bound(
            checked(length.checked_add(empty_work))?,
            limits.max_work_units,
            FrontendQuantity::WorkUnits,
        )?;
        let mut writer = CodecWriter::new(output, budget);
        writer.write_u32(VERSION)?;
        writer.write_u64(wire_count(self.shape.original().batch_size)?)?;
        writer.write_u64(wire_count(self.batch_identity.as_bytes().len())?)?;
        writer.write_bytes(self.batch_identity.as_bytes())?;
        writer.write_u64(wire_count(self.public_bits.len())?)?;
        writer.write_bytes(self.public_bits)?;
        writer.finish()?;
        Ok(())
    }
}

struct CircuitScan {
    dimensions: CircuitDimensions,
    nonzeros: [usize; 3],
}

impl CircuitScan {
    fn preflight(
        &self,
        input_length: usize,
        limits: &FrontendLimits,
    ) -> Result<(), FrontendError> {
        let total =
            self.nonzeros.iter().try_fold(0_usize, |total, &count| {
                checked(total.checked_add(count))
            })?;
        let offsets = checked(
            checked(self.dimensions.rows.checked_add(1))?.checked_mul(3),
        )?;
        let items = checked(offsets.checked_add(total))?;
        let storage = checked(
            checked(items.checked_mul(size_of::<usize>()))?
                .checked_add(size_of::<Circuit>()),
        )?;
        let live = checked(storage.checked_add(input_length))?;
        bound(live, limits.max_live_bytes, FrontendQuantity::LiveBytes)?;
        let processing = checked(
            checked(checked(input_length.checked_mul(3))?.checked_add(items))?
                .checked_add(3),
        )?;
        let total_work =
            checked(processing.checked_add(hash_work(input_length)?))?;
        bound(
            total_work,
            limits.max_work_units,
            FrontendQuantity::WorkUnits,
        )
    }
}

fn scan_circuit(
    input: &[u8],
    limits: &FrontendLimits,
    budget: &mut CodecBudget,
) -> Result<CircuitScan, FrontendError> {
    work(input.len(), limits, budget)?;
    let mut reader = CodecReader::new(input, budget);
    let dimensions = read_dimensions(&mut reader, limits)?;
    let minimum = circuit_length(dimensions.rows, 0)?;
    if input.len() < minimum {
        return Err(b_spartan_core::CodecError::Truncated {
            needed: minimum,
            remaining: input.len(),
        }
        .into());
    }
    let wires = checked(
        checked(dimensions.public_bits.checked_add(1))?
            .checked_add(dimensions.private_bits),
    )?;
    let mut nonzeros = [0_usize; 3];
    let mut total = 0_usize;
    for id in MatrixId::ALL {
        for row in 0..dimensions.rows {
            let length = read_size(&mut reader)?;
            total = checked(total.checked_add(length))?;
            bound(total, limits.max_nonzeros, FrontendQuantity::Nonzeros)?;
            bound(total, limits.max_raw_entries, FrontendQuantity::RawEntries)?;
            nonzeros[id.index()] =
                checked(nonzeros[id.index()].checked_add(length))?;
            scan_row(&mut reader, length, id, row, wires)?;
        }
    }
    read_identifiers(&mut reader)?;
    reader.finish()?;
    Ok(CircuitScan {
        dimensions,
        nonzeros,
    })
}

fn scan_row(
    reader: &mut CodecReader<'_, '_>,
    length: usize,
    matrix: MatrixId,
    row: usize,
    wires: usize,
) -> Result<(), FrontendError> {
    let mut previous = None;
    for _ in 0..length {
        let column = read_size(reader)?;
        if column >= wires {
            return Err(FrontendError::InputIndex {
                matrix,
                row,
                column,
                bound: wires,
            });
        }
        if let Some(previous) = previous
            && column <= previous
        {
            return Err(FrontendError::NonCanonical {
                matrix,
                row,
                previous,
                column,
            });
        }
        previous = Some(column);
    }
    Ok(())
}

fn read_circuit(
    input: &[u8],
    scan: &CircuitScan,
    limits: &FrontendLimits,
    budget: &mut CodecBudget,
) -> Result<CircuitData, FrontendError> {
    let mut reader = CodecReader::new(input, budget);
    read_dimensions(&mut reader, limits)?;
    let mut matrices = [
        SparseMatrix {
            offsets: Vec::new(),
            indices: Vec::new(),
        },
        SparseMatrix {
            offsets: Vec::new(),
            indices: Vec::new(),
        },
        SparseMatrix {
            offsets: Vec::new(),
            indices: Vec::new(),
        },
    ];
    let mut live = checked(input.len().checked_add(size_of::<Circuit>()))?;
    for id in MatrixId::ALL {
        let matrix = read_matrix(
            &mut reader,
            scan.dimensions.rows,
            scan.nonzeros[id.index()],
            &mut live,
            limits,
        )?;
        matrices[id.index()] = matrix;
    }
    read_identifiers(&mut reader)?;
    reader.finish()?;
    Ok(CircuitData {
        dimensions: scan.dimensions,
        matrices,
    })
}

fn read_matrix(
    reader: &mut CodecReader<'_, '_>,
    rows: usize,
    nonzeros: usize,
    live: &mut usize,
    limits: &FrontendLimits,
) -> Result<SparseMatrix, FrontendError> {
    let offsets_needed = checked(rows.checked_add(1))?;
    let offset_count = wire_count(offsets_needed)?;
    let index_count = wire_count(nonzeros)?;
    allocation_limit(*live, offsets_needed, limits)?;
    let mut offsets = reader.allocate(offset_count, offset_count, 0)?;
    add_capacity(live, offsets.capacity(), limits)?;
    allocation_limit(*live, nonzeros, limits)?;
    let mut indices = reader.allocate(index_count, index_count, 0)?;
    add_capacity(live, indices.capacity(), limits)?;
    offsets.push(0);
    for _ in 0..rows {
        let length = read_size(reader)?;
        for _ in 0..length {
            indices.push(read_size(reader)?);
        }
        offsets.push(indices.len());
    }
    Ok(SparseMatrix { offsets, indices })
}

fn allocation_limit(
    live: usize,
    count: usize,
    limits: &FrontendLimits,
) -> Result<(), FrontendError> {
    let bytes = checked(count.checked_mul(size_of::<usize>()))?;
    bound(
        checked(live.checked_add(bytes))?,
        limits.max_live_bytes,
        FrontendQuantity::LiveBytes,
    )
}

fn add_capacity(
    live: &mut usize,
    capacity: usize,
    limits: &FrontendLimits,
) -> Result<(), FrontendError> {
    *live = checked(
        live.checked_add(checked(capacity.checked_mul(size_of::<usize>()))?),
    )?;
    bound(*live, limits.max_live_bytes, FrontendQuantity::LiveBytes)
}

fn read_dimensions(
    reader: &mut CodecReader<'_, '_>,
    limits: &FrontendLimits,
) -> Result<CircuitDimensions, FrontendError> {
    identifier(reader.read_u32()?, VERSION, FrontendQuantity::Version)?;
    let dimensions = CircuitDimensions {
        rows: read_size(reader)?,
        public_bits: read_size(reader)?,
        private_bits: read_size(reader)?,
    };
    PackedShape::new(dimensions.original(1), &limits.layout)?;
    Ok(dimensions)
}

fn write_dimensions(
    writer: &mut CodecWriter<'_, '_>,
    dimensions: CircuitDimensions,
) -> Result<(), FrontendError> {
    writer.write_u32(VERSION)?;
    writer.write_u64(wire_count(dimensions.rows)?)?;
    writer.write_u64(wire_count(dimensions.public_bits)?)?;
    writer.write_u64(wire_count(dimensions.private_bits)?)?;
    Ok(())
}

fn write_matrix(
    writer: &mut CodecWriter<'_, '_>,
    matrix: &SparseMatrix,
) -> Result<(), FrontendError> {
    for offsets in matrix.offsets.windows(2) {
        let indices = &matrix.indices[offsets[0]..offsets[1]];
        writer.write_u64(wire_count(indices.len())?)?;
        for &index in indices {
            writer.write_u64(wire_count(index)?)?;
        }
    }
    Ok(())
}

fn read_identifiers(
    reader: &mut CodecReader<'_, '_>,
) -> Result<(), FrontendError> {
    identifier(reader.read_u32()?, LAYOUT, FrontendQuantity::LayoutId)?;
    identifier(reader.read_u32()?, BASIS, FrontendQuantity::BasisId)
}

fn identifier(
    actual: u32,
    expected: u32,
    quantity: FrontendQuantity,
) -> Result<(), FrontendError> {
    if actual != expected {
        return Err(FrontendError::Identifier {
            quantity,
            expected,
            actual,
        });
    }
    Ok(())
}

fn read_size(reader: &mut CodecReader<'_, '_>) -> Result<usize, FrontendError> {
    let count = reader.read_u64()?;
    usize::try_from(count)
        .map_err(|_| b_spartan_core::CodecError::CountOverflow { count }.into())
}

fn wire_count(value: usize) -> Result<u64, FrontendError> {
    u64::try_from(value).map_err(|_| FrontendError::Overflow)
}

pub(super) fn circuit_length(
    rows: usize,
    nonzeros: usize,
) -> Result<usize, FrontendError> {
    checked(
        checked(36_usize.checked_add(checked(rows.checked_mul(24))?))?
            .checked_add(checked(nonzeros.checked_mul(8))?),
    )
}

pub(super) fn hash_work(length: usize) -> Result<usize, FrontendError> {
    checked(checked(length.checked_add(CIRCUIT_DOMAIN.len()))?.checked_mul(32))
}

fn circuit_bytes(data: &CircuitData) -> impl Iterator<Item = u8> + '_ {
    VERSION
        .to_le_bytes()
        .into_iter()
        .chain(
            [
                data.dimensions.rows as u64,
                data.dimensions.public_bits as u64,
                data.dimensions.private_bits as u64,
            ]
            .into_iter()
            .flat_map(u64::to_le_bytes),
        )
        .chain(data.matrices.iter().flat_map(matrix_bytes))
        .chain([LAYOUT, BASIS].into_iter().flat_map(u32::to_le_bytes))
}

fn matrix_bytes(matrix: &SparseMatrix) -> impl Iterator<Item = u8> + '_ {
    matrix.offsets.windows(2).flat_map(move |offsets| {
        let indices = &matrix.indices[offsets[0]..offsets[1]];
        std::iter::once(indices.len() as u64)
            .chain(indices.iter().map(|&index| index as u64))
            .flat_map(u64::to_le_bytes)
    })
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        CodecBudget, CodecError, CodecLimits, CodecResource, LayoutLimits,
    };

    use super::{Circuit, FrontendError, FrontendLimits, FrontendQuantity};

    fn limits() -> FrontendLimits {
        FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 8,
                max_rows: 16,
                max_input_wires: 512,
                max_public_bits: 512,
                max_private_bits: 512,
                max_table_elements: 8192,
                max_table_bytes: 131_072,
            },
            max_raw_entries: 1024,
            max_nonzeros: 1024,
            max_circuit_bytes: 8192,
            max_batch_identity_bytes: 128,
            max_live_bytes: 131_072,
            max_work_units: 1_000_000,
        }
    }

    fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 1_000_000,
            allocation: 1_000_000,
            work: 1_000_000,
        })
    }

    fn and_bytes() -> Vec<u8> {
        [
            1_u32, 1, 0, 0, 0, 3, 0, 1, 0, 1, 0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 1,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
    }

    #[test]
    fn canonical_roundtrip_matches_independent_keccak()
    -> Result<(), FrontendError> {
        let input = and_bytes();
        assert_eq!(input.len(), 84);
        let circuit = Circuit::decode(&input, &limits(), &mut budget())?;
        let expected = [
            0xb1, 0x55, 0x06, 0x19, 0xc0, 0xc7, 0xfb, 0xbd, 0x76, 0x57, 0x5a,
            0x62, 0x38, 0x00, 0xda, 0x35, 0xe6, 0x63, 0xd8, 0xdf, 0xbc, 0xdc,
            0x1b, 0x4a, 0x2d, 0x51, 0x11, 0x7f, 0xa0, 0xc1, 0xd9, 0xe2,
        ];
        assert_eq!(circuit.digest().as_bytes(), &expected);
        let mut output = vec![0; circuit.encoded_len(&limits())?];
        circuit.encode_into(&mut output, &limits(), &mut budget())?;
        assert_eq!(input, output);
        Ok(())
    }

    #[test]
    fn empty_rows_have_canonical_bytes_and_identity()
    -> Result<(), FrontendError> {
        let bytes: Vec<_> = [1_u32, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let circuit = Circuit::decode(&bytes, &limits(), &mut budget())?;
        let expected = [
            0x4d, 0xcd, 0x9b, 0xd1, 0xd4, 0x74, 0x76, 0xab, 0x97, 0x79, 0xf4,
            0x52, 0x01, 0x94, 0x5b, 0x72, 0x1d, 0xbe, 0xa9, 0xc1, 0x86, 0xeb,
            0xab, 0x20, 0x5d, 0xf4, 0xf3, 0xd6, 0xe3, 0x1d, 0xfc, 0x08,
        ];
        assert_eq!(circuit.nonzeros(), 0);
        assert_eq!(circuit.digest().as_bytes(), &expected);
        let mut output = [0; 60];
        circuit.encode_into(&mut output, &limits(), &mut budget())?;
        assert_eq!(output.as_slice(), bytes);
        Ok(())
    }

    #[test]
    fn decoded_storage_obeys_exact_and_tighter_limits()
    -> Result<(), FrontendError> {
        let bytes = and_bytes();
        let circuit = Circuit::decode(&bytes, &limits(), &mut budget())?;
        let mut limits = limits();
        limits.max_live_bytes = circuit.storage_bytes()? + bytes.len();
        Circuit::decode(&bytes, &limits, &mut budget())?;
        limits.max_live_bytes -= 1;
        assert!(matches!(
            Circuit::decode(&bytes, &limits, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        limits.max_live_bytes = 131_072;
        limits.max_raw_entries = 2;
        assert!(matches!(
            Circuit::decode(&bytes, &limits, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::RawEntries,
                actual: 3,
                limit: 2
            })
        ));
        Ok(())
    }

    #[test]
    fn rejects_unknown_wire_identifiers() -> Result<(), FrontendError> {
        Circuit::decode(&and_bytes(), &limits(), &mut budget())?;
        for (offset, quantity) in [
            (0, FrontendQuantity::Version),
            (76, FrontendQuantity::LayoutId),
            (80, FrontendQuantity::BasisId),
        ] {
            let mut bytes = and_bytes();
            bytes[offset] = 2;
            assert!(
                matches!(Circuit::decode(&bytes, &limits(), &mut budget()),
                Err(FrontendError::Identifier { quantity: actual, expected: 1, actual: 2 }) if actual == quantity)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_duplicates_and_unsorted_indices() -> Result<(), FrontendError> {
        Circuit::decode(&and_bytes(), &limits(), &mut budget())?;
        for (wire_column, column) in [(0_u64, 0_usize), (1, 1)] {
            let mut bytes = and_bytes();
            bytes[28..36].copy_from_slice(&2_u64.to_le_bytes());
            bytes.splice(44..44, wire_column.to_le_bytes());
            assert!(
                matches!(Circuit::decode(&bytes, &limits(), &mut budget()),
                Err(FrontendError::NonCanonical { previous: 1, column: actual, .. }) if actual == column)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_out_of_range_original_column() -> Result<(), FrontendError> {
        Circuit::decode(&and_bytes(), &limits(), &mut budget())?;
        let mut bytes = and_bytes();
        bytes[36..44].copy_from_slice(&4_u64.to_le_bytes());
        assert!(matches!(
            Circuit::decode(&bytes, &limits(), &mut budget()),
            Err(FrontendError::InputIndex {
                row: 0,
                column: 4,
                bound: 4,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn rejects_every_truncated_prefix_and_trailing_data()
    -> Result<(), FrontendError> {
        Circuit::decode(&and_bytes(), &limits(), &mut budget())?;
        let bytes = and_bytes();
        for length in 0..bytes.len() {
            assert!(matches!(
                Circuit::decode(&bytes[..length], &limits(), &mut budget()),
                Err(FrontendError::Budget(CodecError::Truncated { .. }))
            ));
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(matches!(
            Circuit::decode(&trailing, &limits(), &mut budget()),
            Err(FrontendError::Budget(CodecError::TrailingBytes {
                remaining: 1
            }))
        ));
        Ok(())
    }

    #[test]
    fn rejects_large_advertised_counts_without_allocation()
    -> Result<(), FrontendError> {
        Circuit::decode(&and_bytes(), &limits(), &mut budget())?;
        let mut bytes = and_bytes();
        bytes[28..36].copy_from_slice(&u64::MAX.to_le_bytes());
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 1024,
            allocation: 0,
            work: 100_000,
        });
        assert!(matches!(
            Circuit::decode(&bytes, &limits(), &mut budget),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::Nonzeros,
                ..
            } | FrontendError::Budget(CodecError::CountOverflow { .. }))
        ));
        Ok(())
    }

    #[test]
    fn allocation_failure_latches_shared_budget() -> Result<(), FrontendError> {
        Circuit::decode(&and_bytes(), &limits(), &mut budget())?;
        let bytes = and_bytes();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 1024,
            allocation: 0,
            work: 100_000,
        });
        assert!(matches!(
            Circuit::decode(&bytes, &limits(), &mut budget),
            Err(FrontendError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                ..
            }))
        ));
        assert!(matches!(
            Circuit::decode(&bytes, &limits(), &mut budget),
            Err(FrontendError::Budget(CodecError::Failed))
        ));
        Ok(())
    }

    #[test]
    fn tightened_byte_and_work_limits_reject() -> Result<(), FrontendError> {
        Circuit::decode(&and_bytes(), &limits(), &mut budget())?;
        let bytes = and_bytes();
        let mut limits = limits();
        limits.max_circuit_bytes = 83;
        assert!(matches!(
            Circuit::decode(&bytes, &limits, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::CircuitBytes,
                actual: 84,
                limit: 83
            })
        ));
        limits.max_circuit_bytes = 84;
        limits.max_work_units = 1;
        assert!(matches!(
            Circuit::decode(&bytes, &limits, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn encoding_rechecks_output_and_live_memory() -> Result<(), FrontendError> {
        let bytes = and_bytes();
        let circuit = Circuit::decode(&bytes, &limits(), &mut budget())?;
        assert!(matches!(
            circuit.encode_into(&mut [0; 83], &limits(), &mut budget()),
            Err(FrontendError::Count {
                quantity: FrontendQuantity::CircuitBytes,
                expected: 84,
                actual: 83
            })
        ));
        let mut limits = limits();
        limits.max_live_bytes = circuit.storage_bytes()? + 83;
        assert!(matches!(
            circuit.encode_into(&mut [0; 84], &limits, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn both_decode_passes_charge_the_same_byte_budget()
    -> Result<(), FrontendError> {
        let bytes = and_bytes();
        let mut exact = CodecBudget::new(CodecLimits {
            bytes: 168,
            allocation: 1_000_000,
            work: 1_000_000,
        });
        let circuit = Circuit::decode(&bytes, &limits(), &mut exact)?;
        assert_eq!(circuit.nonzeros(), 3);
        assert!(matches!(
            exact.charge(CodecResource::Bytes, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Bytes,
                requested: 1,
                remaining: 0,
            })
        ));
        let mut short = CodecBudget::new(CodecLimits {
            bytes: 167,
            allocation: 1_000_000,
            work: 1_000_000,
        });
        assert!(matches!(
            Circuit::decode(&bytes, &limits(), &mut short),
            Err(FrontendError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Bytes,
                requested: 4,
                remaining: 3,
            }))
        ));
        assert!(matches!(
            short.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        Ok(())
    }
}
