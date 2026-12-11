use b_spartan_core::{CodecBudget, OriginalDimensions, PackedShape};

#[cfg(feature = "prover")]
use b_spartan_core::CapacityRequest;

use super::resources::{bound, checked, count, work};
use super::{Circuit, FrontendError, FrontendLimits, FrontendQuantity};

#[cfg(feature = "prover")]
#[derive(Clone, Copy)]
pub(crate) struct PackingMemory {
    pub other_bytes: usize,
    pub max_live_bytes: usize,
}

/// Caller-owned batch identity, separately bound from circuit identity.
#[derive(Clone, Copy)]
pub struct BatchIdentity<'a>(&'a [u8]);

impl<'a> From<&'a [u8]> for BatchIdentity<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

impl<'a> BatchIdentity<'a> {
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

/// Ordered, unpacked public bits and explicit original batch size.
#[derive(Clone, Copy)]
pub struct StatementInput<'a> {
    pub batch_size: usize,
    pub public_bits: &'a [u8],
    pub batch_identity: BatchIdentity<'a>,
}

/// Validated borrowed public context with allocation-free checked geometry.
pub struct Statement<'a> {
    pub(super) circuit: &'a Circuit,
    pub(super) shape: PackedShape,
    pub(super) public_bits: &'a [u8],
    pub(super) batch_identity: BatchIdentity<'a>,
}

impl<'a> Statement<'a> {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend error contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn new(
        circuit: &'a Circuit,
        input: StatementInput<'a>,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<Self, FrontendError> {
        circuit.check_limits(limits)?;
        let dimensions = circuit.dimensions();
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size: input.batch_size,
                rows: dimensions.rows,
                public_bits: dimensions.public_bits,
                private_bits: dimensions.private_bits,
            },
            &limits.layout,
        )?;
        count(
            input.public_bits.len(),
            shape.dimensions().public_bits,
            FrontendQuantity::PublicBits,
        )?;
        let statement = Self {
            circuit,
            shape,
            public_bits: input.public_bits,
            batch_identity: input.batch_identity,
        };
        statement.check_limits(limits)?;
        work(
            checked(input.public_bits.len().checked_add(1))?,
            limits,
            budget,
        )?;
        validate_public_bits(input.public_bits)?;
        Ok(statement)
    }

    #[must_use]
    pub const fn circuit(&self) -> &'a Circuit {
        self.circuit
    }

    #[must_use]
    pub const fn shape(&self) -> &PackedShape {
        &self.shape
    }

    #[must_use]
    pub const fn public_bits(&self) -> &'a [u8] {
        self.public_bits
    }

    #[must_use]
    pub const fn batch_identity(&self) -> BatchIdentity<'a> {
        self.batch_identity
    }

    pub(super) fn check_limits(
        &self,
        limits: &FrontendLimits,
    ) -> Result<(), FrontendError> {
        self.circuit.check_limits(limits)?;
        PackedShape::new(*self.shape.original(), &limits.layout)?;
        bound(
            self.batch_identity.as_bytes().len(),
            limits.max_batch_identity_bytes,
            FrontendQuantity::BatchIdentityBytes,
        )?;
        bound(
            self.live_bytes(0)?,
            limits.max_live_bytes,
            FrontendQuantity::LiveBytes,
        )
    }

    pub(super) fn live_bytes(
        &self,
        extra: usize,
    ) -> Result<usize, FrontendError> {
        checked(
            self.circuit
                .storage_bytes()?
                .checked_add(self.public_bits.len())
                .and_then(|bytes| {
                    bytes.checked_add(self.batch_identity.as_bytes().len())
                })
                .and_then(|bytes| bytes.checked_add(extra)),
        )
    }
}

fn validate_public_bits(bits: &[u8]) -> Result<(), FrontendError> {
    for (index, &value) in bits.iter().enumerate() {
        if value > 1 {
            return Err(FrontendError::NonBit {
                quantity: FrontendQuantity::PublicBits,
                index,
                value,
            });
        }
    }
    Ok(())
}

/// Per-instance LSB-first private bytes tied to one validated statement.
#[cfg_attr(
    not(feature = "prover"),
    doc = "```compile_fail\nuse b_spartan::r1cs::WitnessBatch;\nlet _method = WitnessBatch::pack_private_table;\n```"
)]
#[cfg_attr(
    feature = "prover",
    doc = "```\nuse b_spartan::r1cs::WitnessBatch;\nlet _method = WitnessBatch::pack_private_table;\n```"
)]
pub struct WitnessBatch<'a> {
    pub(super) statement: &'a Statement<'a>,
    pub(super) packed: &'a [u8],
}

impl<'a> WitnessBatch<'a> {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend error contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn new(
        statement: &'a Statement<'a>,
        packed: &'a [u8],
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<Self, FrontendError> {
        statement.check_limits(limits)?;
        let original = statement.shape.original();
        let stride = original.private_bits.div_ceil(8);
        count(
            packed.len(),
            checked(original.batch_size.checked_mul(stride))?,
            FrontendQuantity::PrivateBytes,
        )?;
        bound(
            statement.live_bytes(packed.len())?,
            limits.max_live_bytes,
            FrontendQuantity::LiveBytes,
        )?;
        work(
            checked(original.batch_size.checked_add(packed.len()))?,
            limits,
            budget,
        )?;
        validate_private_tails(packed, stride, original.private_bits % 8)?;
        Ok(Self { statement, packed })
    }

    #[must_use]
    pub const fn statement(&self) -> &'a Statement<'a> {
        self.statement
    }

    #[must_use]
    pub const fn packed(&self) -> &'a [u8] {
        self.packed
    }

    pub(super) fn check_limits(
        &self,
        statement: &Statement<'_>,
        limits: &FrontendLimits,
    ) -> Result<(), FrontendError> {
        if !std::ptr::eq(self.statement, statement) {
            return Err(FrontendError::WitnessMismatch);
        }
        statement.check_limits(limits)?;
        bound(
            statement.live_bytes(self.packed.len())?,
            limits.max_live_bytes,
            FrontendQuantity::LiveBytes,
        )
    }

    pub(super) fn bit(
        &self,
        instance: usize,
        column: usize,
    ) -> Result<u8, FrontendError> {
        let stride = self.statement.shape.original().private_bits.div_ceil(8);
        let offset = checked(
            instance
                .checked_mul(stride)
                .and_then(|offset| offset.checked_add(column / 8)),
        )?;
        let byte = self.packed.get(offset).ok_or(FrontendError::Index {
            quantity: FrontendQuantity::PrivateBytes,
            index: offset,
            bound: self.packed.len(),
        })?;
        Ok((byte >> (column % 8)) & 1)
    }

    #[cfg(feature = "prover")]
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend error contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn pack_private_table(
        &self,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<Vec<u8>, FrontendError> {
        let mut output = Vec::new();
        self.pack_private_table_into(&mut output, limits, budget)?;
        Ok(output)
    }

    #[cfg(feature = "prover")]
    #[tracing::instrument(skip_all)]
    pub(crate) fn pack_private_table_into(
        &self,
        output: &mut Vec<u8>,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), FrontendError> {
        self.pack_private_table_with_memory(
            output,
            PackingMemory {
                other_bytes: 0,
                max_live_bytes: limits.max_live_bytes,
            },
            limits,
            budget,
        )
    }

    #[cfg(feature = "prover")]
    #[tracing::instrument(skip_all)]
    pub(crate) fn pack_private_table_with_memory(
        &self,
        output: &mut Vec<u8>,
        memory: PackingMemory,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), FrontendError> {
        let result = self.fill_private_table(output, memory, limits, budget);
        if result.is_err() {
            output.clear();
        }
        result
    }

    #[cfg(feature = "prover")]
    fn fill_private_table(
        &self,
        output: &mut Vec<u8>,
        memory: PackingMemory,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), FrontendError> {
        self.check_limits(self.statement, limits)?;
        let dimensions = self.statement.shape.dimensions();
        let bytes = dimensions.witness_bits / 8;
        let reservation = CapacityRequest::new(output, bytes);
        self.check_packing_capacity(
            checked(
                reservation
                    .retained_elements()
                    .checked_add(reservation.replacement_elements()),
            )?,
            memory,
            limits,
        )?;
        let loops =
            checked(bytes.checked_add(self.packed.len()).and_then(|value| {
                value.checked_add(self.statement.shape.original().batch_size)
            }))?;
        bound(
            checked(loops.checked_add(reservation.reservation_work()))?,
            limits.max_work_units,
            FrontendQuantity::WorkUnits,
        )?;
        work(loops, limits, budget)?;
        u64::try_from(bytes).map_err(|_| FrontendError::Overflow)?;
        let output = reservation.reserve(budget, bytes)?;
        self.check_packing_capacity(output.capacity(), memory, limits)?;
        output.clear();
        output.resize(bytes, 0);
        self.copy_private_rows(output)
    }

    #[cfg(feature = "prover")]
    fn check_packing_capacity(
        &self,
        capacity: usize,
        memory: PackingMemory,
        limits: &FrontendLimits,
    ) -> Result<(), FrontendError> {
        let extra = checked(
            self.packed
                .len()
                .checked_add(capacity)
                .and_then(|bytes| bytes.checked_add(memory.other_bytes)),
        )?;
        bound(
            self.statement.live_bytes(extra)?,
            limits.max_live_bytes.min(memory.max_live_bytes),
            FrontendQuantity::LiveBytes,
        )
    }

    #[cfg(feature = "prover")]
    fn copy_private_rows(
        &self,
        output: &mut [u8],
    ) -> Result<(), FrontendError> {
        let original = self.statement.shape.original();
        let stride = original.private_bits.div_ceil(8);
        if stride == 0 {
            return Ok(());
        }
        let padded_stride = self.statement.shape.dimensions().half_width / 8;
        for (instance, row) in self.packed.chunks_exact(stride).enumerate() {
            let start = checked(instance.checked_mul(padded_stride))?;
            let end = checked(start.checked_add(stride))?;
            output[start..end].copy_from_slice(row);
        }
        Ok(())
    }
}

fn validate_private_tails(
    packed: &[u8],
    stride: usize,
    tail_bits: usize,
) -> Result<(), FrontendError> {
    if tail_bits == 0 {
        return Ok(());
    }
    for (instance, row) in packed.chunks_exact(stride).enumerate() {
        let value = row[stride - 1];
        if value >> tail_bits != 0 {
            return Err(FrontendError::TailBits { instance, value });
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use b_spartan_core::{
        CodecError, CodecLimits, CodecResource, LayoutError, LayoutLimits,
    };

    use super::*;
    use crate::r1cs::{CircuitDimensions, CircuitInput, SparseEntry};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    pub(in crate::r1cs) fn limits() -> FrontendLimits {
        FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 16,
                max_rows: 16,
                max_input_wires: 1024,
                max_public_bits: 16384,
                max_private_bits: 16384,
                max_table_elements: 1 << 18,
                max_table_bytes: 1 << 22,
            },
            max_raw_entries: 1024,
            max_nonzeros: 1024,
            max_circuit_bytes: 16384,
            max_batch_identity_bytes: 64,
            max_live_bytes: 1 << 20,
            max_work_units: 1 << 22,
        }
    }

    pub(in crate::r1cs) fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 1 << 26,
            allocation: 1 << 26,
            work: 1 << 26,
        })
    }

    pub(in crate::r1cs) fn empty_circuit(
        public_bits: usize,
        private_bits: usize,
    ) -> Result<Circuit, FrontendError> {
        let empty: &[SparseEntry] = &[];
        let rows: &[&[SparseEntry]] = &[empty];
        Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 1,
                    public_bits,
                    private_bits,
                },
                matrices: [rows; 3],
            },
            &limits(),
            &mut budget(),
        )
    }

    pub(in crate::r1cs) fn input(
        public_bits: &[u8],
        batch_size: usize,
    ) -> StatementInput<'_> {
        StatementInput {
            batch_size,
            public_bits,
            batch_identity: BatchIdentity::from(b"batch".as_slice()),
        }
    }

    #[test]
    fn statement_and_witness_borrow_ordered_inputs() -> TestResult {
        let circuit = empty_circuit(2, 3)?;
        let bits = [1, 0, 0, 1, 1, 1];
        let statement = Statement::new(
            &circuit,
            input(&bits, 3),
            &limits(),
            &mut budget(),
        )?;
        let packed = [1, 2, 5];
        let witness =
            WitnessBatch::new(&statement, &packed, &limits(), &mut budget())?;
        assert!(std::ptr::eq(statement.circuit(), &raw const circuit));
        assert!(std::ptr::eq(witness.statement(), &raw const statement));
        assert_eq!(statement.public_bits(), &bits);
        assert_eq!(statement.batch_identity().as_bytes(), b"batch");
        assert_eq!(statement.shape().dimensions().batch_size, 4);
        assert_eq!(witness.packed(), &packed);
        assert_eq!(witness.bit(2, 0)?, 1);
        assert_eq!(witness.bit(2, 1)?, 0);
        assert_eq!(witness.bit(2, 2)?, 1);
        Ok(())
    }

    #[test]
    fn explicit_empty_batch_and_wrong_public_lengths_reject() -> TestResult {
        let circuit = empty_circuit(1, 0)?;
        assert!(matches!(
            Statement::new(&circuit, input(&[], 0), &limits(), &mut budget()),
            Err(FrontendError::Layout(LayoutError::Empty { .. }))
        ));
        for bits in [b"".as_slice(), &[0, 1]] {
            assert!(matches!(
                Statement::new(
                    &circuit,
                    input(bits, 1),
                    &limits(),
                    &mut budget()
                ),
                Err(FrontendError::Count {
                    quantity: FrontendQuantity::PublicBits,
                    ..
                })
            ));
        }
        Ok(())
    }

    #[test]
    fn public_nonbits_and_identity_caps_reject() -> TestResult {
        let circuit = empty_circuit(1, 0)?;
        assert!(matches!(
            Statement::new(&circuit, input(&[2], 1), &limits(), &mut budget()),
            Err(FrontendError::NonBit {
                quantity: FrontendQuantity::PublicBits,
                index: 0,
                value: 2,
            })
        ));
        let limited = FrontendLimits {
            max_batch_identity_bytes: 4,
            ..limits()
        };
        assert!(matches!(
            Statement::new(&circuit, input(&[1], 1), &limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::BatchIdentityBytes,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn statement_work_and_live_caps_precede_input_scan() -> TestResult {
        let circuit = empty_circuit(1, 0)?;
        let limited = FrontendLimits {
            max_work_units: 1,
            ..limits()
        };
        assert!(matches!(
            Statement::new(&circuit, input(&[2], 1), &limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                ..
            })
        ));
        let limited = FrontendLimits {
            max_live_bytes: circuit.storage_bytes()? + 5,
            ..limits()
        };
        assert!(matches!(
            Statement::new(&circuit, input(&[1], 1), &limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn public_validation_uses_the_shared_failed_budget() -> TestResult {
        let circuit = empty_circuit(1, 0)?;
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 1,
        });
        assert!(matches!(
            Statement::new(&circuit, input(&[1], 1), &limits(), &mut shared),
            Err(FrontendError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                ..
            }))
        ));
        assert!(matches!(
            shared.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        Ok(())
    }

    #[test]
    fn private_lengths_and_per_instance_tail_bits_reject() -> TestResult {
        let circuit = empty_circuit(0, 9)?;
        let statement =
            Statement::new(&circuit, input(&[], 2), &limits(), &mut budget())?;
        assert!(matches!(
            WitnessBatch::new(&statement, &[1, 0, 1], &limits(), &mut budget()),
            Err(FrontendError::Count {
                quantity: FrontendQuantity::PrivateBytes,
                expected: 4,
                actual: 3
            })
        ));
        assert!(matches!(
            WitnessBatch::new(
                &statement,
                &[1, 0, 1, 2],
                &limits(),
                &mut budget()
            ),
            Err(FrontendError::TailBits {
                instance: 1,
                value: 2
            })
        ));
        WitnessBatch::new(
            &statement,
            &[255, 1, 255, 1],
            &limits(),
            &mut budget(),
        )?;
        Ok(())
    }

    #[test]
    fn zero_private_and_whole_byte_rows_are_canonical() -> TestResult {
        for (width, bytes) in [(0, b"".as_slice()), (8, &[255, 128])] {
            let circuit = empty_circuit(0, width)?;
            let statement = Statement::new(
                &circuit,
                input(&[], 2),
                &limits(),
                &mut budget(),
            )?;
            let witness =
                WitnessBatch::new(&statement, bytes, &limits(), &mut budget())?;
            assert_eq!(witness.packed(), bytes);
        }
        Ok(())
    }

    #[test]
    fn witness_limits_include_its_borrowed_bytes() -> TestResult {
        let circuit = empty_circuit(0, 8)?;
        let statement =
            Statement::new(&circuit, input(&[], 2), &limits(), &mut budget())?;
        let limited = FrontendLimits {
            max_live_bytes: statement.live_bytes(1)?,
            ..limits()
        };
        assert!(matches!(
            WitnessBatch::new(&statement, &[0, 0], &limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        let limited = FrontendLimits {
            max_work_units: 3,
            ..limits()
        };
        assert!(matches!(
            WitnessBatch::new(&statement, &[0, 0], &limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                ..
            })
        ));
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_initializes_unused_columns_and_padded_instances() -> TestResult {
        let circuit = empty_circuit(0, 9)?;
        let statement =
            Statement::new(&circuit, input(&[], 3), &limits(), &mut budget())?;
        let witness = WitnessBatch::new(
            &statement,
            &[129, 1, 0, 1, 255, 0],
            &limits(),
            &mut budget(),
        )?;
        let packed = witness.pack_private_table(&limits(), &mut budget())?;
        let mut expected = [0; 64];
        expected[..2].copy_from_slice(&[129, 1]);
        expected[16..18].copy_from_slice(&[0, 1]);
        expected[32..34].copy_from_slice(&[255, 0]);
        assert_eq!(packed, expected);
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_rechecks_work_and_live_caps_before_allocation() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        assert_eq!(
            witness.pack_private_table(&limits(), &mut budget())?,
            [0; 16]
        );
        let limited = FrontendLimits {
            max_live_bytes: statement.live_bytes(15)?,
            ..limits()
        };
        assert!(matches!(
            witness.pack_private_table(&limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        let limited = FrontendLimits {
            max_work_units: 31,
            ..limits()
        };
        assert!(matches!(
            witness.pack_private_table(&limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                ..
            })
        ));
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_request_growth_matches_independent_padded_bytes() -> TestResult {
        let circuit = empty_circuit(0, 9)?;
        let statement =
            Statement::new(&circuit, input(&[], 3), &limits(), &mut budget())?;
        let witness = WitnessBatch::new(
            &statement,
            &[129, 1, 0, 1, 255, 0],
            &limits(),
            &mut budget(),
        )?;
        let mut output = vec![255; 4];
        assert!(output.capacity() < 64);
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 1 << 20,
            work: 137,
        });
        let limited = FrontendLimits {
            max_work_units: 137,
            ..limits()
        };
        witness.pack_private_table_into(&mut output, &limited, &mut shared)?;
        let mut expected = [0; 64];
        expected[..2].copy_from_slice(&[129, 1]);
        expected[16..18].copy_from_slice(&[0, 1]);
        expected[32..34].copy_from_slice(&[255, 0]);
        assert_eq!(output, expected);
        assert!(output.capacity() >= 64);
        assert_eq!(
            witness.pack_private_table(&limited, &mut budget())?,
            expected
        );
        assert!(matches!(
            shared.charge(CodecResource::Work, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0,
            })
        ));
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_live_refusal_precedes_work_and_failed_budget() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let mut output = vec![255; 64];
        let capacity = output.capacity();
        let limited = FrontendLimits {
            max_live_bytes: statement.live_bytes(16)?,
            max_work_units: 0,
            ..limits()
        };
        let actual = statement.live_bytes(capacity)?;
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        assert!(matches!(
            witness.pack_private_table_into(&mut output, &limited, &mut shared),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes, actual: reported, ..
            }) if reported == actual
        ));
        assert!(output.is_empty());
        assert_eq!(output.capacity(), capacity);
        shared.charge(CodecResource::Work, 0)?;
        assert!(matches!(
            shared.charge(CodecResource::Work, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0,
            })
        ));
        assert!(matches!(
            witness.pack_private_table_into(&mut output, &limited, &mut shared),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes, actual: reported, ..
            }) if reported == actual
        ));
        assert!(matches!(
            witness.pack_private_table_into(
                &mut output,
                &limits(),
                &mut shared
            ),
            Err(FrontendError::Budget(CodecError::Failed))
        ));
        witness.pack_private_table_into(
            &mut output,
            &limits(),
            &mut budget(),
        )?;
        assert_eq!(output, [0; 16]);
        assert_eq!(output.capacity(), capacity);
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_work_refusal_preserves_unspent_budget() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let mut output = vec![255; 16];
        let capacity = output.capacity();
        let limited = FrontendLimits {
            max_work_units: 16,
            ..limits()
        };
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 17,
        });
        assert!(matches!(
            witness.pack_private_table_into(&mut output, &limited, &mut shared),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                actual: 17,
                limit: 16,
            })
        ));
        assert!(output.is_empty());
        assert_eq!(output.capacity(), capacity);
        shared.charge(CodecResource::Work, 17)?;
        witness.pack_private_table_into(
            &mut output,
            &limits(),
            &mut budget(),
        )?;
        assert_eq!(output, [0; 16]);
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_reuses_capacity_and_reinitializes_changed_rows() -> TestResult {
        let circuit = empty_circuit(0, 9)?;
        let statement =
            Statement::new(&circuit, input(&[], 3), &limits(), &mut budget())?;
        let mut output = vec![255; 64];
        let capacity = output.capacity();
        for packed in [[129, 1, 0, 1, 255, 0], [0, 0, 128, 0, 1, 1]] {
            let witness = WitnessBatch::new(
                &statement,
                &packed,
                &limits(),
                &mut budget(),
            )?;
            let mut shared = CodecBudget::new(CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 1 << 20,
            });
            witness.pack_private_table_into(
                &mut output,
                &limits(),
                &mut shared,
            )?;
            let mut expected = [0; 64];
            expected[..2].copy_from_slice(&packed[..2]);
            expected[16..18].copy_from_slice(&packed[2..4]);
            expected[32..34].copy_from_slice(&packed[4..]);
            assert_eq!(output, expected);
            assert_eq!(output.capacity(), capacity);
        }
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_zero_private_input_resets_shortened_active_storage() -> TestResult
    {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let mut output = vec![255; 64];
        let capacity = output.capacity();
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 17,
        });
        let limited = FrontendLimits {
            max_work_units: 17,
            ..limits()
        };
        witness.pack_private_table_into(&mut output, &limited, &mut shared)?;
        assert_eq!(output, [0; 16]);
        assert_eq!(output.capacity(), capacity);
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_rechecks_retained_capacity_before_reuse() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let mut output = vec![255; 64];
        let capacity = output.capacity();
        let limited = FrontendLimits {
            max_live_bytes: statement.live_bytes(16)?,
            ..limits()
        };
        assert!(matches!(
            witness.pack_private_table_into(
                &mut output,
                &limited,
                &mut budget()
            ),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        assert!(output.is_empty());
        assert_eq!(output.capacity(), capacity);
        witness.pack_private_table_into(
            &mut output,
            &limits(),
            &mut budget(),
        )?;
        assert_eq!(output, [0; 16]);
        assert_eq!(output.capacity(), capacity);
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_growth_accounts_for_existing_capacity() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let mut output = vec![255; 8];
        let capacity = output.capacity();
        assert!(capacity < 16);
        let limited = FrontendLimits {
            max_live_bytes: statement.live_bytes(16)?,
            ..limits()
        };
        let actual =
            statement.live_bytes(checked(capacity.checked_add(16))?)?;
        assert!(matches!(
            witness.pack_private_table_into(
                &mut output,
                &limited,
                &mut budget()
            ),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                actual: reported,
                ..
            }) if reported == actual
        ));
        assert!(output.is_empty());
        assert_eq!(output.capacity(), capacity);
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_growth_charges_full_allocation_and_recovers() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 3), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let mut output = vec![255; 16];
        let capacity = output.capacity();
        assert!(capacity < 64);
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: checked(64_usize.checked_sub(capacity))?,
            work: 1 << 20,
        });
        assert!(matches!(
            witness.pack_private_table_into(
                &mut output,
                &limits(),
                &mut shared
            ),
            Err(FrontendError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                requested: 64,
                ..
            }))
        ));
        assert!(output.is_empty());
        assert_eq!(output.capacity(), capacity);
        assert!(matches!(
            witness.pack_private_table_into(
                &mut output,
                &limits(),
                &mut shared
            ),
            Err(FrontendError::Budget(CodecError::Failed))
        ));
        witness.pack_private_table_into(
            &mut output,
            &limits(),
            &mut budget(),
        )?;
        assert_eq!(output, [0; 64]);
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn packing_work_failure_clears_active_output_before_retry() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let mut output = vec![255; 16];
        let capacity = output.capacity();
        let limited = FrontendLimits {
            max_work_units: 16,
            ..limits()
        };
        assert!(matches!(
            witness.pack_private_table_into(
                &mut output,
                &limited,
                &mut budget()
            ),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                actual: 17,
                limit: 16,
            })
        ));
        assert!(output.is_empty());
        assert_eq!(output.capacity(), capacity);
        witness.pack_private_table_into(
            &mut output,
            &limits(),
            &mut budget(),
        )?;
        assert_eq!(output, [0; 16]);
        Ok(())
    }
}
