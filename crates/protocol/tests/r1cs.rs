use std::error::Error;

use b_spartan::r1cs::{
    Circuit, CircuitDimensions, CircuitInput, FrontendError, FrontendLimits,
    FrontendQuantity, MatrixId, SparseEntry,
};
use b_spartan_core::{
    CodecBudget, CodecError, CodecLimits, CodecResource, LayoutError,
    LayoutLimits, LayoutQuantity,
};

type TestResult = Result<(), Box<dyn Error>>;

fn limits() -> FrontendLimits {
    FrontendLimits {
        layout: LayoutLimits {
            max_batch_size: 8,
            max_rows: 8,
            max_input_wires: 1024,
            max_public_bits: 1024,
            max_private_bits: 1024,
            max_table_elements: 8192,
            max_table_bytes: 131_072,
        },
        max_raw_entries: 1024,
        max_nonzeros: 1024,
        max_circuit_bytes: 65_536,
        max_batch_identity_bytes: 32,
        max_live_bytes: 1_048_576,
        max_work_units: 1_048_576,
    }
}

fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 1_048_576,
        allocation: 1_048_576,
        work: 1_048_576,
    })
}

fn entry(column: usize, coefficient: u8) -> SparseEntry {
    SparseEntry {
        column,
        coefficient,
    }
}

fn construct(
    row: &[SparseEntry],
    limits: &FrontendLimits,
    budget: &mut CodecBudget,
) -> Result<Circuit, FrontendError> {
    Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 1,
                private_bits: 2,
            },
            matrices: [&[row], &[&[]], &[&[]]],
        },
        limits,
        budget,
    )
}

#[test]
fn constructors_normalize_parity_in_canonical_rows() -> TestResult {
    let input = [
        entry(3, 1),
        entry(1, 1),
        entry(3, 1),
        entry(2, 0),
        entry(1, 1),
        entry(1, 1),
        entry(0, 1),
    ];
    let circuit = construct(&input, &limits(), &mut budget())?;
    let canonical =
        construct(&[entry(0, 1), entry(1, 1)], &limits(), &mut budget())?;
    assert_eq!(circuit.row(MatrixId::A, 0)?, &[0, 1]);
    assert_eq!(circuit.row(MatrixId::B, 0)?, &[]);
    assert_eq!(circuit.row(MatrixId::C, 0)?, &[]);
    assert_eq!(circuit.digest(), canonical.digest());
    assert_eq!(circuit.nonzeros(), 2);
    assert!(circuit.storage_bytes()? > canonical.storage_bytes()?);
    Ok(())
}

#[test]
fn nonbit_coefficients_and_invalid_columns_reject() -> TestResult {
    construct(&[entry(0, 1)], &limits(), &mut budget())?;
    assert!(matches!(
        construct(&[entry(0, 2)], &limits(), &mut budget()),
        Err(FrontendError::NonBit {
            quantity: FrontendQuantity::RawEntries,
            index: 0,
            value: 2
        })
    ));
    for coefficient in [0, 1] {
        assert!(matches!(
            construct(&[entry(4, coefficient)], &limits(), &mut budget()),
            Err(FrontendError::InputIndex {
                matrix: MatrixId::A,
                row: 0,
                column: 4,
                bound: 4
            })
        ));
    }
    Ok(())
}

#[test]
fn raw_and_canonical_nonzero_caps_are_distinct() -> TestResult {
    let entries = [entry(0, 1), entry(0, 1)];
    let mut caps = limits();
    caps.max_nonzeros = 0;
    let circuit = construct(&entries, &caps, &mut budget())?;
    assert_eq!(circuit.nonzeros(), 0);
    caps.max_raw_entries = 1;
    assert!(matches!(
        construct(&entries, &caps, &mut budget()),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::RawEntries,
            actual: 2,
            limit: 1
        })
    ));
    caps.max_raw_entries = 2;
    assert!(matches!(
        construct(&[entry(0, 1)], &caps, &mut budget()),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::Nonzeros,
            actual: 1,
            limit: 0
        })
    ));
    Ok(())
}

#[test]
fn malformed_dimensions_and_row_counts_reject() -> TestResult {
    construct(&[], &limits(), &mut budget())?;
    let input = CircuitInput {
        dimensions: CircuitDimensions {
            rows: 0,
            public_bits: 0,
            private_bits: 0,
        },
        matrices: [&[], &[], &[]],
    };
    assert!(matches!(
        Circuit::new(input, &limits(), &mut budget()),
        Err(FrontendError::Layout(LayoutError::Empty {
            quantity: LayoutQuantity::Rows
        }))
    ));
    let input = CircuitInput {
        dimensions: CircuitDimensions {
            rows: 1,
            public_bits: 0,
            private_bits: 0,
        },
        matrices: [&[], &[&[]], &[&[]]],
    };
    assert!(matches!(
        Circuit::new(input, &limits(), &mut budget()),
        Err(FrontendError::Count {
            quantity: FrontendQuantity::Rows,
            expected: 1,
            actual: 0
        })
    ));
    let input = CircuitInput {
        dimensions: CircuitDimensions {
            rows: 1,
            public_bits: usize::MAX,
            private_bits: 0,
        },
        matrices: [&[&[]], &[&[]], &[&[]]],
    };
    assert!(matches!(
        Circuit::new(input, &limits(), &mut budget()),
        Err(FrontendError::Layout(LayoutError::Overflow {
            quantity: LayoutQuantity::InputWires
        }))
    ));
    Ok(())
}

#[test]
fn invalid_row_access_is_structured() -> TestResult {
    let circuit = construct(&[], &limits(), &mut budget())?;
    assert!(matches!(
        circuit.row(MatrixId::C, 1),
        Err(FrontendError::Index {
            quantity: FrontendQuantity::Row,
            index: 1,
            bound: 1
        })
    ));
    Ok(())
}

#[test]
fn constructor_checks_live_and_total_work_limits() -> TestResult {
    construct(&[], &limits(), &mut budget())?;
    let mut caps = limits();
    caps.max_live_bytes = 1;
    assert!(matches!(
        construct(&[], &caps, &mut budget()),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::LiveBytes,
            ..
        })
    ));
    caps = limits();
    caps.max_work_units = 3;
    assert!(matches!(
        construct(&[], &caps, &mut budget()),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::WorkUnits,
            ..
        })
    ));
    caps.max_work_units = 2;
    assert!(matches!(
        construct(&[], &caps, &mut budget()),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::WorkUnits,
            actual: 3,
            limit: 2
        })
    ));
    Ok(())
}

#[test]
fn failed_allocations_latch_the_shared_budget() -> TestResult {
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 1024,
        allocation: 0,
        work: 1_048_576,
    });
    assert!(matches!(
        construct(&[], &limits(), &mut shared),
        Err(FrontendError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        construct(&[], &limits(), &mut shared),
        Err(FrontendError::Budget(CodecError::Failed))
    ));
    let circuit = construct(&[], &limits(), &mut budget())?;
    assert_eq!(circuit.nonzeros(), 0);
    Ok(())
}

#[test]
fn current_limits_apply_to_existing_circuits() -> TestResult {
    let circuit = construct(&[entry(1, 1)], &limits(), &mut budget())?;
    let mut caps = limits();
    caps.max_nonzeros = 0;
    assert!(matches!(
        circuit.encoded_len(&caps),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::Nonzeros,
            ..
        })
    ));
    caps = limits();
    caps.max_circuit_bytes = 1;
    assert!(matches!(
        circuit.encoded_len(&caps),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::CircuitBytes,
            ..
        })
    ));
    caps = limits();
    caps.max_live_bytes = circuit.storage_bytes()? - 1;
    assert!(matches!(
        circuit.encoded_len(&caps),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::LiveBytes,
            ..
        })
    ));
    Ok(())
}

#[test]
fn constructor_work_cap_covers_the_complete_operation() -> TestResult {
    let entries = [entry(1, 1)];
    let mut caps = limits();
    caps.max_work_units = 3628;
    let mut exact = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 1_048_576,
        work: 3628,
    });
    let circuit = construct(&entries, &caps, &mut exact)?;
    assert_eq!(circuit.row(MatrixId::A, 0)?, &[1]);
    assert!(matches!(
        exact.charge(CodecResource::Work, 1),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 1,
            remaining: 0,
        })
    ));
    caps.max_work_units = 3627;
    assert!(matches!(
        construct(&entries, &caps, &mut budget()),
        Err(FrontendError::Limit {
            quantity: FrontendQuantity::WorkUnits,
            actual: 3628,
            limit: 3627,
        })
    ));
    Ok(())
}
