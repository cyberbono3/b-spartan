use b_spartan_core::{CodecBudget, CodecLimits, LayoutLimits};
use p3_field::Field;

use crate::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendLimits,
    SparseEntry, StatementInput,
};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn limits() -> FrontendLimits {
    FrontendLimits {
        layout: LayoutLimits {
            max_batch_size: 8,
            max_rows: 8,
            max_input_wires: 512,
            max_public_bits: 64,
            max_private_bits: 64,
            max_table_elements: 4096,
            max_table_bytes: 65_536,
        },
        max_raw_entries: 64,
        max_nonzeros: 64,
        max_circuit_bytes: 4096,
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

fn circuit() -> Result<Circuit, Box<dyn std::error::Error>> {
    let constant = [SparseEntry {
        column: 0,
        coefficient: 1,
    }];
    let public = [SparseEntry {
        column: 1,
        coefficient: 1,
    }];
    let private = [SparseEntry {
        column: 2,
        coefficient: 1,
    }];
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 3,
                public_bits: 1,
                private_bits: 1,
            },
            matrices: [
                &[&private, &constant, &private],
                &[&constant, &public, &private],
                &[&public, &private, &private],
            ],
        },
        &limits(),
        &mut budget(),
    )?)
}

fn weight(point: &[F], vertex: usize) -> F {
    point
        .iter()
        .rev()
        .fold((F::ONE, vertex), |(value, bits), &coordinate| {
            let factor = if bits & 1 == 0 {
                F::ONE - coordinate
            } else {
                coordinate
            };
            (value * factor, bits >> 1)
        })
        .0
}

#[test]
fn direct_public_values_match_literal_sparse_matrix_functionals() -> TestResult
{
    let circuit = circuit()?;
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 3,
            public_bits: &[1, 0, 1],
            batch_identity: BatchIdentity::from(b"literal".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let batch = [F::interpolation_node(3), F::interpolation_node(7)];
    let rows = [F::interpolation_node(5), F::interpolation_node(11)];
    let wire = [F::interpolation_node(9); 8];
    let rho = F::interpolation_node(13);
    let (matrix_value, public_value) = public_values(
        &statement,
        EvaluationPoint {
            batch: &batch,
            rows: &rows,
            wire: &wire,
        },
        rho,
    )?;
    let [e0, e1, e2] = [weight(&rows, 0), weight(&rows, 1), weight(&rows, 2)];
    let [constant, public, private] =
        [weight(&wire, 0), weight(&wire, 1), weight(&wire, 128)];
    let a = (e0 + e2) * private + e1 * constant;
    let b = e0 * constant + e1 * public + e2 * private;
    let c = e0 * public + (e1 + e2) * private;
    assert_eq!(matrix_value, a + rho * b + rho.square() * c);
    let active = weight(&batch, 0) + weight(&batch, 1) + weight(&batch, 2);
    let ones = weight(&batch, 0) + weight(&batch, 2);
    assert_eq!(
        public_value,
        active * weight(&wire[1..], 0) + ones * weight(&wire[1..], 1)
    );
    Ok(())
}

#[cfg(feature = "prover")]
#[test]
fn padded_products_and_inner_contractions_match_literal_tables() -> TestResult {
    let circuit = circuit()?;
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 3,
            public_bits: &[1, 0, 1],
            batch_identity: BatchIdentity::from(b"products".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let witness =
        WitnessBatch::new(&statement, &[1, 0, 1], &limits(), &mut budget())?;
    let products = MatrixProducts::new(&statement, &witness)?;
    let a = [1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0]
        .map(|bit| F::from_bool(bit != 0));
    let b = [1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0]
        .map(|bit| F::from_bool(bit != 0));
    let c = [1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0]
        .map(|bit| F::from_bool(bit != 0));
    assert_eq!(products.a, a);
    assert_eq!(products.b, b);
    assert_eq!(products.c, c);
    let batch = [F::interpolation_node(3), F::interpolation_node(7)];
    let rows = [F::interpolation_node(5), F::interpolation_node(11)];
    let rho = F::interpolation_node(13);
    let inner = InnerTables::new(&statement, &witness, &batch, &rows, rho)?;
    let ones = weight(&batch, 0) + weight(&batch, 2);
    let mut expected_z = vec![F::ZERO; 256];
    expected_z[0] = ones + weight(&batch, 1);
    expected_z[1] = ones;
    expected_z[128] = ones;
    assert_eq!(inner.z, expected_z);
    let mut expected_w = vec![F::ZERO; 128];
    expected_w[0] = ones;
    assert_eq!(inner.w, expected_w);
    let [e0, e1, e2] = [weight(&rows, 0), weight(&rows, 1), weight(&rows, 2)];
    let mut expected_k = vec![F::ZERO; 256];
    expected_k[0] = e1 + rho * e0;
    expected_k[1] = rho * e1 + rho.square() * e0;
    expected_k[128] = e0 + e2 + rho * e2 + rho.square() * (e1 + e2);
    assert_eq!(inner.k, expected_k);
    Ok(())
}

#[test]
fn malformed_points_and_sizes_fail_before_dependency_entry() -> TestResult {
    assert!(matches!(
        equality_weights(&[], 2),
        Err(SpartanError::Count {
            part: SpartanPart::Table,
            ..
        })
    ));
    assert!(matches!(
        table_count(0, 0),
        Err(SpartanError::Count {
            part: SpartanPart::Table,
            ..
        })
    ));
    assert!(matches!(
        field_bytes(usize::MAX),
        Err(SpartanError::Overflow)
    ));
    let oversized = Vec::<F>::with_capacity(5);
    assert!(matches!(
        check_capacity(&oversized, 2),
        Err(SpartanError::Capacity { .. })
    ));
    let circuit = circuit()?;
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 1,
            public_bits: &[0],
            batch_identity: BatchIdentity::from(b"points".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    assert!(matches!(
        public_values(
            &statement,
            EvaluationPoint {
                batch: &[],
                rows: &[F::ZERO; 2],
                wire: &[]
            },
            F::ONE
        ),
        Err(SpartanError::Count {
            part: SpartanPart::Table,
            ..
        })
    ));
    Ok(())
}
