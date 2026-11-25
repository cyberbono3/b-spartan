use b_spartan_core::Transcript;
use p3_field::{Field, PrimeCharacteristicRing};

use super::*;
use crate::sumcheck::SpartanPart;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn bit_polynomial() -> MatrixProducts {
    MatrixProducts {
        a: vec![F::ZERO, F::ONE],
        b: vec![F::ZERO, F::ONE],
        c: vec![F::ZERO, F::ONE],
    }
}

#[test]
fn nonzero_cubic_round_uses_distinct_tower_nodes() -> TestResult {
    let tau = F::interpolation_node(7);
    let mut state = OuterState::new(bit_polynomial(), &[tau])?;
    assert_eq!(state.initial_sum(), F::ZERO);
    let expected = [0, 2, 3].map(|index| {
        let x = F::interpolation_node(index);
        (F::ONE + tau + x) * (x.square() + x)
    });
    assert_ne!(expected[1], F::ZERO);
    assert_ne!(expected[2], F::ZERO);
    assert_eq!(state.round_poly(), expected);
    let r = F::interpolation_node(11);
    state.fold(r);
    assert_eq!(state.terminal(), [r; 3]);
    assert_eq!(state.initial_sum(), (F::ONE + tau + r) * (r.square() + r));
    Ok(())
}

#[test]
fn real_generic_driver_matches_cubic_terminal() -> TestResult {
    let tau = F::interpolation_node(7);
    let mut state = OuterState::new(bit_polynomial(), &[tau])?;
    let mut prover = Transcript::fresh();
    let (proof, point) =
        state.prove::<F, _>(&mut prover.borrow_challenger(), 1, 3, 0, F::ZERO);
    let mut verifier = Transcript::fresh();
    let (checked, value) =
        proof.verify(&mut verifier.borrow_challenger(), 1, 3, 0)?;
    assert_eq!(point.as_slice(), checked.as_slice());
    assert_eq!(value, state.initial_sum());
    let r = point.as_slice()[0];
    assert_eq!(value, (F::ONE + tau + r) * (r.square() + r));
    Ok(())
}

#[test]
fn two_failed_rows_have_weighted_sum_one_even_when_xor_is_zero() -> TestResult {
    for tau in [F::ZERO, F::ONE, F::interpolation_node(17)] {
        let state = OuterState::new(
            MatrixProducts {
                a: vec![F::ONE; 2],
                b: vec![F::ONE; 2],
                c: vec![F::ZERO; 2],
            },
            &[tau],
        )?;
        assert_eq!(F::ONE + F::ONE, F::ZERO);
        assert_eq!(state.initial_sum(), F::ONE);
        assert_eq!(state.round_at(F::ZERO) + state.round_at(F::ONE), F::ONE);
    }
    Ok(())
}

#[test]
fn scalar_outer_has_no_rounds_and_retains_terminal() -> TestResult {
    let state = OuterState::new(
        MatrixProducts {
            a: vec![F::ONE],
            b: vec![F::ONE],
            c: vec![F::ONE],
        },
        &[],
    )?;
    assert_eq!(state.initial_sum(), F::ZERO);
    assert_eq!(state.terminal(), [F::ONE; 3]);
    Ok(())
}

#[test]
fn zero_equality_and_matrix_factors_preserve_polynomial_claims() -> TestResult {
    let mut outer = OuterState::new(
        MatrixProducts {
            a: vec![F::ONE; 2],
            b: vec![F::ONE; 2],
            c: vec![F::ZERO; 2],
        },
        &[F::ONE],
    )?;
    assert_eq!(outer.initial_sum(), F::ONE);
    outer.fold(F::ZERO);
    assert_eq!(outer.initial_sum(), F::ZERO);
    assert_eq!(outer.terminal(), [F::ONE, F::ONE, F::ZERO]);
    for selector in [F::ZERO, F::ONE] {
        let mut inner = InnerState::new(InnerTables {
            k: vec![F::ZERO; 4],
            z: vec![F::ZERO, F::ONE, F::ONE, F::ZERO],
            w: vec![F::ONE, F::ZERO],
        })?;
        assert_eq!(inner.round_poly(), [F::ZERO; 2]);
        inner.fold(selector);
        inner.fold(F::ZERO);
        assert_eq!(inner.initial_sum(), F::ZERO);
        assert_eq!(inner.witness_value(&[F::ZERO])?, F::ONE);
        assert_eq!(inner.witness_value(&[F::ONE])?, F::ZERO);
    }
    Ok(())
}

#[test]
fn inner_prefix_folds_and_witness_value_do_not_divide_by_selector() -> TestResult
{
    let k = [
        F::ONE,
        F::interpolation_node(3),
        F::interpolation_node(5),
        F::interpolation_node(7),
    ];
    let z = [F::ZERO, F::ONE, F::ONE, F::ZERO];
    let mut state = InnerState::new(InnerTables {
        k: k.to_vec(),
        z: z.to_vec(),
        w: vec![F::ONE, F::ZERO],
    })?;
    assert_eq!(state.initial_sum(), k[1] + k[2]);
    let node = F::interpolation_node(2);
    let expected = k[1]
        + (k[0] + k[3]) * node
        + (k[0] + k[1] + k[2] + k[3]) * node.square();
    assert_eq!(state.round_poly()[1], expected);
    state.fold(F::ZERO);
    let u = F::interpolation_node(11);
    state.fold(u);
    let expected_k = (F::ONE - u) * k[0] + u * k[1];
    assert_eq!(state.initial_sum(), expected_k * u);
    assert_eq!(state.witness_value(&[u])?, F::ONE - u);
    Ok(())
}

#[test]
fn mismatched_tables_are_rejected() -> TestResult {
    OuterState::new(bit_polynomial(), &[F::ZERO])?;
    let products = MatrixProducts {
        a: vec![F::ZERO; 2],
        b: vec![F::ZERO],
        c: vec![F::ZERO; 2],
    };
    assert!(matches!(
        OuterState::new(products, &[F::ZERO]),
        Err(SpartanError::Count {
            part: SpartanPart::Table,
            ..
        })
    ));
    let tables = InnerTables {
        k: vec![F::ZERO; 4],
        z: vec![F::ZERO; 4],
        w: vec![F::ZERO],
    };
    assert!(matches!(
        InnerState::new(tables),
        Err(SpartanError::Count {
            part: SpartanPart::Table,
            ..
        })
    ));
    Ok(())
}
