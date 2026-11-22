use std::error::Error;

use ligerito::sumcheck_polys::{eval_round_poly, product_round_coeffs};
use ligerito::utils::{eq_table_lsb, evaluate_lagrange_basis};
use ligerito_reed_solomon::{ReedSolomon, encode_non_systematic_with_parallel};
use p3_binary_field::{Ghash128, TowerLevel};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn native(value: u128) -> BinaryElem128 {
    BinaryElem128::from_value(value)
}

fn ghash(value: BinaryElem128) -> Ghash128 {
    Ghash128::from_repr(value.poly().value())
}

fn dense_pairs(
    pairs: &[[BinaryElem128; 2]],
    coefficient: BinaryElem128,
) -> Vec<Ghash128> {
    (0..1 << pairs.len())
        .map(|index| {
            pairs
                .iter()
                .enumerate()
                .fold(ghash(coefficient), |value, (bit, pair)| {
                    value * ghash(pair[(index >> bit) & 1])
                })
        })
        .collect()
}

fn dense_restrict(
    table: &[Ghash128],
    challenge: BinaryElem128,
) -> Vec<Ghash128> {
    let r = ghash(challenge);
    table
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| pair[0] + r * (pair[0] + pair[1]))
        .collect()
}

fn assert_dense(
    functional: &FactoredFunctional,
    expected: &[Ghash128],
) -> TestResult {
    let actual = functional.materialize()?;
    assert_eq!(actual.len(), expected.len());
    for (&value, &expected_value) in actual.iter().zip(expected) {
        assert_eq!(value.poly().value(), expected_value.to_repr());
    }
    let table: Vec<_> = (0..expected.len())
        .map(|index| native((index as u128 * 17) ^ (1 << 127)))
        .collect();
    let expected_inner = table
        .iter()
        .zip(expected)
        .fold(Ghash128::from_repr(0), |sum, (&value, &weight)| {
            sum + ghash(value) * weight
        });
    assert_eq!(
        functional.inner(&table)?.poly().value(),
        expected_inner.to_repr()
    );
    Ok(())
}

#[test]
fn equality_and_restriction_match_independent_dense_values() -> TestResult {
    let points: &[&[u128]] = &[&[], &[0], &[1], &[2, 3], &[0, 1, u128::MAX]];
    let challenges = [native(0), native(1), native(3)];
    for point in points {
        let point: Vec<_> = point.iter().copied().map(native).collect();
        let pairs: Vec<_> =
            point.iter().map(|&z| [native(1).add(&z), z]).collect();
        for coefficient in [native(0), native(1), native(1 << 127)] {
            let mut functional =
                FactoredFunctional::equality(&point, coefficient)?;
            let mut expected = dense_pairs(&pairs, coefficient);
            assert_dense(&functional, &expected)?;
            for &challenge in challenges.iter().take(point.len()) {
                functional.restrict(challenge)?;
                expected = dense_restrict(&expected, challenge);
                assert_dense(&functional, &expected)?;
            }
            assert!(matches!(
                functional.restrict(native(2)),
                Err(FunctionalError::NoRemainingVariable)
            ));
        }
    }
    Ok(())
}

#[test]
fn arbitrary_pairs_preserve_zero_factors_and_scalar_terms() -> TestResult {
    let pair_cases: &[&[[u128; 2]]] =
        &[&[], &[[0, 0]], &[[0, 2], [3, 0]], &[[3, 5], [1, 7], [0, 0]]];
    for pairs in pair_cases {
        let pairs: Vec<_> = pairs
            .iter()
            .map(|pair| [native(pair[0]), native(pair[1])])
            .collect();
        let mut expected = dense_pairs(&pairs, native(11));
        let variables = pairs.len();
        let mut functional = FactoredFunctional {
            variables,
            terms: vec![TensorTerm {
                coefficient: native(11),
                pairs,
                offset: 0,
            }],
        };
        assert_dense(&functional, &expected)?;
        for _ in 0..variables {
            functional.restrict(native(2))?;
            expected = dense_restrict(&expected, native(2));
            assert_dense(&functional, &expected)?;
        }
    }
    Ok(())
}

fn vanishing_factors(query: usize, variables: usize) -> Vec<Ghash128> {
    let point = Ghash128::from_repr(query as u128);
    (0..variables)
        .map(|bit| {
            (0_usize..1 << bit).fold(
                Ghash128::from_repr(1),
                |product, element| {
                    product * (point + Ghash128::from_repr(element as u128))
                },
            )
        })
        .collect()
}

fn novel_weight(factors: &[Ghash128], index: usize) -> Ghash128 {
    factors.iter().enumerate().fold(
        Ghash128::from_repr(1),
        |product, (bit, &factor)| {
            if index & (1 << bit) == 0 {
                product
            } else {
                product * factor
            }
        },
    )
}

fn dense_batch(table: &mut [Ghash128], batch: &GeneratorBatch<'_>) {
    let mut power = Ghash128::from_repr(1);
    for &query in batch.queries {
        let factors = vanishing_factors(query, batch.variables);
        let coefficient = power * ghash(batch.beta);
        for (index, value) in table.iter_mut().enumerate() {
            *value += coefficient * novel_weight(&factors, index);
        }
        power *= ghash(batch.alpha);
    }
}

#[test]
fn individual_terminal_rows_match_independent_generator_values() -> TestResult {
    for variables in 0..=8 {
        let table: Vec<_> = (0_usize..1 << variables)
            .map(|index| native(index as u128 ^ (1 << 127)))
            .collect();
        for query in [0, 1, 4 * table.len() - 1] {
            let factors = vanishing_factors(query, variables);
            let expected = table.iter().enumerate().fold(
                Ghash128::from_repr(0),
                |sum, (index, &value)| {
                    sum + ghash(value) * novel_weight(&factors, index)
                },
            );
            assert_eq!(
                FactoredFunctional::generator_inner(query, &table)?
                    .poly()
                    .value(),
                expected.to_repr()
            );
        }
    }
    assert!(matches!(
        FactoredFunctional::generator_inner(0, &[]),
        Err(FunctionalError::TerminalLength { actual: 0 })
    ));
    assert!(matches!(
        FactoredFunctional::generator_inner(0, &[native(0); 3]),
        Err(FunctionalError::TerminalLength { actual: 3 })
    ));
    assert!(matches!(
        FactoredFunctional::generator_inner(0, &[native(0); 512]),
        Err(FunctionalError::TerminalLength { actual: 512 })
    ));
    assert!(matches!(
        FactoredFunctional::generator_inner(4, &[native(0)]),
        Err(FunctionalError::QueryIndex {
            query: 4,
            domain: 4
        })
    ));
    Ok(())
}

#[test]
fn generator_batches_preserve_prior_terms_through_restriction() -> TestResult {
    let point: Vec<_> = (2..10).map(native).collect();
    let pairs: Vec<_> = point.iter().map(|&z| [native(1).add(&z), z]).collect();
    let mut functional = FactoredFunctional::equality(&point, native(13))?;
    let mut expected = dense_pairs(&pairs, native(13));
    let queries: Vec<_> = (0..160).collect();
    let batch = GeneratorBatch {
        queries: &queries,
        variables: 8,
        alpha: native(2),
        beta: native(3),
    };
    dense_batch(&mut expected, &batch);
    functional.add_queries(batch)?;
    assert_dense(&functional, &expected)?;
    functional.restrict(native(5))?;
    expected = dense_restrict(&expected, native(5));
    assert_dense(&functional, &expected)?;
    let second_queries: Vec<_> = (160..320).collect();
    let second = GeneratorBatch {
        queries: &second_queries,
        variables: 7,
        alpha: native(7),
        beta: native(11),
    };
    dense_batch(&mut expected, &second);
    functional.add_queries(second)?;
    assert_eq!(functional.terms.len(), 321);
    assert_dense(&functional, &expected)?;
    functional.restrict(native(0))?;
    expected = dense_restrict(&expected, native(0));
    assert_dense(&functional, &expected)?;
    Ok(())
}

#[test]
fn zero_batch_coefficients_have_exact_native_power_semantics() -> TestResult {
    let point = [native(2); 8];
    let mut functional = FactoredFunctional::equality(&point, native(0))?;
    let queries: Vec<_> = (0..160).collect();
    let batch = GeneratorBatch {
        queries: &queries,
        variables: 8,
        alpha: native(0),
        beta: native(3),
    };
    functional.add_queries(batch)?;
    let expected: Vec<_> = (0..256)
        .map(|index| {
            ghash(native(3)) * novel_weight(&vanishing_factors(0, 8), index)
        })
        .collect();
    assert_dense(&functional, &expected)?;
    functional.add_queries(GeneratorBatch {
        queries: &queries,
        variables: 8,
        alpha: native(5),
        beta: native(0),
    })?;
    assert_dense(&functional, &expected)?;
    Ok(())
}

#[test]
fn invalid_dimensions_and_lengths_reject_without_expansion() -> TestResult {
    assert!(matches!(
        FactoredFunctional::equality(&[native(0); 29], native(1)),
        Err(FunctionalError::UnsupportedDimension {
            variables: 29,
            maximum: 28
        })
    ));
    let mut functional =
        FactoredFunctional::equality(&[native(2); 28], native(1))?;
    assert_eq!(functional.terms.len(), 1);
    assert_eq!(functional.terms[0].pairs.len(), 28);
    assert!(matches!(
        functional.inner(&[]),
        Err(FunctionalError::TableLength {
            expected: 268_435_456,
            actual: 0
        })
    ));
    for _ in 0..28 {
        functional.restrict(native(0))?;
    }
    assert_eq!(functional.inner(&[native(0)])?, native(0));
    let queries: Vec<_> = (0..160).collect();
    assert!(matches!(
        functional.add_queries(GeneratorBatch {
            queries: &queries,
            variables: 8,
            alpha: native(1),
            beta: native(1)
        }),
        Err(FunctionalError::Dimension {
            expected: 0,
            actual: 8
        })
    ));
    Ok(())
}

#[test]
fn invalid_query_batches_reject_before_adding_terms() -> TestResult {
    let queries: Vec<_> = (0..160).collect();
    let mut functional =
        FactoredFunctional::equality(&[native(2); 8], native(1))?;
    assert!(matches!(
        functional.add_queries(GeneratorBatch {
            queries: &queries[..159],
            variables: 8,
            alpha: native(1),
            beta: native(1)
        }),
        Err(FunctionalError::QueryCount {
            expected: 160,
            actual: 159
        })
    ));
    let mut invalid = queries.clone();
    invalid[159] = 1024;
    assert!(matches!(
        functional.add_queries(GeneratorBatch {
            queries: &invalid,
            variables: 8,
            alpha: native(1),
            beta: native(1)
        }),
        Err(FunctionalError::QueryIndex {
            query: 1024,
            domain: 1024
        })
    ));
    invalid[159] = 158;
    assert!(matches!(
        functional.add_queries(GeneratorBatch {
            queries: &invalid,
            variables: 8,
            alpha: native(1),
            beta: native(1)
        }),
        Err(FunctionalError::QueryOrder {
            previous: 158,
            query: 158
        })
    ));
    invalid[159] = 157;
    assert!(matches!(
        functional.add_queries(GeneratorBatch {
            queries: &invalid,
            variables: 8,
            alpha: native(1),
            beta: native(1)
        }),
        Err(FunctionalError::QueryOrder {
            previous: 158,
            query: 157
        })
    ));
    assert_eq!(functional.terms.len(), 1);
    let mut small = FactoredFunctional::equality(&[native(2); 5], native(1))?;
    assert!(matches!(
        small.add_queries(GeneratorBatch {
            queries: &queries,
            variables: 5,
            alpha: native(1),
            beta: native(1)
        }),
        Err(FunctionalError::QueryDomain {
            domain: 128,
            queries: 160
        })
    ));
    Ok(())
}

#[test]
fn third_generator_batch_exceeds_selected_term_bound() -> TestResult {
    let queries: Vec<_> = (0..160).collect();
    let mut functional =
        FactoredFunctional::equality(&[native(2); 8], native(1))?;
    for _ in 0..2 {
        functional.add_queries(GeneratorBatch {
            queries: &queries,
            variables: 8,
            alpha: native(1),
            beta: native(1),
        })?;
    }
    assert!(matches!(
        functional.add_queries(GeneratorBatch {
            queries: &queries,
            variables: 8,
            alpha: native(1),
            beta: native(1)
        }),
        Err(FunctionalError::TermLimit {
            actual: 481,
            maximum: 321
        })
    ));
    assert_eq!(functional.terms.len(), 321);
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn native_unit_encodings_match_vanishing_product_oracle() -> TestResult {
    let mut cases = 0;
    for variables in 0..=8 {
        let size = 1 << variables;
        let parameters = ReedSolomon::new(size, 4 * size);
        let factors: Vec<_> = (0..4 * size)
            .map(|query| vanishing_factors(query, variables))
            .collect();
        for unit in 0..size {
            let mut encoded = vec![native(0); 4 * size];
            encoded[unit] = native(1);
            encode_non_systematic_with_parallel(
                &parameters,
                &mut encoded,
                false,
            );
            for (&value, factors) in encoded.iter().zip(&factors) {
                assert_eq!(
                    value.poly().value(),
                    novel_weight(factors, unit).to_repr()
                );
            }
            cases += 1;
        }
    }
    assert_eq!(cases, 511);
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn wrong_encoder_and_point_order_have_distinct_hand_values() -> TestResult {
    let encoder = ReedSolomon::new(4, 16);
    let mut actual = vec![native(0); 16];
    actual[2] = native(1);
    let mut wrong = actual.clone();
    encode_non_systematic_with_parallel(&encoder, &mut actual, false);
    ligerito::utils::encode_non_systematic(&encoder, &mut wrong);
    assert_eq!(actual[2], native(6));
    assert_eq!(wrong[2], native(1));
    let point = [native(2), native(3)];
    assert_eq!(
        eq_table_lsb(&point),
        [native(6), native(4), native(5), native(6)]
    );
    assert_eq!(
        evaluate_lagrange_basis(&point),
        [native(6), native(5), native(4), native(6)]
    );
    let round = product_round_coeffs(
        &[native(0), native(1), native(0), native(0)],
        &eq_table_lsb(&point),
    );
    assert_eq!(round, (native(0), native(4), native(2)));
    assert_eq!(eval_round_poly(round, native(2)), native(4));
    Ok(())
}
