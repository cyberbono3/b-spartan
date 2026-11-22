use std::collections::TryReserveError;

use ligerito::utils::eval_sk_at_vks;
use ligerito_binary_fields::{BinaryElem128, BinaryFieldElement};
use thiserror::Error;

use crate::CommitmentError;
use crate::resources::check_capacity;
use crate::schedule::{MAX_TERMS, MAX_VARIABLES, QUERIES};

/// Functional shape, query, allocation and restriction failures.
#[derive(Debug, Error)]
pub enum FunctionalError {
    #[error(transparent)]
    Resources(#[from] CommitmentError),
    #[error("functional dimension {variables} exceeds {maximum}")]
    UnsupportedDimension { variables: usize, maximum: usize },
    #[error("functional dimension {actual} differs from expected {expected}")]
    Dimension { expected: usize, actual: usize },
    #[error(
        "functional table length {actual} differs from expected {expected}"
    )]
    TableLength { expected: usize, actual: usize },
    #[error("generator terminal length {actual} is unsupported")]
    TerminalLength { actual: usize },
    #[error("the scalar functional has no remaining variable")]
    NoRemainingVariable,
    #[error("query count {actual} differs from expected {expected}")]
    QueryCount { expected: usize, actual: usize },
    #[error("query domain {domain} cannot contain {queries} distinct queries")]
    QueryDomain { domain: usize, queries: usize },
    #[error("query {query} is outside domain {domain}")]
    QueryIndex { query: usize, domain: usize },
    #[error("query {query} is not greater than previous query {previous}")]
    QueryOrder { previous: usize, query: usize },
    #[error("functional term count {actual} exceeds {maximum}")]
    TermLimit { actual: usize, maximum: usize },
    #[error("functional allocation failed")]
    Allocation(#[from] TryReserveError),
}

struct TensorTerm {
    coefficient: BinaryElem128,
    pairs: Vec<[BinaryElem128; 2]>,
    offset: usize,
}

impl TensorTerm {
    fn value(&self, index: usize) -> BinaryElem128 {
        self.pairs[self.offset..]
            .iter()
            .enumerate()
            .fold(self.coefficient, |value, (bit, pair)| {
                value.mul(&pair[(index >> bit) & 1])
            })
    }

    fn restrict(&mut self, challenge: BinaryElem128) {
        let [left, right] = self.pairs[self.offset];
        let factor = left.add(&challenge.mul(&left.add(&right)));
        self.coefficient = self.coefficient.mul(&factor);
        self.offset += 1;
    }

    fn generator(
        query: usize,
        coefficient: BinaryElem128,
        constants: &[BinaryElem128],
        variables: usize,
    ) -> Result<Self, FunctionalError> {
        let mut pairs = Vec::new();
        pairs.try_reserve_exact(variables)?;
        check_capacity(&pairs, variables)?;
        let mut evaluation = BinaryElem128::from_bits(query as u64);
        for constant in constants.iter().take(variables) {
            pairs.push([BinaryElem128::one(), evaluation]);
            evaluation =
                evaluation.mul(&evaluation).add(&constant.mul(&evaluation));
        }
        Ok(Self {
            coefficient,
            pairs,
            offset: 0,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct GeneratorBatch<'a> {
    pub(crate) queries: &'a [usize],
    pub(crate) variables: usize,
    pub(crate) alpha: BinaryElem128,
    pub(crate) beta: BinaryElem128,
}

pub(crate) struct FactoredFunctional {
    variables: usize,
    terms: Vec<TensorTerm>,
}

impl FactoredFunctional {
    pub(crate) fn generator_inner(
        query: usize,
        table: &[BinaryElem128],
    ) -> Result<BinaryElem128, FunctionalError> {
        if !table.len().is_power_of_two() || table.len() > 256 {
            return Err(FunctionalError::TerminalLength {
                actual: table.len(),
            });
        }
        let domain = 4 * table.len();
        if query >= domain {
            return Err(FunctionalError::QueryIndex { query, domain });
        }
        let constants = eval_sk_at_vks(table.len());
        let term = TensorTerm::generator(
            query,
            BinaryElem128::one(),
            &constants,
            table.len().ilog2() as usize,
        )?;
        Ok(table
            .iter()
            .enumerate()
            .fold(BinaryElem128::zero(), |sum, (index, value)| {
                sum.add(&value.mul(&term.value(index)))
            }))
    }

    pub(crate) fn equality(
        point_lsb: &[BinaryElem128],
        coefficient: BinaryElem128,
    ) -> Result<Self, FunctionalError> {
        table_length(point_lsb.len())?;
        let mut pairs = Vec::new();
        pairs.try_reserve_exact(point_lsb.len())?;
        check_capacity(&pairs, point_lsb.len())?;
        pairs.extend(point_lsb.iter().map(|coordinate| {
            [BinaryElem128::one().add(coordinate), *coordinate]
        }));
        let mut terms = Vec::new();
        terms.try_reserve_exact(1)?;
        check_capacity(&terms, 1)?;
        terms.push(TensorTerm {
            coefficient,
            pairs,
            offset: 0,
        });
        Ok(Self {
            variables: point_lsb.len(),
            terms,
        })
    }

    pub(crate) fn restrict(
        &mut self,
        challenge: BinaryElem128,
    ) -> Result<(), FunctionalError> {
        if self.variables == 0 {
            return Err(FunctionalError::NoRemainingVariable);
        }
        for term in &mut self.terms {
            term.restrict(challenge);
        }
        self.variables -= 1;
        Ok(())
    }

    pub(crate) fn inner(
        &self,
        table: &[BinaryElem128],
    ) -> Result<BinaryElem128, FunctionalError> {
        let expected = table_length(self.variables)?;
        if table.len() != expected {
            return Err(FunctionalError::TableLength {
                expected,
                actual: table.len(),
            });
        }
        Ok(table
            .iter()
            .enumerate()
            .fold(BinaryElem128::zero(), |sum, (index, value)| {
                sum.add(&value.mul(&self.value(index)))
            }))
    }

    #[cfg(feature = "prover")]
    pub(crate) fn materialize(
        &self,
    ) -> Result<Vec<BinaryElem128>, FunctionalError> {
        let length = table_length(self.variables)?;
        let mut table = Vec::new();
        table.try_reserve_exact(length)?;
        check_capacity(&table, length)?;
        table.extend((0..length).map(|index| self.value(index)));
        Ok(table)
    }

    pub(crate) fn add_queries(
        &mut self,
        batch: GeneratorBatch<'_>,
    ) -> Result<(), FunctionalError> {
        self.check_batch(&batch)?;
        self.terms.try_reserve_exact(batch.queries.len())?;
        check_capacity(&self.terms, self.terms.len() + batch.queries.len())?;
        let constants = eval_sk_at_vks(1 << batch.variables);
        let mut power = BinaryElem128::one();
        for &query in batch.queries {
            self.terms.push(TensorTerm::generator(
                query,
                batch.beta.mul(&power),
                &constants,
                batch.variables,
            )?);
            power = power.mul(&batch.alpha);
        }
        Ok(())
    }

    fn check_batch(
        &self,
        batch: &GeneratorBatch<'_>,
    ) -> Result<(), FunctionalError> {
        if batch.variables != self.variables {
            return Err(FunctionalError::Dimension {
                expected: self.variables,
                actual: batch.variables,
            });
        }
        let domain = 4 * table_length(batch.variables)?;
        check_queries(batch.queries, domain)?;
        let actual = self.terms.len() + batch.queries.len();
        if actual > MAX_TERMS {
            return Err(FunctionalError::TermLimit {
                actual,
                maximum: MAX_TERMS,
            });
        }
        Ok(())
    }

    fn value(&self, index: usize) -> BinaryElem128 {
        self.terms.iter().fold(BinaryElem128::zero(), |sum, term| {
            sum.add(&term.value(index))
        })
    }
}

fn table_length(variables: usize) -> Result<usize, FunctionalError> {
    if variables > MAX_VARIABLES {
        return Err(FunctionalError::UnsupportedDimension {
            variables,
            maximum: MAX_VARIABLES,
        });
    }
    Ok(1 << variables)
}

fn check_queries(
    queries: &[usize],
    domain: usize,
) -> Result<(), FunctionalError> {
    if queries.len() != QUERIES {
        return Err(FunctionalError::QueryCount {
            expected: QUERIES,
            actual: queries.len(),
        });
    }
    if domain < QUERIES {
        return Err(FunctionalError::QueryDomain {
            domain,
            queries: QUERIES,
        });
    }
    for &query in queries {
        if query >= domain {
            return Err(FunctionalError::QueryIndex { query, domain });
        }
    }
    for pair in queries.windows(2) {
        if pair[0] >= pair[1] {
            return Err(FunctionalError::QueryOrder {
                previous: pair[0],
                query: pair[1],
            });
        }
    }
    Ok(())
}
