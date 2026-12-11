use b_spartan_core::BinaryField128 as F;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::generic_degree::{RoundPolyInterpolator, RoundProver};

use super::SpartanError;
use super::tables::{
    InnerTables, MatrixProducts, equality_weights, table_count,
};

pub(super) struct OuterState {
    equality: Poly<F>,
    a: Poly<F>,
    b: Poly<F>,
    c: Poly<F>,
}

impl OuterState {
    pub fn new(
        products: MatrixProducts,
        tau: &[F],
    ) -> Result<Self, SpartanError> {
        let length = products.a.len();
        table_count(products.b.len(), length)?;
        table_count(products.c.len(), length)?;
        let equality = equality_weights(tau, length)?;
        Ok(Self {
            equality: Poly::new(equality),
            a: Poly::new(products.a),
            b: Poly::new(products.b),
            c: Poly::new(products.c),
        })
    }

    pub fn into_products(self) -> MatrixProducts {
        MatrixProducts {
            a: self.a.into_evals(),
            b: self.b.into_evals(),
            c: self.c.into_evals(),
        }
    }

    pub fn initial_sum(&self) -> F {
        self.equality
            .iter()
            .zip(self.a.iter())
            .zip(self.b.iter())
            .zip(self.c.iter())
            .map(|(((&e, &a), &b), &c)| e * (a * b + c))
            .sum()
    }

    pub fn terminal(&self) -> [F; 3] {
        [
            self.a.as_slice()[0],
            self.b.as_slice()[0],
            self.c.as_slice()[0],
        ]
    }

    fn round_at(&self, node: F) -> F {
        let half = self.a.num_evals() / 2;
        (0..half)
            .map(|index| {
                let e = at_node(&self.equality, index, half, node);
                let a = at_node(&self.a, index, half, node);
                let b = at_node(&self.b, index, half, node);
                let c = at_node(&self.c, index, half, node);
                e * (a * b + c)
            })
            .sum()
    }
}

impl RoundProver<F> for OuterState {
    fn fold(&mut self, r: F) {
        self.equality.fix_prefix_var_mut(r);
        self.a.fix_prefix_var_mut(r);
        self.b.fix_prefix_var_mut(r);
        self.c.fix_prefix_var_mut(r);
    }

    fn round_poly(&self) -> Vec<F> {
        (0..3)
            .map(|index| {
                self.round_at(RoundPolyInterpolator::<F>::transmitted_node(
                    index,
                ))
            })
            .collect()
    }
}

pub(super) struct InnerState {
    k: Poly<F>,
    z: Poly<F>,
    witness: Vec<F>,
}

impl InnerState {
    pub fn new(tables: InnerTables) -> Result<Self, SpartanError> {
        table_count(tables.z.len(), tables.k.len())?;
        table_count(tables.w.len(), tables.k.len() / 2)?;
        Ok(Self {
            k: Poly::new(tables.k),
            z: Poly::new(tables.z),
            witness: tables.w,
        })
    }

    pub fn into_tables(self) -> InnerTables {
        InnerTables {
            k: self.k.into_evals(),
            z: self.z.into_evals(),
            w: self.witness,
        }
    }

    pub fn initial_sum(&self) -> F {
        self.k.iter().zip(self.z.iter()).map(|(&k, &z)| k * z).sum()
    }

    pub fn witness_value(&self, half_point: &[F]) -> Result<F, SpartanError> {
        let weights = equality_weights(half_point, self.witness.len())?;
        Ok(weights
            .iter()
            .zip(&self.witness)
            .map(|(&weight, &value)| weight * value)
            .sum())
    }

    fn round_at(&self, node: F) -> F {
        let half = self.k.num_evals() / 2;
        (0..half)
            .map(|index| {
                at_node(&self.k, index, half, node)
                    * at_node(&self.z, index, half, node)
            })
            .sum()
    }
}

impl RoundProver<F> for InnerState {
    fn fold(&mut self, r: F) {
        self.k.fix_prefix_var_mut(r);
        self.z.fix_prefix_var_mut(r);
    }

    fn round_poly(&self) -> Vec<F> {
        (0..2)
            .map(|index| {
                self.round_at(RoundPolyInterpolator::<F>::transmitted_node(
                    index,
                ))
            })
            .collect()
    }
}

fn at_node(poly: &Poly<F>, index: usize, half: usize, node: F) -> F {
    let lo = poly.as_slice()[index];
    lo + node * (poly.as_slice()[index + half] - lo)
}

#[cfg(test)]
#[path = "../../testing/sumcheck/algebra.rs"]
mod tests;
