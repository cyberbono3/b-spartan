use b_spartan_core::{BinaryField128 as F, TowerBytes};
use p3_field::{Field, PrimeCharacteristicRing};

const ASSIGNMENTS: [[u8; 6]; 3] =
    [[1, 1, 0, 1, 1, 0], [1, 0, 1, 0, 1, 1], [1, 0, 1, 1, 0, 0]];
const SUPPORTS: [[&[usize]; 3]; 3] = [
    [&[3], &[3, 4], &[4]],
    [&[4], &[0], &[0, 1]],
    [&[1], &[2], &[5]],
];
const MAPPING: [usize; 6] = [0, 1, 2, 128, 129, 130];
const PRODUCTS: [[u8; 16]; 3] = [
    [1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0],
    [1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0],
    [1, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0],
];

pub(super) struct Oracle {
    matrices: [[[u8; 256]; 4]; 3],
    assignments: [[u8; 256]; 4],
    products: [[u8; 16]; 3],
}

impl Oracle {
    pub(super) fn new() -> Self {
        let matrices = SUPPORTS.map(dense_matrix);
        let assignments = dense_assignments();
        let products = core::array::from_fn(|index| {
            product_table(&matrices[index], &assignments)
        });
        Self {
            matrices,
            assignments,
            products,
        }
    }

    pub(super) fn verify_input(&self) {
        assert_eq!(self.products, PRODUCTS);
        for [one, p, q, x, y, z] in ASSIGNMENTS {
            assert_eq!(one, 1);
            assert_eq!((x & y) ^ p, 0);
            assert_eq!(x ^ y ^ q, 0);
            assert_eq!((y & (one ^ p)) ^ z, 0);
        }
        assert_eq!(self.assignments[3], [0; 256]);
        self.verify_dense_relation();
        self.verify_mle_order();
    }

    fn verify_dense_relation(&self) {
        for index in 0..16 {
            assert_eq!(
                (self.products[0][index] & self.products[1][index])
                    ^ self.products[2][index],
                0
            );
        }
        for matrix in &self.matrices {
            assert_eq!(matrix[3], [0; 256]);
        }
    }

    fn verify_mle_order(&self) {
        let point = [5, 9, 17, 29].map(F::interpolation_node);
        for table in &self.products {
            let fields = table.map(|bit| F::from_bool(bit != 0));
            assert_eq!(mle_bits(table, &point), folded(&fields, &point));
            for (index, &value) in table.iter().enumerate() {
                assert_eq!(
                    mle_bits(table, &vertex::<4>(index)),
                    F::from_bool(value != 0)
                );
            }
        }
        self.verify_witness_order();
    }

    fn verify_witness_order(&self) {
        let point: [F; 9] =
            core::array::from_fn(|i| F::interpolation_node(i + 3));
        let fields: [F; 512] = core::array::from_fn(|index| {
            F::from_bool(self.assignments[index / 128][128 + index % 128] != 0)
        });
        assert_eq!(self.witness(&point), folded(&fields, &point));
        for (index, &value) in fields.iter().enumerate() {
            assert_eq!(self.witness(&vertex::<9>(index)), value);
        }
    }

    pub(super) fn witness(&self, point: &[F]) -> F {
        assert_eq!(point.len(), 9);
        self.assignments
            .iter()
            .enumerate()
            .map(|(index, row)| {
                weight(&point[..2], index) * mle_bits(&row[128..], &point[2..])
            })
            .sum()
    }

    pub(super) fn packed(point: &[F]) -> F {
        assert_eq!(point.len(), 2);
        let fields = [3_u128, 6, 1, 0]
            .map(|value| F::from(TowerBytes::from(value.to_le_bytes())));
        mle(&fields, point)
    }

    pub(super) fn triple(&self, point: &[F]) -> [F; 3] {
        assert_eq!(point.len(), 4);
        core::array::from_fn(|index| mle_bits(&self.products[index], point))
    }

    pub(super) fn outer(&self, tau: &[F], point: &[F]) -> F {
        let [a, b, c] = self.triple(point);
        equality(tau, point) * (a * b + c)
    }

    pub(super) fn outer_coefficients(&self, tau: &[F], prefix: &[F]) -> [F; 4] {
        assert_eq!(tau.len(), 4);
        assert!(prefix.len() < 4);
        let count = 1 << (3 - prefix.len());
        let mut coefficients = [F::ZERO; 4];
        for suffix in 0..count {
            let low = extension::<4>(prefix, F::ZERO, suffix);
            let high = extension::<4>(prefix, F::ONE, suffix);
            let terms = outer_product(
                affine(equality(tau, &low), equality(tau, &high)),
                self.triple(&low),
                self.triple(&high),
            );
            for (sum, term) in coefficients.iter_mut().zip(terms) {
                *sum += term;
            }
        }
        coefficients
    }

    pub(super) fn outer_partial(&self, tau: &[F], prefix: &[F], x: F) -> F {
        assert!(prefix.len() < 4);
        (0..1 << (3 - prefix.len()))
            .map(|suffix| self.outer(tau, &extension::<4>(prefix, x, suffix)))
            .sum()
    }

    pub(super) fn inner(&self, batch: &[F], rows: &[F], rho: F) -> InnerOracle {
        assert_eq!(batch.len(), 2);
        assert_eq!(rows.len(), 2);
        let k = core::array::from_fn(|column| {
            let [a, b, c] = core::array::from_fn(|matrix| {
                let values: [F; 4] = core::array::from_fn(|row| {
                    F::from_bool(self.matrices[matrix][row][column] != 0)
                });
                mle(&values, rows)
            });
            a + rho * b + rho.square() * c
        });
        let z: [F; 256] = core::array::from_fn(|column| {
            let values: [F; 4] = core::array::from_fn(|row| {
                F::from_bool(self.assignments[row][column] != 0)
            });
            mle(&values, batch)
        });
        InnerOracle {
            k,
            z,
            x: core::array::from_fn(|column| z[column]),
            w: core::array::from_fn(|column| z[column + 128]),
        }
    }
}

pub(super) struct InnerOracle {
    k: [F; 256],
    z: [F; 256],
    x: [F; 128],
    w: [F; 128],
}

impl InnerOracle {
    pub(super) fn initial(&self) -> F {
        self.k.iter().zip(&self.z).map(|(&k, &z)| k * z).sum()
    }

    pub(super) fn coefficients(&self, prefix: &[F]) -> [F; 3] {
        assert!(prefix.len() < 8);
        let count = 1 << (7 - prefix.len());
        let mut coefficients = [F::ZERO; 3];
        for suffix in 0..count {
            let low = extension::<8>(prefix, F::ZERO, suffix);
            let high = extension::<8>(prefix, F::ONE, suffix);
            let [k0, k1] = affine(mle(&self.k, &low), mle(&self.k, &high));
            let [z0, z1] = affine(mle(&self.z, &low), mle(&self.z, &high));
            let terms = [k0 * z0, k0 * z1 + k1 * z0, k1 * z1];
            for (sum, term) in coefficients.iter_mut().zip(terms) {
                *sum += term;
            }
        }
        coefficients
    }

    pub(super) fn at(&self, point: &[F]) -> F {
        assert_eq!(point.len(), 8);
        mle(&self.k, point) * mle(&self.z, point)
    }

    pub(super) fn partial(&self, prefix: &[F], x: F) -> F {
        assert!(prefix.len() < 8);
        (0..1 << (7 - prefix.len()))
            .map(|suffix| self.at(&extension::<8>(prefix, x, suffix)))
            .sum()
    }

    pub(super) fn factors(&self, point: &[F]) -> [F; 3] {
        assert_eq!(point.len(), 8);
        [
            mle(&self.k, point),
            mle(&self.x, &point[1..]),
            mle(&self.w, &point[1..]),
        ]
    }
}

fn dense_matrix(rows: [&[usize]; 3]) -> [[u8; 256]; 4] {
    let mut matrix = [[0; 256]; 4];
    for (row, columns) in rows.into_iter().enumerate() {
        for &column in columns {
            matrix[row][MAPPING[column]] = 1;
        }
    }
    matrix
}

fn dense_assignments() -> [[u8; 256]; 4] {
    let mut table = [[0; 256]; 4];
    for (row, assignment) in ASSIGNMENTS.into_iter().enumerate() {
        for (column, value) in assignment.into_iter().enumerate() {
            table[row][MAPPING[column]] = value;
        }
    }
    table
}

fn product_table(
    matrix: &[[u8; 256]; 4],
    assignments: &[[u8; 256]; 4],
) -> [u8; 16] {
    core::array::from_fn(|index| {
        matrix[index % 4]
            .iter()
            .zip(&assignments[index / 4])
            .fold(0, |value, (&coefficient, &bit)| value ^ (coefficient & bit))
    })
}

fn weight(point: &[F], mut vertex: usize) -> F {
    let mut weight = F::ONE;
    for &coordinate in point.iter().rev() {
        weight *= if vertex & 1 == 0 {
            F::ONE + coordinate
        } else {
            coordinate
        };
        vertex >>= 1;
    }
    weight
}

fn mle_bits(table: &[u8], point: &[F]) -> F {
    table
        .iter()
        .enumerate()
        .filter(|(_, bit)| **bit != 0)
        .map(|(index, _)| weight(point, index))
        .sum()
}

fn mle(table: &[F], point: &[F]) -> F {
    table
        .iter()
        .enumerate()
        .map(|(index, &value)| value * weight(point, index))
        .sum()
}

fn folded<const N: usize>(table: &[F; N], point: &[F]) -> F {
    let mut table = *table;
    let mut width = N;
    for &coordinate in point {
        width /= 2;
        for index in 0..width {
            table[index] += coordinate * (table[index] + table[index + width]);
        }
    }
    assert_eq!(width, 1);
    table[0]
}

pub(super) fn equality(left: &[F], right: &[F]) -> F {
    assert_eq!(left.len(), right.len());
    left.iter()
        .zip(right)
        .map(|(&a, &b)| F::ONE + a + b)
        .product()
}

fn vertex<const N: usize>(index: usize) -> [F; N] {
    core::array::from_fn(|bit| F::from_bool(index & (1 << (N - bit - 1)) != 0))
}

fn extension<const N: usize>(
    prefix: &[F],
    coordinate: F,
    suffix: usize,
) -> [F; N] {
    core::array::from_fn(|index| match index.cmp(&prefix.len()) {
        core::cmp::Ordering::Less => prefix[index],
        core::cmp::Ordering::Equal => coordinate,
        core::cmp::Ordering::Greater => {
            F::from_bool(suffix & (1 << (N - index - 1)) != 0)
        }
    })
}

fn affine(low: F, high: F) -> [F; 2] {
    [low, low + high]
}

fn outer_product(e: [F; 2], low: [F; 3], high: [F; 3]) -> [F; 4] {
    let [a0, a1] = affine(low[0], high[0]);
    let [b0, b1] = affine(low[1], high[1]);
    let [c0, c1] = affine(low[2], high[2]);
    let p0 = a0 * b0 + c0;
    let p1 = a0 * b1 + a1 * b0 + c1;
    let p2 = a1 * b1;
    [
        e[0] * p0,
        e[0] * p1 + e[1] * p0,
        e[0] * p2 + e[1] * p1,
        e[1] * p2,
    ]
}

pub(super) fn evaluate(coefficients: &[F], x: F) -> F {
    coefficients
        .iter()
        .rev()
        .fold(F::ZERO, |value, &coefficient| value * x + coefficient)
}

pub(super) fn interpolate(samples: &[F], sum: F, x: F) -> F {
    assert!(samples.len() == 2 || samples.len() == 3);
    let mut values = [F::ZERO; 4];
    values[0] = samples[0];
    values[1] = sum + samples[0];
    values[2..=samples.len()].copy_from_slice(&samples[1..]);
    let nodes = [0, 1, 2, 3].map(F::interpolation_node);
    (0..=samples.len())
        .map(|index| {
            values[index] * lagrange(&nodes[..=samples.len()], index, x)
        })
        .sum()
}

fn lagrange(nodes: &[F], index: usize, x: F) -> F {
    let mut numerator = F::ONE;
    let mut denominator = F::ONE;
    for (other, &node) in nodes.iter().enumerate() {
        if other != index {
            numerator *= x + node;
            denominator *= nodes[index] + node;
        }
    }
    numerator * denominator.inverse()
}

#[cfg(test)]
mod tests {
    use super::super::TestResult;
    use super::*;

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests retain a Result-returning signature."
    )]
    fn coefficient_restrictions_match_direct_sums() -> TestResult {
        let oracle = Oracle::new();
        let tau = [
            F::ZERO,
            F::ONE,
            F::interpolation_node(9),
            F::interpolation_node(11),
        ];
        let point = [
            F::ONE,
            F::ZERO,
            F::interpolation_node(13),
            F::interpolation_node(17),
        ];
        for round in 0..4 {
            let prefix = &point[..round];
            let coefficients = oracle.outer_coefficients(&tau, prefix);
            for node in [0, 1, 2, 3, 29].map(F::interpolation_node) {
                assert_eq!(
                    evaluate(&coefficients, node),
                    oracle.outer_partial(&tau, prefix, node)
                );
            }
        }
        let inner = oracle.inner(&point[..2], &point[2..], F::ONE);
        let point = [
            F::ZERO,
            F::ONE,
            F::ZERO,
            F::ONE,
            F::ZERO,
            F::ONE,
            F::ZERO,
            F::ONE,
        ];
        for round in 0..8 {
            let prefix = &point[..round];
            let coefficients = inner.coefficients(prefix);
            for node in [0, 1, 2, 29].map(F::interpolation_node) {
                assert_eq!(
                    evaluate(&coefficients, node),
                    inner.partial(prefix, node)
                );
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests retain a Result-returning signature."
    )]
    fn independent_interpolation_preserves_all_nodes() -> TestResult {
        let coefficients = [3, 5, 7, 11].map(F::interpolation_node);
        for degree in [2, 3] {
            let coefficients = &coefficients[..=degree];
            let sum = evaluate(coefficients, F::ZERO)
                + evaluate(coefficients, F::ONE);
            let samples = [0, 2, 3].map(|index| {
                evaluate(coefficients, F::interpolation_node(index))
            });
            for point in [0, 1, 2, 3, 29].map(F::interpolation_node) {
                assert_eq!(
                    interpolate(&samples[..degree], sum, point),
                    evaluate(coefficients, point)
                );
            }
        }
        Ok(())
    }
}
