use std::alloc::{Layout, LayoutError};
use std::mem::size_of;
use std::sync::atomic::AtomicUsize;

#[cfg(any(test, feature = "prover"))]
use b_spartan_core::BinaryField128;
use b_spartan_pcs::{
    CandidateGeometry, OpeningError, OpeningWireVersion, component,
};
use p3_challenger::fs::{Interaction, InteractionPattern};
use thiserror::Error;

/// Checked ring geometry, arithmetic and target-capacity failures.
#[derive(Debug, Error)]
pub enum RingResourceError {
    #[error("ring dimensions n={n}, r={r} require r <= n <= 28")]
    Dimensions { n: usize, r: usize },
    #[error("ring resource arithmetic overflow")]
    Overflow,
    #[error("ring allocation size {actual} exceeds target capacity {maximum}")]
    Capacity { actual: u128, maximum: u128 },
    #[error("ring work {actual} exceeds target counter {maximum}")]
    Work { actual: u128, maximum: u128 },
    #[error("PCS geometry has {actual} elements; ring expects {expected}")]
    Geometry { expected: usize, actual: usize },
    #[error("ring transcript pattern allocation layout failed")]
    PatternLayout(#[source] LayoutError),
    #[error(transparent)]
    PcsWire(#[from] OpeningError),
}

pub(super) struct RingCosts {
    #[cfg(any(test, feature = "prover"))]
    pub(super) prove_live: usize,
    #[cfg(any(test, feature = "prover"))]
    pub(super) prove_alloc: usize,
    pub(super) verify_live: usize,
    pub(super) verify_alloc: usize,
    #[cfg(any(test, feature = "prover"))]
    pub(super) work_prove: usize,
    pub(super) work_verify: usize,
    pub(super) ring_observed: usize,
    pub(super) ring_bytes: usize,
    pub(super) packing_bytes: usize,
    pub(super) point_bytes: usize,
    pub(super) outgoing_bytes: usize,
    #[cfg(any(test, feature = "prover"))]
    pub(super) proof_bytes: usize,
    prefix_span: usize,
}

struct Dimensions {
    r: usize,
    length: u128,
    table: u128,
    #[cfg(any(test, feature = "prover"))]
    free_table: u128,
    #[cfg(any(test, feature = "prover"))]
    depth: usize,
    #[cfg(any(test, feature = "prover"))]
    tail: usize,
    #[cfg(any(test, feature = "prover"))]
    banks: u128,
    #[cfg(any(test, feature = "prover"))]
    tail_table: u128,
    #[cfg(any(test, feature = "prover"))]
    rounds: u128,
    point: u128,
}

struct DriverCosts {
    allocation: u128,
    work: u128,
}

struct PhaseCosts {
    live: u128,
    allocation: u128,
    work: u128,
}

impl RingCosts {
    #[tracing::instrument(level = "trace")]
    pub(super) fn new(n: usize, r: usize) -> Result<Self, RingResourceError> {
        let dimensions = Dimensions::new(n, r)?;
        let driver = DriverCosts::new(&dimensions)?;
        let point_bytes = mul(16, dimensions.length)?;
        #[cfg(any(test, feature = "prover"))]
        let common = sum(&[
            mul(16, sum(&[mul(3, dimensions.length)?, 256])?)?,
            driver.allocation,
            mul(64, dimensions.rounds)?,
            mul(16, sum(&[wide(r)?, mul(2, dimensions.point)?])?)?,
            5136,
        ])?;
        let small_work = sum(&[
            mul(
                8,
                sum(&[
                    256,
                    mul(3, dimensions.length)?,
                    wide(r)?,
                    mul(2, dimensions.point)?,
                ])?,
            )?,
            131_072,
            mul(512, sum(&[mul(2, wide(r)?)?, 129])?)?,
        ])?;
        #[cfg(any(test, feature = "prover"))]
        let prove = if dimensions.depth == 0 {
            dense_costs(&dimensions, common, small_work)?
        } else {
            compact_costs(&dimensions, common, small_work)?
        };
        let verify = verifier_costs(&dimensions, &driver, small_work)?;
        let ring_observed = mul(
            16,
            sum(&[
                dimensions.length,
                137,
                if r == 0 { 0 } else { 8 },
                mul(2, wide(r)?)?,
            ])?,
        )?;
        Ok(Self {
            #[cfg(any(test, feature = "prover"))]
            prove_live: memory(prove.live)?,
            #[cfg(any(test, feature = "prover"))]
            prove_alloc: memory(sub(prove.allocation, point_bytes)?)?,
            verify_live: memory(verify.live)?,
            verify_alloc: memory(sub(verify.allocation, point_bytes)?)?,
            #[cfg(any(test, feature = "prover"))]
            work_prove: work(sum(&[prove.work, driver.work])?)?,
            work_verify: work(sum(&[verify.work, driver.work])?)?,
            ring_observed: memory(ring_observed)?,
            ring_bytes: memory(sum(&[
                ring_observed,
                96,
                mul(16, sum(&[7, wide(r)?])?)?,
            ])?)?,
            packing_bytes: memory(mul(16, dimensions.table)?)?,
            point_bytes: memory(point_bytes)?,
            outgoing_bytes: memory(mul(16, dimensions.point)?)?,
            #[cfg(any(test, feature = "prover"))]
            proof_bytes: memory(sum(&[2048, mul(32, dimensions.rounds)?])?)?,
            prefix_span: memory(sum(&[2068, mul(32, wide(r)?)?])?)?,
        })
    }

    pub(super) const fn prefix_span(&self) -> usize {
        self.prefix_span
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub(super) fn envelope_max(
        &self,
        geometry: &CandidateGeometry,
    ) -> Result<usize, RingResourceError> {
        let expected = self.packing_bytes / 16;
        if geometry.packed_elements() != expected {
            return Err(RingResourceError::Geometry {
                expected,
                actual: geometry.packed_elements(),
            });
        }
        let suffix =
            component::maximum_encoded_len(geometry, OpeningWireVersion::V1)?;
        memory(sum(&[wide(self.prefix_span)?, wide(suffix)?])?)
    }
}

impl Dimensions {
    fn new(n: usize, r: usize) -> Result<Self, RingResourceError> {
        if n > 28 || r > n {
            return Err(RingResourceError::Dimensions { n, r });
        }
        #[cfg(any(test, feature = "prover"))]
        let depth = match r {
            0..=21 => 0,
            22 => 2,
            23 => 3,
            24.. => 4,
        };
        #[cfg(any(test, feature = "prover"))]
        let tail = r.checked_sub(depth).ok_or(RingResourceError::Overflow)?;
        #[cfg(any(test, feature = "prover"))]
        let rounds = if r == 0 {
            0
        } else {
            wide(
                r.checked_next_power_of_two()
                    .ok_or(RingResourceError::Overflow)?
                    .max(4),
            )?
        };
        let point = if n == 0 { 0 } else { mul(2, wide(n)?)?.max(4) };
        Ok(Self {
            r,
            length: sum(&[wide(n)?, 7])?,
            table: power(n)?,
            #[cfg(any(test, feature = "prover"))]
            free_table: power(r)?,
            #[cfg(any(test, feature = "prover"))]
            depth,
            #[cfg(any(test, feature = "prover"))]
            tail,
            #[cfg(any(test, feature = "prover"))]
            banks: power(depth)?,
            #[cfg(any(test, feature = "prover"))]
            tail_table: power(tail)?,
            #[cfg(any(test, feature = "prover"))]
            rounds,
            point,
        })
    }
}

impl DriverCosts {
    fn new(dimensions: &Dimensions) -> Result<Self, RingResourceError> {
        let r = wide(dimensions.r)?;
        let present = u128::from(dimensions.r != 0);
        let rendering = sum(&[659, quadratic_rendering(r)?])?;
        let identifiers = mul(17, sum(&[8, mul(4, r)?])?)?;
        let pattern = Layout::new::<[AtomicUsize; 2]>()
            .extend(Layout::new::<InteractionPattern>())
            .map_err(RingResourceError::PatternLayout)?
            .0
            .pad_to_align();
        let allocation = sum(&[
            mul(sum(&[15, mul(3, r)?])?, wide(size_of::<Interaction>())?)?,
            mul(sum(&[1, present])?, wide(pattern.size())?)?,
            mul(8, wide(size_of::<usize>())?)?,
            mul(8, present)?,
            16,
            mul(4, rendering)?,
            101,
            mul(106, present)?,
            identifiers,
            mul(16, sum(&[dimensions.length, 128, mul(2, r)?, 21])?)?,
        ])?;
        let work = sum(&[
            mul(64, sum(&[rendering, identifiers])?)?,
            mul(256, sum(&[6, mul(2, r)?])?)?,
            allocation,
        ])?;
        Ok(Self { allocation, work })
    }
}

fn quadratic_rendering(rounds: u128) -> Result<u128, RingResourceError> {
    if rounds == 0 {
        return Ok(0);
    }
    let steps = mul(2, rounds)?;
    sum(&[
        47,
        digits(steps)?,
        mul(rounds, sum(&[251, mul(2, digits(sub(steps, 1)?)?)?])?)?,
    ])
}

fn digits(value: u128) -> Result<u128, RingResourceError> {
    sum(&[
        u128::from(value.checked_ilog10().ok_or(RingResourceError::Overflow)?),
        1,
    ])
}

#[cfg(any(test, feature = "prover"))]
fn equality_allocation(variables: usize) -> Result<u128, RingResourceError> {
    let elements = power(variables)?;
    if variables <= 10 {
        return Ok(elements);
    }
    sum(&[
        elements,
        power(
            variables
                .checked_sub(10)
                .ok_or(RingResourceError::Overflow)?,
        )?,
        1025,
    ])
}

#[cfg(any(test, feature = "prover"))]
fn factored_allocation(variables: usize) -> Result<u128, RingResourceError> {
    sum(&[
        equality_allocation(variables.min(14))?,
        equality_allocation(variables.saturating_sub(14))?,
    ])
}

#[cfg(any(test, feature = "prover"))]
fn tensor_costs(
    variables: usize,
    banks: u128,
) -> Result<PhaseCosts, RingResourceError> {
    let blocks = mul(banks, power(variables.saturating_sub(14))?)?;
    let retained = sum(&[
        mul(
            banks,
            sum(&[2048, wide(size_of::<Vec<BinaryField128>>())?])?,
        )?,
        65_536,
        mul(16, power(variables.min(14))?)?,
    ])?;
    Ok(PhaseCosts {
        live: sum(&[retained, 6144])?,
        allocation: sum(&[retained, mul(6144, blocks)?])?,
        work: sum(&[
            mul(128, mul(banks, power(variables)?)?)?,
            mul(262_144, blocks)?,
            mul(65_536, banks)?,
        ])?,
    })
}

#[cfg(any(test, feature = "prover"))]
fn weights_work(variables: usize) -> Result<u128, RingResourceError> {
    sum(&[
        mul(128, power(variables)?)?,
        mul(32_768, power(variables.saturating_sub(14))?)?,
        16_384,
    ])
}

#[cfg(any(test, feature = "prover"))]
fn dense_costs(
    dimensions: &Dimensions,
    common: u128,
    small_work: u128,
) -> Result<PhaseCosts, RingResourceError> {
    let equality = factored_allocation(dimensions.r)?;
    let tensor = tensor_costs(dimensions.r, 1)?;
    let shared = sum(&[
        common,
        mul(16, equality)?,
        mul(32, dimensions.free_table)?,
        2048,
        131_072,
    ])?;
    Ok(PhaseCosts {
        live: sum(&[shared, tensor.live])?,
        allocation: sum(&[shared, tensor.allocation])?,
        work: sum(&[
            small_work,
            mul(8, equality)?,
            tensor.work,
            mul(256, dimensions.free_table)?,
            weights_work(dimensions.r)?,
            mul(64, wide(dimensions.r)?)?,
        ])?,
    })
}

#[cfg(any(test, feature = "prover"))]
fn compact_costs(
    dimensions: &Dimensions,
    common: u128,
    small_work: u128,
) -> Result<PhaseCosts, RingResourceError> {
    let equality = factored_allocation(dimensions.tail)?;
    let head_equality = equality_allocation(dimensions.depth)?;
    let tensor = tensor_costs(dimensions.tail, dimensions.banks)?;
    let shared = sum(&[
        common,
        mul(16, equality)?,
        mul(32, head_equality)?,
        2048,
        mul(4096, dimensions.banks)?,
        2048,
        65_536,
        mul(4096, dimensions.banks)?,
        2048,
        mul(16, wide(dimensions.depth)?)?,
        mul(32, dimensions.tail_table)?,
        131_072,
    ])?;
    Ok(PhaseCosts {
        live: sum(&[shared, tensor.live, 262_144])?,
        allocation: sum(&[
            shared,
            tensor.allocation,
            mul(16, dimensions.free_table)?,
        ])?,
        work: sum(&[
            small_work,
            mul(8, equality)?,
            tensor.work,
            mul(16, head_equality)?,
            mul(65_536, dimensions.banks)?,
            16_384,
            mul(49_152, dimensions.banks)?,
            mul(144, dimensions.free_table)?,
            mul(3, sub(dimensions.free_table, dimensions.tail_table)?)?,
            mul(144, dimensions.tail_table)?,
            weights_work(dimensions.tail)?,
            mul(64, wide(dimensions.r)?)?,
        ])?,
    })
}

fn verifier_costs(
    dimensions: &Dimensions,
    driver: &DriverCosts,
    small_work: u128,
) -> Result<PhaseCosts, RingResourceError> {
    let common = sum(&[
        mul(
            16,
            sum(&[
                mul(3, dimensions.length)?,
                256,
                wide(dimensions.r)?,
                mul(2, dimensions.point)?,
            ])?,
        )?,
        driver.allocation,
        5120,
    ])?;
    Ok(PhaseCosts {
        live: sum(&[common, 8192])?,
        allocation: sum(&[common, 2048, mul(6144, wide(dimensions.r)?)?])?,
        work: sum(&[
            small_work,
            mul(262_144, sum(&[wide(dimensions.r)?, 1])?)?,
        ])?,
    })
}

fn sum(values: &[u128]) -> Result<u128, RingResourceError> {
    values.iter().try_fold(0_u128, |total, &value| {
        total.checked_add(value).ok_or(RingResourceError::Overflow)
    })
}

fn mul(left: u128, right: u128) -> Result<u128, RingResourceError> {
    left.checked_mul(right).ok_or(RingResourceError::Overflow)
}

fn sub(left: u128, right: u128) -> Result<u128, RingResourceError> {
    left.checked_sub(right).ok_or(RingResourceError::Overflow)
}

fn power(exponent: usize) -> Result<u128, RingResourceError> {
    let exponent =
        u32::try_from(exponent).map_err(|_| RingResourceError::Overflow)?;
    1_u128
        .checked_shl(exponent)
        .ok_or(RingResourceError::Overflow)
}

fn wide(value: usize) -> Result<u128, RingResourceError> {
    u128::try_from(value).map_err(|_| RingResourceError::Overflow)
}

fn memory(value: u128) -> Result<usize, RingResourceError> {
    let maximum =
        u128::try_from(isize::MAX).map_err(|_| RingResourceError::Overflow)?;
    if value > maximum {
        return Err(RingResourceError::Capacity {
            actual: value,
            maximum,
        });
    }
    usize::try_from(value).map_err(|_| RingResourceError::Overflow)
}

fn work(value: u128) -> Result<usize, RingResourceError> {
    let maximum = wide(usize::MAX)?;
    if value > maximum {
        return Err(RingResourceError::Work {
            actual: value,
            maximum,
        });
    }
    usize::try_from(value).map_err(|_| RingResourceError::Overflow)
}

#[cfg(test)]
#[path = "../../testing/ring_switch/resource.rs"]
mod tests;
