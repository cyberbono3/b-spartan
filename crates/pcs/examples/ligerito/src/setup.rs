use b_spartan_core::{
    BinaryField128, CodecBudget, CodecLimits, CodecResource,
    CryptographicHasher, Keccak256Hash, LayoutLimits, OriginalDimensions,
    PackedClaim, PackedShape, TowerBytes,
};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, CommitmentLimits, CommitmentRequest,
    CommitmentRoot, GeometryLimits, OpeningLimits, OpeningRequest,
    OpeningWireVersion, PcsProfile, TranscriptLimits,
};
use p3_multilinear_util::poly::Poly;

use super::command::{Dimension, MAX_VARIABLES};
use super::error::DemoError;

const PROFILE: PcsProfile = PcsProfile::LigeritoNativeGf128ExtensionV2;
const STRUCTURAL_BYTES: usize = 16_384;
const TABLE_DOMAIN: &[u8; 30] = b"b-spartan/pcs-example/table/v1";
const POINT_DOMAIN: &[u8; 30] = b"b-spartan/pcs-example/point/v1";

pub(super) struct Demo {
    dimension: Dimension,
    shape: PackedShape,
    geometry: CandidateGeometry,
    limits: OpeningLimits,
}

impl Demo {
    pub(super) fn new(dimension: Dimension) -> Result<Self, DemoError> {
        let elements = power_of_two(dimension.variables())?;
        let limits = opening_limits(dimension)?;
        let geometry =
            CandidateGeometry::new(elements, &limits.commitment.geometry)?;
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size: elements,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &LayoutLimits {
                max_batch_size: power_of_two(MAX_VARIABLES)?,
                max_rows: 1,
                max_input_wires: 1,
                max_public_bits: 0,
                max_private_bits: 0,
                max_table_elements: power_of_two(25)?,
                max_table_bytes: power_of_two(29)?,
            },
        )?;
        if shape.dimensions().packed_elements != geometry.packed_elements()
            || shape.dimensions().n_p != dimension.variables()
        {
            return Err(DemoError::ShapeMismatch);
        }
        Ok(Self {
            dimension,
            shape,
            geometry,
            limits,
        })
    }

    pub(super) const fn variables(&self) -> u32 {
        self.dimension.variables()
    }

    pub(super) const fn shape(&self) -> &PackedShape {
        &self.shape
    }

    pub(super) const fn geometry(&self) -> &CandidateGeometry {
        &self.geometry
    }

    pub(super) fn table(
        &self,
        budget: &mut CodecBudget,
    ) -> Result<Vec<BinaryField128>, DemoError> {
        let count = self.geometry.packed_elements();
        self.memory(bytes_for(count)?, 0)?;
        budget.charge(CodecResource::Work, product(count, 256)?)?;
        let mut table =
            budget.allocate(u64_size(count)?, 1 << MAX_VARIABLES)?;
        self.memory(capacity_bytes(&table)?, 0)?;
        for index in 0..count {
            table.push(derived_value(TABLE_DOMAIN, u64_size(index)?));
        }
        Ok(table)
    }

    pub(super) fn point(
        &self,
        table_bytes: usize,
        budget: &mut CodecBudget,
    ) -> Result<Vec<BinaryField128>, DemoError> {
        let count = usize::try_from(self.dimension.variables())
            .map_err(|_| DemoError::SizeOverflow)?;
        self.check_overlap(table_bytes, bytes_for(count)?)?;
        budget.charge(CodecResource::Work, product(count, 256)?)?;
        let mut point =
            budget.allocate(u64_size(count)?, u64::from(MAX_VARIABLES))?;
        self.check_overlap(table_bytes, capacity_bytes(&point)?)?;
        for index in 0..count {
            let bytes = match index {
                0 => [0; 16],
                1 => 1_u128.to_le_bytes(),
                _ => {
                    let mut bytes: [u8; 16] = TowerBytes::from(derived_value(
                        POINT_DOMAIN,
                        u64_size(index)?,
                    ))
                    .into();
                    bytes[0] |= 2;
                    bytes
                }
            };
            point.push(BinaryField128::from(TowerBytes::from(bytes)));
        }
        Ok(point)
    }

    pub(super) fn polynomial(
        &self,
        table: Vec<BinaryField128>,
    ) -> Result<Poly<BinaryField128>, DemoError> {
        let expected = self.geometry.packed_elements();
        let actual = table.len();
        if actual != expected || !actual.is_power_of_two() {
            return Err(DemoError::TableLength { expected, actual });
        }
        Ok(Poly::new(table))
    }

    pub(super) fn memory(
        &self,
        table_bytes: usize,
        point_bytes: usize,
    ) -> Result<CallerMemory, DemoError> {
        let retained_bytes = sum(table_bytes, point_bytes)?;
        let live_bytes = sum(STRUCTURAL_BYTES, retained_bytes)?;
        let limit = self.limits.commitment.max_peak_bytes;
        if live_bytes > limit {
            return Err(DemoError::CurrentMemory {
                actual: live_bytes,
                limit,
            });
        }
        let limit = self.limits.commitment.max_retained_bytes;
        if retained_bytes > limit {
            return Err(DemoError::CurrentRetained {
                actual: retained_bytes,
                limit,
            });
        }
        Ok(CallerMemory {
            live_bytes,
            retained_bytes,
        })
    }

    fn check_overlap(
        &self,
        table_bytes: usize,
        point_bytes: usize,
    ) -> Result<(), DemoError> {
        let caller = self.memory(table_bytes, point_bytes)?;
        let actual =
            sum(caller.live_bytes, self.limits.commitment.max_retained_bytes)?;
        let limit = self.limits.commitment.max_peak_bytes;
        if actual > limit {
            return Err(DemoError::CurrentMemory { actual, limit });
        }
        Ok(())
    }

    pub(super) fn commitment_request<'a>(
        &'a self,
        table: &'a [BinaryField128],
        table_bytes: usize,
    ) -> Result<CommitmentRequest<'a>, DemoError> {
        Ok(CommitmentRequest {
            caller_memory: self.memory(table_bytes, 0)?,
            profile: PROFILE,
            geometry: &self.geometry,
            table,
            limits: &self.limits.commitment,
        })
    }

    pub(super) fn request<'a>(
        &'a self,
        root: CommitmentRoot,
        claim: &'a PackedClaim<'a>,
        point_bytes: usize,
    ) -> Result<OpeningRequest<'a>, DemoError> {
        Ok(OpeningRequest {
            wire_version: OpeningWireVersion::V1,
            caller_memory: self.memory(0, point_bytes)?,
            profile: PROFILE,
            geometry: &self.geometry,
            root,
            claim,
            limits: &self.limits,
        })
    }
}

fn power_of_two(exponent: u32) -> Result<usize, DemoError> {
    let value = 1_u64.checked_shl(exponent).ok_or(DemoError::SizeOverflow)?;
    usize::try_from(value).map_err(|_| DemoError::SizeOverflow)
}

fn sum(left: usize, right: usize) -> Result<usize, DemoError> {
    left.checked_add(right).ok_or(DemoError::SizeOverflow)
}

fn product(left: usize, right: usize) -> Result<usize, DemoError> {
    left.checked_mul(right).ok_or(DemoError::SizeOverflow)
}

fn u64_size(value: usize) -> Result<u64, DemoError> {
    u64::try_from(value).map_err(|_| DemoError::SizeOverflow)
}

fn bytes_for(elements: usize) -> Result<usize, DemoError> {
    product(elements, size_of::<BinaryField128>())
}

pub(super) fn capacity_bytes(
    values: &Vec<BinaryField128>,
) -> Result<usize, DemoError> {
    bytes_for(values.capacity())
}

fn opening_limits(dimension: Dimension) -> Result<OpeningLimits, DemoError> {
    Ok(OpeningLimits {
        commitment: CommitmentLimits {
            geometry: GeometryLimits {
                max_packed_elements: power_of_two(MAX_VARIABLES)?,
                max_row_width: 256,
                max_encoded_rows: 2048,
                max_tree_depth: 11,
                max_allocation_bytes: power_of_two(24)?,
                max_work_units: power_of_two(20)?,
            },
            max_peak_bytes: power_of_two(27)?,
            max_retained_bytes: power_of_two(26)?,
            max_work_units: power_of_two(38)?,
        },
        transcript: TranscriptLimits {
            max_frame_bytes: 8192,
            max_buffer_bytes: 65_536,
            max_draws: if dimension.variables() <= 8 {
                0
            } else {
                16_384
            },
        },
    })
}

pub(super) fn attempt_budget() -> Result<CodecBudget, DemoError> {
    Ok(CodecBudget::new(CodecLimits {
        bytes: power_of_two(24)?,
        allocation: power_of_two(29)?,
        work: power_of_two(38)?,
    }))
}

fn derived_value(domain: &[u8; 30], index: u64) -> BinaryField128 {
    let mut message = [0; 39];
    message[..30].copy_from_slice(domain);
    message[31..].copy_from_slice(&index.to_le_bytes());
    let digest = Keccak256Hash.hash_slice(&message);
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    TowerBytes::from(bytes).into()
}

pub(super) fn evaluate(
    mut polynomial: Poly<BinaryField128>,
    point: &[BinaryField128],
    budget: &mut CodecBudget,
) -> Result<BinaryField128, DemoError> {
    let expected = polynomial.num_variables();
    if point.len() != expected {
        return Err(DemoError::PointLength {
            expected,
            actual: point.len(),
        });
    }
    let pairs = polynomial
        .num_evals()
        .checked_sub(1)
        .ok_or(DemoError::Nonconstant)?;
    budget.charge(CodecResource::Work, product(pairs, 3)?)?;
    for coordinate in point {
        polynomial.fix_prefix_var_mut(*coordinate);
    }
    polynomial.as_constant().ok_or(DemoError::Nonconstant)
}

#[cfg(test)]
#[path = "../tests/setup.rs"]
mod tests;
