use b_spartan::ring_switch::RingLimits;
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
    TranscriptFrameLimits,
};
use b_spartan_pcs::{
    CallerMemory, CommitmentLimits, GeometryLimits, OpeningLimits,
    TranscriptLimits,
};
use std::time::Duration;

use super::error::FixtureError;

pub(crate) const CONTRACT_HASH: &str =
    "841c2a61125278b24613ef7209d2af3ddc233eaebd9c0bed6b4cb3080d994677";
pub(crate) const FILE_CAP: usize = 1 << 20;
pub(crate) const CALLER_BYTES: usize = 64 << 20;
pub(crate) const ORACLE_BYTES: usize = 16 << 20;
pub(crate) const ORACLE_WORK: usize = 4_000_000_000;
pub(crate) const GENERATION_DEADLINE: Duration =
    Duration::from_millis(3_600_000);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Case {
    pub(crate) n: u32,
    pub(crate) mode: u8,
}

pub(crate) const CASES: [Case; 14] = [
    Case { n: 0, mode: 0 },
    Case { n: 0, mode: 1 },
    Case { n: 0, mode: 2 },
    Case { n: 1, mode: 0 },
    Case { n: 1, mode: 1 },
    Case { n: 1, mode: 2 },
    Case { n: 8, mode: 0 },
    Case { n: 8, mode: 1 },
    Case { n: 8, mode: 2 },
    Case { n: 9, mode: 0 },
    Case { n: 9, mode: 1 },
    Case { n: 9, mode: 2 },
    Case { n: 16, mode: 0 },
    Case { n: 17, mode: 0 },
];

impl Case {
    pub(crate) const fn mode_name(self) -> &'static str {
        match self.mode {
            0 => "full_field",
            1 => "mixed_zero_one",
            _ => "boundary_unit",
        }
    }
    pub(crate) fn id(self) -> String {
        format!("ring/opening-v1/n{}/{}", self.n, self.mode_name())
    }
    pub(crate) const fn elements(self) -> usize {
        1 << self.n
    }
    pub(crate) const fn prefix(self) -> usize {
        match self.mode {
            0 => 0,
            1 => {
                if self.n < 3 {
                    self.n as usize
                } else {
                    3
                }
            }
            _ => self.n as usize,
        }
    }
    pub(crate) const fn rounds(self) -> usize {
        self.n as usize - self.prefix()
    }
    pub(crate) const fn boundary(self) -> usize {
        2068 + 32 * self.rounds()
    }
    pub(crate) const fn branch(self) -> &'static str {
        match self.n {
            0..=8 => "direct",
            9..=16 => "small_recursive",
            _ => "large_recursive",
        }
    }
}

pub(crate) fn limits(case: Case) -> Result<RingLimits, FixtureError> {
    let work = work_limit()?;
    let elements = case.elements();
    Ok(RingLimits {
        layout: LayoutLimits {
            max_batch_size: elements,
            max_rows: 1,
            max_input_wires: 1,
            max_public_bits: 0,
            max_private_bits: 0,
            max_table_elements: elements
                .checked_mul(256)
                .ok_or(FixtureError::Overflow)?,
            max_table_bytes: elements
                .checked_mul(4096)
                .ok_or(FixtureError::Overflow)?,
        },
        pcs: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: elements,
                    max_row_width: 256,
                    max_encoded_rows: elements
                        .checked_mul(4)
                        .ok_or(FixtureError::Overflow)?,
                    max_tree_depth: 20,
                    max_allocation_bytes: 64 << 20,
                    max_work_units: work,
                },
                max_peak_bytes: 256 << 20,
                max_retained_bytes: 128 << 20,
                max_work_units: work,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: FILE_CAP,
                max_buffer_bytes: 2 << 20,
                max_draws: 4096,
            },
        },
        max_peak_bytes: 512 << 20,
        max_retained_bytes: 256 << 20,
        max_work_units: work,
        max_transcript_bytes: 2 << 20,
        frames: TranscriptFrameLimits {
            max_frame_bytes: 4096,
            max_frame_capacity_bytes: 8192,
        },
    })
}

pub(crate) fn shape(case: Case) -> Result<PackedShape, FixtureError> {
    Ok(PackedShape::new(
        OriginalDimensions {
            batch_size: case.elements(),
            rows: 1,
            public_bits: 0,
            private_bits: 0,
        },
        &limits(case)?.layout,
    )?)
}

fn work_limit() -> Result<usize, FixtureError> {
    usize::try_from(200_000_000_000_u64).map_err(|_| FixtureError::Overflow)
}

pub(crate) fn codec_limits() -> Result<CodecLimits, FixtureError> {
    Ok(CodecLimits {
        bytes: 64 << 20,
        allocation: 2 << 30,
        work: work_limit()?,
    })
}

pub(crate) fn budget() -> Result<CodecBudget, FixtureError> {
    Ok(CodecBudget::new(codec_limits()?))
}

pub(crate) const fn caller() -> CallerMemory {
    CallerMemory {
        live_bytes: CALLER_BYTES,
        retained_bytes: CALLER_BYTES,
    }
}

pub(crate) fn retaining(
    limits: &RingLimits,
    ring_bytes: usize,
) -> Result<CallerMemory, FixtureError> {
    let bytes = CALLER_BYTES
        .checked_add(limits.pcs.commitment.max_retained_bytes)
        .and_then(|bytes| bytes.checked_add(ring_bytes))
        .ok_or(FixtureError::Overflow)?;
    Ok(CallerMemory {
        live_bytes: bytes,
        retained_bytes: bytes,
    })
}

pub(crate) fn check_caller(storage: &[usize]) -> Result<(), FixtureError> {
    // Includes the independently bounded oracle, metadata and other input backing storage.
    let total = storage.iter().try_fold(24_usize << 20, |total, &bytes| {
        total.checked_add(bytes).ok_or(FixtureError::Overflow)
    })?;
    if total > CALLER_BYTES {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Resources,
        ));
    }
    Ok(())
}
