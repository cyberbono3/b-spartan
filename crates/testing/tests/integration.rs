use b_spartan_pcs::{
    AdmissionError, CandidateGeometry, GeometryLimits, GeometryQuantity,
    LevelGeometry, ParameterError, PcsBranch, PcsProfile,
};

pub use commitment::{CommitmentScratch, CommitmentState};
use opening::tests::TestOpeningLimits as OpeningLimits;
pub use opening::{OpeningProof, OpeningWireVersion};
use resources::{
    CallerMemory, CommitmentError, CommitmentLimits, CommitmentQuantity,
};
use root::CommitmentRoot;
pub use transcript::TranscriptLimits;

mod frontend;
mod pr2_policy;
mod pr3_sumcheck;

#[path = "pcs/large.rs"]
mod large;

#[test]
#[ignore = "B1 calibration: serial, 8 GiB RSS, 4 hours, bounded runner"]
fn slow_pcs_n20() -> Result<(), Box<dyn std::error::Error>> {
    large::run_large(20)
}

#[test]
#[ignore = "B1 calibration: serial, 8 GiB RSS, 4 hours, bounded runner"]
fn slow_pcs_n22() -> Result<(), Box<dyn std::error::Error>> {
    large::run_large(22)
}

#[test]
#[ignore = "B1 resource lane: 16 GiB host, 8 GiB RSS, 4 hours"]
fn slow_pcs_n24() -> Result<(), Box<dyn std::error::Error>> {
    large::run_large(24)
}

#[test]
#[ignore = "B1 resource lane: 32 GiB host, 12 GiB RSS, 8 hours"]
fn slow_pcs_n25() -> Result<(), Box<dyn std::error::Error>> {
    large::run_large(25)
}

#[test]
#[ignore = "B1 resource lane: 96 GiB host, 64 GiB RSS, 72 hours"]
fn slow_pcs_n28() -> Result<(), Box<dyn std::error::Error>> {
    large::run_large(28)
}

#[path = "../../pcs/src/component.rs"]
pub mod component;

mod opening {
    include!("../../pcs/src/opening.rs");

    pub(crate) mod tests {
        include!("pcs/opening.rs");

        pub(crate) mod continuation {
            include!("pcs/continuation.rs");
        }

        mod fixture_checkpoints {
            include!("pcs/fixture_checkpoints.rs");
        }
    }
}

mod transcript {
    include!("../../pcs/src/transcript.rs");

    mod tests {
        include!("pcs/transcript.rs");
    }
}

mod resources {
    include!("../../pcs/src/resources.rs");
}

mod schedule {
    include!("../../pcs/src/schedule.rs");
}

mod root {
    include!("../../pcs/src/root.rs");
}

mod functional {
    include!("../../pcs/src/functional.rs");

    mod tests {
        include!("pcs/functional.rs");
    }
}

mod field {
    include!("../../pcs/src/field.rs");

    mod tests {
        include!("pcs/field.rs");
    }
}

mod commitment {
    include!("../../pcs/src/commitment.rs");

    pub(crate) mod tests {
        include!("pcs/commitment.rs");

        mod recovery {
            include!("pcs/recovery.rs");
        }
    }
}
