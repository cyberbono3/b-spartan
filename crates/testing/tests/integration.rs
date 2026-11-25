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
mod pr4_ring;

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
