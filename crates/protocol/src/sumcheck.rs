#[cfg(feature = "prover")]
mod algebra;
mod driver;
mod error;
mod resources;
#[cfg(feature = "prover")]
mod scratch;
mod tables;
mod transcript;
mod types;
mod wire;

#[cfg(all(test, feature = "prover"))]
#[path = "../testing/envelope/synthetic.rs"]
pub(crate) mod envelope_fixture;

#[cfg(feature = "prover")]
pub use driver::prove_reduction;
#[cfg(feature = "prover")]
pub(crate) use driver::prove_reduction_with_claim;
pub use driver::verify_reduction;
pub use error::{SpartanError, SpartanPart, SpartanQuantity, SpartanStage};
#[cfg(feature = "prover")]
pub(crate) use scratch::ReductionScratch;
#[cfg(feature = "prover")]
pub(crate) use types::LiveReduction;
pub use types::{SpartanLimits, SpartanProof, SpartanRequest, WitnessClaim};
