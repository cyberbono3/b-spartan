#[cfg(feature = "prover")]
mod algebra;
mod driver;
mod error;
mod resources;
mod tables;
mod transcript;
mod types;
#[cfg(test)]
mod wire;

#[cfg(all(test, feature = "prover"))]
#[path = "../testing/envelope/synthetic.rs"]
pub(crate) mod envelope_fixture;

#[cfg(feature = "prover")]
pub use driver::prove_reduction;
pub use driver::verify_reduction;
pub use error::{SpartanError, SpartanPart, SpartanQuantity, SpartanStage};
pub use types::{SpartanLimits, SpartanProof, SpartanRequest, WitnessClaim};
