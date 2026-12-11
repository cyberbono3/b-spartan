mod circuit;
mod error;
mod evaluation;
mod resources;
mod statement;
mod wire;

pub use circuit::{
    Circuit, CircuitDimensions, CircuitInput, MatrixId, SparseEntry,
};
pub use error::{FrontendError, FrontendQuantity};
pub use evaluation::MatrixPoint;
pub use resources::FrontendLimits;
#[cfg(feature = "prover")]
pub(crate) use statement::PackingMemory;
pub use statement::{BatchIdentity, Statement, StatementInput, WitnessBatch};
pub use wire::CircuitDigest;
