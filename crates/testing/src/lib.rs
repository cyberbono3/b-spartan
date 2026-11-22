#![cfg_attr(
    feature = "prover",
    doc = include_str!("../tests/pcs/ownership.md")
)]
#[cfg(feature = "prover")]
mod reference;

#[cfg(feature = "prover")]
pub use reference::{ReferenceChallenger, ReferenceError};
