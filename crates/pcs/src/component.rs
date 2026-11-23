//! Checked PCS component conformance, separate from application profile admission.

#[cfg(feature = "prover")]
pub use crate::commitment::{
    commit_component as commit, open_component as open,
};
pub use crate::opening::verify_component as verify;
pub use crate::opening::wire::{
    decode_from, encode_into, encoded_len, maximum_encoded_len,
};
