mod command;
mod component;
mod error;

pub use command::run;
pub use error::KeccakError;

#[cfg(test)]
#[path = "../../tests/keccak/support/mod.rs"]
mod test_support;
