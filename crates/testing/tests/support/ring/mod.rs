pub(crate) mod config;
pub(crate) mod error;
#[path = "../../../../pcs/tests/support/fixture_format.rs"]
mod fixture_format;
mod loader;
pub(crate) mod record;
pub(crate) mod verify;

pub(crate) use error::FixtureError;
pub(crate) use loader::Corpus;
pub(crate) use record::Mutation;
pub(crate) use verify::verify;
