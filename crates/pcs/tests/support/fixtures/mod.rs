mod assets;
mod caps;
mod cuts;
#[path = "../fixture_data.rs"]
mod fixture_data;
#[path = "../fixture_format.rs"]
mod fixture_format;
#[path = "../fixture_outcome.rs"]
mod fixture_outcome;
mod manifest;
mod run;

use std::{collections::TryReserveError, num::ParseIntError, path::PathBuf};
use thiserror::Error;

pub(crate) use run::{run, run_stress};

const FILE_CAP: usize = 1 << 20;
const CORPUS_CAP: usize = 1 << 26;
const DIMENSIONS: [usize; 6] = [0, 1, 8, 9, 16, 17];
const MODES: [&str; 3] = ["full_field", "mixed_zero_one", "boundary_unit"];

#[derive(Debug, Error)]
enum FixtureError {
    #[error("fixture I/O failed at {path:?}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("fixture size {actual} exceeds {maximum}")]
    Size { actual: u64, maximum: usize },
    #[error("invalid fixture record {line}")]
    Record { line: usize },
    #[error("invalid fixture hexadecimal bytes")]
    Hex,
    #[error("invalid fixture integer")]
    Integer(#[from] ParseIntError),
    #[error("fixture allocation failed")]
    Allocation(#[from] TryReserveError),
    #[error("fixture text is not UTF-8")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("fixture asset is not confined: {path:?}")]
    Path { path: PathBuf },
    #[error("fixture digest mismatch: {path:?}")]
    Hash { path: PathBuf },
    #[error("fixture context mismatch for {case}")]
    Context { case: String },
    #[error("fixture outcome mismatch for {case}")]
    Outcome { case: String },
    #[error("fixture arithmetic overflow")]
    Overflow,
}

impl From<fixture_format::MetadataError> for FixtureError {
    fn from(error: fixture_format::MetadataError) -> Self {
        match error {
            fixture_format::MetadataError::Size { line, .. }
            | fixture_format::MetadataError::Record { line, .. } => {
                Self::Record { line }
            }
            fixture_format::MetadataError::Integer { source, .. } => {
                Self::Integer(source)
            }
            fixture_format::MetadataError::Hex => Self::Hex,
            fixture_format::MetadataError::Overflow => Self::Overflow,
        }
    }
}

fn decimal(text: &str) -> Result<usize, FixtureError> {
    Ok(fixture_format::decimal(text, 0)?)
}

fn hex<const N: usize>(text: &str) -> Result<[u8; N], FixtureError> {
    Ok(fixture_format::hex(text)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_mutation_families_preserve_valid_fixture_recovery()
    -> Result<(), Box<dyn std::error::Error>> {
        run_stress(2)
    }

    #[test]
    fn canonical_numbers_and_hex_reject_alternate_encodings()
    -> Result<(), FixtureError> {
        assert_eq!(decimal("0")?, 0);
        assert_eq!(decimal("131072")?, 131_072);
        for invalid in ["", "00", "01", "+1", " 1", "1 ", "-1"] {
            assert!(matches!(
                decimal(invalid),
                Err(FixtureError::Record { .. })
            ));
        }
        assert!(matches!(
            decimal("99999999999999999999999999"),
            Err(FixtureError::Integer(_))
        ));
        assert_eq!(hex::<2>("00ff")?, [0, 255]);
        for invalid in ["00FF", "00fg", "0ff", "000ff"] {
            assert!(matches!(hex::<2>(invalid), Err(FixtureError::Hex)));
        }
        Ok(())
    }
}
