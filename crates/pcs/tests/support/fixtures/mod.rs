mod assets;
mod caps;
mod cuts;
mod manifest;
mod run;

use std::{collections::TryReserveError, num::ParseIntError, path::PathBuf};
use thiserror::Error;

pub(crate) use run::run;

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

fn decimal(text: &str) -> Result<usize, FixtureError> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(FixtureError::Record { line: 0 });
    }
    Ok(text.parse()?)
}

fn hex<const N: usize>(text: &str) -> Result<[u8; N], FixtureError> {
    if text.len() != N.checked_mul(2).ok_or(FixtureError::Overflow)? {
        return Err(FixtureError::Hex);
    }
    let mut output = [0; N];
    for (slot, pair) in
        output.iter_mut().zip(text.as_bytes().as_chunks::<2>().0)
    {
        *slot = nibble(pair[0])? * 16 + nibble(pair[1])?;
    }
    Ok(output)
}

fn nibble(byte: u8) -> Result<u8, FixtureError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(FixtureError::Hex),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
