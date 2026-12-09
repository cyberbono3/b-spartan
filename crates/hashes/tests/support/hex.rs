use std::num::ParseIntError;
use std::str::Utf8Error;

use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum HexError {
    #[error("fixture hex size overflow")]
    Overflow,
    #[error("fixture hex length {actual} does not match {expected}")]
    Length { actual: usize, expected: usize },
    #[error("fixture hex contains non-ASCII data at byte {offset}")]
    NonAscii { offset: usize },
    #[error("fixture hex contains invalid digit {byte} at byte {offset}")]
    Digit { offset: usize, byte: u8 },
    #[error(transparent)]
    Utf8(#[from] Utf8Error),
    #[error(transparent)]
    InvalidHex(#[from] ParseIntError),
}

struct CheckedHex<'a> {
    text: &'a str,
}

impl<'a> CheckedHex<'a> {
    fn new(text: &'a str, output_len: usize) -> Result<Self, HexError> {
        let expected = output_len.checked_mul(2).ok_or(HexError::Overflow)?;
        if text.len() != expected {
            return Err(HexError::Length {
                actual: text.len(),
                expected,
            });
        }
        if let Some(offset) = text.bytes().position(|byte| !byte.is_ascii()) {
            return Err(HexError::NonAscii { offset });
        }
        if let Some((offset, byte)) = text
            .bytes()
            .enumerate()
            .find(|(_, byte)| !byte.is_ascii_hexdigit())
        {
            return Err(HexError::Digit { offset, byte });
        }
        Ok(Self { text })
    }
}

#[derive(Debug)]
pub(crate) struct HexBytes<const N: usize>([u8; N]);

impl<const N: usize> TryFrom<&str> for HexBytes<N> {
    type Error = HexError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let checked = CheckedHex::new(text, N)?;
        let mut bytes = [0; N];
        for (byte, digits) in bytes
            .iter_mut()
            .zip(checked.text.as_bytes().as_chunks::<2>().0)
        {
            *byte = u8::from_str_radix(std::str::from_utf8(digits)?, 16)?;
        }
        Ok(Self(bytes))
    }
}

impl<const N: usize> From<HexBytes<N>> for [u8; N] {
    fn from(value: HexBytes<N>) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_bytes_accept_upper_lower_and_mixed_case() -> Result<(), HexError> {
        for text in ["00017f80ffabcdef", "00017F80FFABCDEF", "00017f80fFaBcDeF"]
        {
            let bytes: [u8; 8] = HexBytes::try_from(text)?.into();
            assert_eq!(bytes, [0, 1, 127, 128, 255, 171, 205, 239]);
        }
        let empty: [u8; 0] = HexBytes::try_from("")?.into();
        assert_eq!(empty, []);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests return Result."
    )]
    fn wrong_odd_and_overlong_lengths_are_rejected() -> Result<(), HexError> {
        for text in ["", "0", "000", "0000"] {
            assert!(matches!(
                HexBytes::<1>::try_from(text),
                Err(HexError::Length { actual, expected: 2 })
                    if actual == text.len()
            ));
        }
        assert!(matches!(
            CheckedHex::new("", usize::MAX),
            Err(HexError::Overflow)
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests return Result."
    )]
    fn non_ascii_and_invalid_digits_remain_distinct() -> Result<(), HexError> {
        assert!(matches!(
            HexBytes::<1>::try_from("é"),
            Err(HexError::NonAscii { offset: 0 })
        ));
        assert!(matches!(
            HexBytes::<2>::try_from("0é0"),
            Err(HexError::NonAscii { offset: 1 })
        ));
        for (text, expected_offset, expected_byte) in [
            ("0g", 1, b'g'),
            ("-1", 0, b'-'),
            ("+1", 0, b'+'),
            (" 1", 0, b' '),
        ] {
            assert!(matches!(
                HexBytes::<1>::try_from(text),
                Err(HexError::Digit { offset, byte })
                    if offset == expected_offset && byte == expected_byte
            ));
        }
        Ok(())
    }
}
