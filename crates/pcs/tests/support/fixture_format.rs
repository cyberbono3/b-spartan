use std::{marker::PhantomData, num::ParseIntError};
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum MetadataError {
    #[error("metadata size {actual} exceeds {maximum} at line {line}")]
    Size {
        actual: usize,
        maximum: usize,
        line: usize,
    },
    #[error("invalid metadata at line {line}, column {column}")]
    Record { line: usize, column: usize },
    #[error("invalid metadata integer at line {line}")]
    Integer {
        line: usize,
        #[source]
        source: ParseIntError,
    },
    #[error("invalid lowercase hexadecimal encoding")]
    Hex,
    #[error("metadata arithmetic overflow")]
    Overflow,
}

pub(crate) struct Records<'a, E> {
    lines: std::str::Lines<'a>,
    pub(crate) number: usize,
    error: PhantomData<E>,
}

impl<'a, E: From<MetadataError>> Records<'a, E> {
    pub(crate) fn new(text: &'a str) -> Result<Self, E> {
        if text.len() > 1 << 20 {
            return Err(MetadataError::Size {
                actual: text.len(),
                maximum: 1 << 20,
                line: 0,
            }
            .into());
        }
        if !text.ends_with('\n')
            || text.contains('\r')
            || text.starts_with('\u{feff}')
        {
            return Err(MetadataError::Record { line: 0, column: 0 }.into());
        }
        Ok(Self {
            lines: text.lines(),
            number: 0,
            error: PhantomData,
        })
    }

    pub(crate) fn next<const N: usize>(
        &mut self,
        key: &str,
    ) -> Result<[&'a str; N], E> {
        self.number += 1;
        let line = self.lines.next().ok_or(MetadataError::Record {
            line: self.number,
            column: 0,
        })?;
        if line.len() > 4096 {
            return Err(MetadataError::Size {
                actual: line.len(),
                maximum: 4096,
                line: self.number,
            }
            .into());
        }
        let mut fields = line.split('\t');
        let mut values = [""; N];
        for (column, value) in values.iter_mut().enumerate() {
            *value = fields.next().filter(|value| !value.is_empty()).ok_or(
                MetadataError::Record {
                    line: self.number,
                    column,
                },
            )?;
        }
        if values.first() != Some(&key) || fields.next().is_some() {
            return Err(MetadataError::Record {
                line: self.number,
                column: 0,
            }
            .into());
        }
        Ok(values)
    }

    pub(crate) fn fixed<const N: usize>(
        &mut self,
        expected: [&str; N],
    ) -> Result<(), E> {
        let key = expected.first().ok_or(MetadataError::Record {
            line: self.number,
            column: 0,
        })?;
        let actual = self.next::<N>(key)?;
        for (column, (actual, expected)) in
            actual.iter().zip(expected).enumerate()
        {
            if *actual != expected {
                return Err(MetadataError::Record {
                    line: self.number,
                    column,
                }
                .into());
            }
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<(), E> {
        if self.lines.next().is_some() {
            return Err(MetadataError::Record {
                line: self.number + 1,
                column: 0,
            }
            .into());
        }
        Ok(())
    }
}

pub(crate) fn decimal(text: &str, line: usize) -> Result<usize, MetadataError> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(MetadataError::Record { line, column: 0 });
    }
    text.parse()
        .map_err(|source| MetadataError::Integer { line, source })
}

pub(crate) fn hex<const N: usize>(
    text: &str,
) -> Result<[u8; N], MetadataError> {
    if text.len() != N.checked_mul(2).ok_or(MetadataError::Overflow)? {
        return Err(MetadataError::Hex);
    }
    let mut output = [0; N];
    for (slot, pair) in
        output.iter_mut().zip(text.as_bytes().as_chunks::<2>().0)
    {
        *slot = nibble(pair[0])? * 16 + nibble(pair[1])?;
    }
    Ok(output)
}

fn nibble(byte: u8) -> Result<u8, MetadataError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(MetadataError::Hex),
    }
}
