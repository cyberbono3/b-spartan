use super::GeneratorError;

pub(crate) const SEED: u128 = 0x00b1_2026_1117;
pub(crate) const CONTRACT_HASH: &str =
    "dbe5dd20e898bf600b8f5318331d72ac89362c68cde5a149e5c7ed7a343d6558";
pub(crate) const DIMENSIONS: [u32; 6] = [0, 1, 8, 9, 16, 17];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    FullField,
    MixedZeroOne,
    BoundaryUnit,
}

impl Mode {
    pub(crate) const ALL: [Self; 3] =
        [Self::FullField, Self::MixedZeroOne, Self::BoundaryUnit];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::FullField => "full_field",
            Self::MixedZeroOne => "mixed_zero_one",
            Self::BoundaryUnit => "boundary_unit",
        }
    }

    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::FullField => 0,
            Self::MixedZeroOne => 1,
            Self::BoundaryUnit => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Case {
    variables: u32,
    mode: Mode,
}

impl Case {
    pub(crate) fn new(
        variables: u32,
        mode: Mode,
    ) -> Result<Self, GeneratorError> {
        if !DIMENSIONS.contains(&variables) {
            return Err(GeneratorError::Record { line: 0, column: 2 });
        }
        Ok(Self { variables, mode })
    }

    pub(crate) const fn variables(self) -> u32 {
        self.variables
    }
    pub(crate) const fn mode(self) -> Mode {
        self.mode
    }
    pub(crate) fn elements(self) -> usize {
        1_usize << self.variables
    }
    pub(crate) fn id(self) -> String {
        format!("pcs/opening-v1/n{}/{}", self.variables, self.mode.name())
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| {
            [
                char::from(DIGITS[usize::from(b >> 4)]),
                char::from(DIGITS[usize::from(b & 15)]),
            ]
        })
        .collect()
}

pub(crate) fn parse_hex<const N: usize>(
    text: &str,
) -> Result<[u8; N], GeneratorError> {
    if text.len() != N.checked_mul(2).ok_or(GeneratorError::Overflow)? {
        return Err(GeneratorError::Hex);
    }
    let mut bytes = [0; N];
    for (slot, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0)
    {
        let digit = |b| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(GeneratorError::Hex),
        };
        *slot = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Ok(bytes)
}

pub(crate) fn decimal(
    text: &str,
    line: usize,
) -> Result<usize, GeneratorError> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(GeneratorError::Record { line, column: 0 });
    }
    text.parse()
        .map_err(|source| GeneratorError::Integer { line, source })
}
