use b_spartan_pcs::{OpeningError, OpeningPart};

use super::fixture_format::{MetadataError, decimal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expected {
    Accept,
    DirectRoot,
    DirectValue,
    Sumcheck,
    Authentication(usize),
    Siblings { expected: usize, actual: usize },
}

impl From<Expected> for String {
    fn from(expected: Expected) -> Self {
        match expected {
            Expected::Accept => "accept".into(),
            Expected::DirectRoot => "DirectRoot".into(),
            Expected::DirectValue => "DirectValue".into(),
            Expected::Sumcheck => "Sumcheck:0:0".into(),
            Expected::Authentication(level) => {
                format!("Authentication:{level}")
            }
            Expected::Siblings { expected, actual } => {
                format!("Count:Siblings:{expected}:{actual}")
            }
        }
    }
}

impl TryFrom<&str> for Expected {
    type Error = MetadataError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        match text {
            "accept" => Ok(Self::Accept),
            "DirectRoot" => Ok(Self::DirectRoot),
            "DirectValue" => Ok(Self::DirectValue),
            "Sumcheck:0:0" => Ok(Self::Sumcheck),
            _ => Self::coordinates(text),
        }
    }
}

impl Expected {
    fn coordinates(text: &str) -> Result<Self, MetadataError> {
        if let Some(level) = text.strip_prefix("Authentication:") {
            return Ok(Self::Authentication(decimal(level, 0)?));
        }
        if let Some(counts) = text.strip_prefix("Count:Siblings:") {
            let (expected, actual) = counts
                .split_once(':')
                .ok_or(MetadataError::Record { line: 0, column: 0 })?;
            return Ok(Self::Siblings {
                expected: decimal(expected, 0)?,
                actual: decimal(actual, 0)?,
            });
        }
        Err(MetadataError::Record { line: 0, column: 0 })
    }

    pub(crate) const fn checkpoint(self, direct: bool) -> &'static str {
        match self {
            Self::Accept if direct => "pcs.direct",
            Self::Accept => "pcs.terminal",
            Self::DirectRoot | Self::DirectValue => "pcs.direct",
            Self::Sumcheck => "pcs.round",
            Self::Authentication(_) | Self::Siblings { .. } => "pcs.queries",
        }
    }

    pub(crate) fn matches(self, result: &Result<(), OpeningError>) -> bool {
        match (self, result) {
            (Self::Accept, Ok(()))
            | (Self::DirectRoot, Err(OpeningError::DirectRoot))
            | (Self::DirectValue, Err(OpeningError::DirectValue))
            | (
                Self::Sumcheck,
                Err(OpeningError::Sumcheck { level: 0, round: 0 }),
            ) => true,
            (
                Self::Authentication(expected),
                Err(OpeningError::Authentication { level }),
            ) => expected == *level,
            (
                Self::Siblings { expected, actual },
                Err(OpeningError::Count {
                    part: OpeningPart::Siblings,
                    expected: found_expected,
                    actual: found_actual,
                }),
            ) => expected == *found_expected && actual == *found_actual,
            _ => false,
        }
    }
}
