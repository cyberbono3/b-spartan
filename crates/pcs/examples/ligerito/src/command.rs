use std::ffi::{OsStr, OsString};
use std::io::Write;

use super::error::DemoError;

pub(super) const MAX_VARIABLES: u32 = 17;
const HELP: &[u8] = b"Usage: ligerito --component [--num-variables N]\n\
       ligerito --help\n\
N is decimal, from 0 through 17 (default 9).\n\
Experimental non-ZK PCS component demonstration. Runtime profile unapproved.\n\
This is not a composed Boolean R1CS proof or a security claim.\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Dimension(u32);

impl Dimension {
    pub(super) fn new(variables: u32) -> Result<Self, DemoError> {
        if variables > MAX_VARIABLES {
            return Err(DemoError::UnsupportedDimension { variables });
        }
        Ok(Self(variables))
    }

    pub(super) const fn variables(self) -> u32 {
        self.0
    }
}

impl TryFrom<&OsStr> for Dimension {
    type Error = DemoError;

    fn try_from(value: &OsStr) -> Result<Self, Self::Error> {
        let text = value.to_str().ok_or(DemoError::InvalidDimension)?;
        if text.is_empty()
            || text.len() > 2
            || !text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(DemoError::InvalidDimension);
        }
        let variables =
            text.parse().map_err(|_| DemoError::InvalidDimension)?;
        Self::new(variables)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Command {
    Help,
    Component(Dimension),
}

struct Arguments<I> {
    input: I,
    count: usize,
}

impl<I: Iterator<Item = OsString>> Arguments<I> {
    fn next(&mut self) -> Result<Option<OsString>, DemoError> {
        let Some(argument) = self.input.next() else {
            return Ok(None);
        };
        self.count += 1;
        if self.count > 3 {
            return Err(DemoError::ArgumentCount);
        }
        let bytes = argument.len();
        if bytes > 32 {
            return Err(DemoError::ArgumentLength { bytes });
        }
        Ok(Some(argument))
    }
}

impl Command {
    pub(super) fn parse(
        input: impl Iterator<Item = OsString>,
    ) -> Result<Self, DemoError> {
        let mut arguments = Arguments { input, count: 0 };
        let mut component = false;
        let mut dimension = None;
        while let Some(argument) = arguments.next()? {
            match argument.to_str() {
                Some("--help") => {
                    if arguments.count != 1 || arguments.next()?.is_some() {
                        return Err(DemoError::HelpMustBeStandalone);
                    }
                    return Ok(Self::Help);
                }
                Some("--component") => {
                    if component {
                        return Err(DemoError::DuplicateComponent);
                    }
                    component = true;
                }
                Some("--num-variables") => {
                    if dimension.is_some() {
                        return Err(DemoError::DuplicateDimension);
                    }
                    let value =
                        arguments.next()?.ok_or(DemoError::MissingDimension)?;
                    dimension = Some(Dimension::try_from(value.as_os_str())?);
                }
                _ => return Err(DemoError::UnexpectedArgument),
            }
        }
        if !component {
            return Err(DemoError::ComponentRequired);
        }
        Ok(Self::Component(dimension.unwrap_or(Dimension(9))))
    }
}

pub(super) fn write_help(output: &mut impl Write) -> Result<(), DemoError> {
    output.write_all(HELP)?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
#[path = "../tests/command.rs"]
mod tests;
