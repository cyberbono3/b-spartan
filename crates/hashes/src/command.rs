use std::ffi::OsString;

use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum ArgumentError {
    #[error("unknown argument {argument:?}")]
    Unknown { argument: OsString },
    #[error("unexpected additional argument {argument:?}")]
    Extra { argument: OsString },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecutionMode {
    Prove,
    CheckWitness,
    Help,
}

impl ExecutionMode {
    pub(crate) fn parse(
        mut args: impl Iterator<Item = OsString>,
    ) -> Result<Self, ArgumentError> {
        let Some(argument) = args.next() else {
            return Ok(Self::Prove);
        };
        let mode = if argument == "--check-witness" {
            Self::CheckWitness
        } else if argument == "--help" {
            Self::Help
        } else {
            return Err(ArgumentError::Unknown { argument });
        };
        if let Some(argument) = args.next() {
            return Err(ArgumentError::Extra { argument });
        }
        Ok(mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_first_argument_stops_consumption() -> Result<(), ArgumentError> {
        let mut reads = 0;
        let args = std::iter::from_fn(|| {
            reads += 1;
            Some(OsString::from("--prove"))
        });
        assert!(matches!(
            ExecutionMode::parse(args),
            Err(ArgumentError::Unknown { argument }) if argument == "--prove"
        ));
        assert_eq!(reads, 1);
        assert_eq!(
            ExecutionMode::parse(std::iter::empty())?,
            ExecutionMode::Prove
        );
        Ok(())
    }

    #[test]
    fn accepted_modes_consume_at_most_two_arguments()
    -> Result<(), ArgumentError> {
        for (argument, expected) in [
            ("--help", ExecutionMode::Help),
            ("--check-witness", ExecutionMode::CheckWitness),
        ] {
            assert_eq!(
                ExecutionMode::parse([OsString::from(argument)].into_iter())?,
                expected
            );
            let mut reads = 0;
            let args = std::iter::from_fn(|| {
                reads += 1;
                Some(OsString::from(argument))
            });
            assert!(matches!(
                ExecutionMode::parse(args),
                Err(ArgumentError::Extra { argument: value }) if value == argument
            ));
            assert_eq!(reads, 2);
        }
        Ok(())
    }
}
