use std::ffi::OsString;
use std::io::Write;
use std::mem::size_of;

use crate::component::{WitnessReport, check_default_witnesses};
use crate::error::Sha256Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecutionMode {
    Prove,
    CheckWitness,
    Help,
}

impl ExecutionMode {
    fn parse(
        mut args: impl Iterator<Item = OsString>,
    ) -> Result<Self, Sha256Error> {
        let Some(argument) = args.next() else {
            return Ok(Self::Prove);
        };
        let mode = if argument == "--check-witness" {
            Self::CheckWitness
        } else if argument == "--help" {
            Self::Help
        } else {
            return Err(Sha256Error::UnknownArgument { argument });
        };
        if let Some(argument) = args.next() {
            return Err(Sha256Error::ExtraArgument { argument });
        }
        Ok(mode)
    }
}

/// Runs the bounded SHA-256 compression component command.
///
/// # Errors
/// Returns argument, unavailable-proving, component, resource or output failures.
#[tracing::instrument(skip_all)]
pub fn run(
    args: impl Iterator<Item = OsString>,
    output: &mut impl Write,
) -> Result<(), Sha256Error> {
    match ExecutionMode::parse(args)? {
        ExecutionMode::Prove => Err(Sha256Error::ProvingUnavailable),
        ExecutionMode::CheckWitness => {
            check_default_witnesses(size_of::<ExecutionMode>())?.write(output)
        }
        ExecutionMode::Help => {
            output.write_all(
                b"SHA-256 component arguments: --check-witness | --help\n\
Default proving is unavailable until the public facade and profile are admitted.\n\
--check-witness checks three raw SHA-256 compression witnesses and Boolean relations.\n\
It does not generate or verify a proof.\n",
            )?;
            Ok(())
        }
    }
}

impl WitnessReport {
    fn write(&self, output: &mut impl Write) -> Result<(), Sha256Error> {
        writeln!(
            output,
            "Witness generation and Boolean relation checks passed for {} SHA-256 compression instances ({} rows each).",
            self.batch_size, self.rows,
        )?;
        writeln!(
            output,
            "Recorded construction/generation peak: {} accounted bytes.",
            self.accounted_peak_bytes,
        )?;
        output.write_all(b"No proof was generated or verified.\n")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn runner_requires_explicit_component_mode() -> TestResult {
        assert_eq!(
            ExecutionMode::parse(std::iter::empty())?,
            ExecutionMode::Prove
        );
        let mut output = Vec::new();
        assert!(matches!(
            run(std::iter::empty(), &mut output),
            Err(Sha256Error::ProvingUnavailable)
        ));
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn runner_rejects_unknown_and_additional_arguments() -> TestResult {
        let mut output = Vec::new();
        assert!(matches!(
            run([OsString::from("--prove")].into_iter(), &mut output),
            Err(Sha256Error::UnknownArgument { argument }) if argument == "--prove"
        ));
        for (first, expected) in [
            ("--help", ExecutionMode::Help),
            ("--check-witness", ExecutionMode::CheckWitness),
        ] {
            assert_eq!(
                ExecutionMode::parse([OsString::from(first)].into_iter())?,
                expected
            );
            assert!(matches!(
                run([OsString::from(first), OsString::from("extra")].into_iter(), &mut output),
                Err(Sha256Error::ExtraArgument { argument }) if argument == "extra"
            ));
        }
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn argument_parser_reads_at_most_two_items() -> TestResult {
        assert_eq!(
            ExecutionMode::parse(
                [OsString::from("--check-witness")].into_iter()
            )?,
            ExecutionMode::CheckWitness
        );
        let mut reads = 0;
        let arguments = std::iter::from_fn(|| {
            reads += 1;
            Some(OsString::from("--check-witness"))
        });
        assert!(matches!(
            ExecutionMode::parse(arguments),
            Err(Sha256Error::ExtraArgument { argument }) if argument == "--check-witness"
        ));
        assert_eq!(reads, 2);
        Ok(())
    }

    #[test]
    fn help_describes_component_scope() -> TestResult {
        let mut output = Vec::new();
        run([OsString::from("--help")].into_iter(), &mut output)?;
        let text = std::str::from_utf8(&output)?;
        assert!(text.starts_with(
            "SHA-256 component arguments: --check-witness | --help\n"
        ));
        assert!(text.contains("It does not generate or verify a proof."));
        Ok(())
    }

    #[test]
    fn witness_runner_executes_the_default_batch() -> TestResult {
        let mut output = Vec::new();
        run([OsString::from("--check-witness")].into_iter(), &mut output)?;
        let text = std::str::from_utf8(&output)?;
        assert!(text.starts_with(
            "Witness generation and Boolean relation checks passed for 3 SHA-256 compression instances (30464 rows each).\n"
        ));
        assert!(text.contains("Recorded construction/generation peak:"));
        assert!(text.ends_with("No proof was generated or verified.\n"));
        Ok(())
    }

    #[test]
    fn runner_preserves_output_failures() -> TestResult {
        for argument in ["--help", "--check-witness"] {
            run([OsString::from(argument)].into_iter(), &mut std::io::sink())?;
            let mut storage = [];
            assert!(matches!(
                run([OsString::from(argument)].into_iter(), &mut storage.as_mut_slice()),
                Err(Sha256Error::Output(error)) if error.kind() == std::io::ErrorKind::WriteZero
            ));
        }
        Ok(())
    }
}
