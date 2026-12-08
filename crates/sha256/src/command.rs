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
#[path = "../tests/unit/command.rs"]
mod tests;
