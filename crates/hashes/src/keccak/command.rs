use std::ffi::OsString;
use std::io::Write;
use std::mem::size_of;

use crate::keccak::component::{WitnessReport, check_default_witnesses};
use crate::keccak::error::KeccakError;

use crate::command::ExecutionMode;

/// Runs the bounded Keccak-f permutation component command.
///
/// # Errors
/// Returns argument, unavailable-proving, component, resource or output failures.
#[tracing::instrument(skip_all)]
pub fn run(
    args: impl Iterator<Item = OsString>,
    output: &mut impl Write,
) -> Result<(), KeccakError> {
    match ExecutionMode::parse(args)? {
        ExecutionMode::Prove => Err(KeccakError::ProvingUnavailable),
        ExecutionMode::CheckWitness => {
            check_default_witnesses(size_of::<ExecutionMode>())?.write(output)
        }
        ExecutionMode::Help => {
            output.write_all(
                b"Keccak-f component arguments: --check-witness | --help\n\
Default proving is unavailable until the public facade and profile are admitted.\n\
--check-witness checks one assignment containing three independent Keccak-f permutations.\n\
It does not generate or verify a proof.\n",
            )?;
            Ok(())
        }
    }
}

impl WitnessReport {
    fn write(&self, output: &mut impl Write) -> Result<(), KeccakError> {
        writeln!(
            output,
            "Witness generation and Boolean relation checks passed for {} assignment containing three Keccak-f permutations ({} rows per assignment).",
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
#[path = "../../tests/keccak/unit/command.rs"]
mod tests;
