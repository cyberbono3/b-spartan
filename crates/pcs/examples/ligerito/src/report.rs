use std::io::Write;
use std::time::Duration;

use super::error::DemoError;
use super::setup::Demo;

pub(super) struct VerifiedReport<'a> {
    pub(super) demo: &'a Demo,
    pub(super) commitment: Duration,
    pub(super) opening: Duration,
    pub(super) verification: Duration,
    pub(super) proof_bytes: usize,
    pub(super) caller_bytes: usize,
}

impl VerifiedReport<'_> {
    pub(super) fn write(
        &self,
        output: &mut impl Write,
    ) -> Result<(), DemoError> {
        writeln!(
            output,
            "Experimental non-ZK PCS component; runtime profile unapproved."
        )?;
        writeln!(
            output,
            "No composed Boolean R1CS proof or security level is claimed."
        )?;
        writeln!(
            output,
            "Dimension: {}; P: {}; branch: {:?}",
            self.demo.variables(),
            self.demo.geometry().packed_elements(),
            self.demo.geometry().branch()
        )?;
        for (index, level) in self.demo.geometry().levels().iter().enumerate() {
            writeln!(
                output,
                "Level {index}: fold {}; distinct queries {}; encoded rows {}",
                level.fold_variables, level.queries, level.encoded_rows
            )?;
        }
        writeln!(
            output,
            "Terminal elements: {}",
            self.demo.geometry().terminal_elements()
        )?;
        writeln!(
            output,
            "Commitment: {:?}; opening: {:?}; verification: {:?}",
            self.commitment, self.opening, self.verification
        )?;
        writeln!(
            output,
            "Exact V1 component proof bytes: {} (excludes expected context)",
            self.proof_bytes
        )?;
        writeln!(
            output,
            "Verification caller storage: {} bytes (capacity plus structural allowance)",
            self.caller_bytes
        )?;
        writeln!(
            output,
            "Component verification succeeded against the original root."
        )?;
        output.flush()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/report.rs"]
mod tests;
