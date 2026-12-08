use std::io;

use super::*;
use crate::command::{Dimension, write_help};
use crate::test_support::TestResult;

#[test]
fn help_and_verified_report_propagate_output_errors() -> TestResult {
    let mut help_output = Vec::new();
    write_help(&mut help_output)?;
    let help = std::str::from_utf8(&help_output)?;
    assert!(help.contains("--component"));
    assert!(help.contains("Runtime profile unapproved"));
    let setup = Demo::new(Dimension::new(9)?)?;
    let report = VerifiedReport {
        demo: &setup,
        commitment: Duration::ZERO,
        opening: Duration::ZERO,
        verification: Duration::ZERO,
        proof_bytes: 123,
        caller_bytes: setup.memory(0, 0)?.live_bytes,
    };
    let mut output = Vec::new();
    report.write(&mut output)?;
    let text = std::str::from_utf8(&output)?;
    assert!(text.contains("SmallRecursive"));
    assert!(text.contains("distinct queries 160"));
    assert!(text.contains("123 (excludes expected context)"));
    assert!(text.contains(
        "Component verification succeeded against the original root"
    ));
    assert!(
        matches!(report.write(&mut [].as_mut_slice()), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::WriteZero)
    );
    assert!(
        matches!(write_help(&mut [].as_mut_slice()), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::WriteZero)
    );
    assert!(
        matches!(report.write(&mut FlushFailure), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
    );
    assert!(
        matches!(write_help(&mut FlushFailure), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
    );
    Ok(())
}

struct FlushFailure;

impl Write for FlushFailure {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}
