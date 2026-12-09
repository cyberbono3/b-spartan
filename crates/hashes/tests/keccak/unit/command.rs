use super::*;
use crate::keccak::test_support::TestResult;

#[test]
fn runner_requires_explicit_component_mode() -> TestResult {
    assert_eq!(
        ExecutionMode::parse(std::iter::empty())?,
        ExecutionMode::Prove
    );
    let mut output = Vec::new();
    assert!(matches!(
        run(std::iter::empty(), &mut output),
        Err(KeccakError::ProvingUnavailable)
    ));
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn runner_rejects_unknown_and_additional_arguments() -> TestResult {
    let mut output = Vec::new();
    assert!(matches!(
        run([OsString::from("--prove")].into_iter(), &mut output),
        Err(KeccakError::UnknownArgument { argument }) if argument == "--prove"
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
            Err(KeccakError::ExtraArgument { argument }) if argument == "extra"
        ));
    }
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn argument_parser_reads_at_most_two_items() -> TestResult {
    let mut reads = 0;
    let arguments = std::iter::from_fn(|| {
        reads += 1;
        Some(OsString::from("--check-witness"))
    });
    let error = ExecutionMode::parse(arguments)
        .map_err(KeccakError::from)
        .err()
        .ok_or("additional arguments were accepted")?;
    assert!(matches!(
        error,
        KeccakError::ExtraArgument { argument } if argument == "--check-witness"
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
        "Keccak-f component arguments: --check-witness | --help\n"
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
        "Witness generation and Boolean relation checks passed for 1 assignment containing three Keccak-f permutations (115200 rows per assignment).\n"
    ));
    assert!(text.contains("Recorded construction/generation peak:"));
    assert!(text.ends_with("No proof was generated or verified.\n"));
    Ok(())
}

#[test]
fn runner_preserves_output_failures() -> TestResult {
    for argument in ["--help", "--check-witness"] {
        let mut storage = [];
        let error = run(
            [OsString::from(argument)].into_iter(),
            &mut storage.as_mut_slice(),
        )
        .err()
        .ok_or("output failure was not returned")?;
        assert!(matches!(
            error,
            KeccakError::Output(error) if error.kind() == std::io::ErrorKind::WriteZero
        ));
    }
    Ok(())
}
