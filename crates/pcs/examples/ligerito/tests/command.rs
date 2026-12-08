use super::*;
use crate::test_support::TestResult;

fn parse(arguments: &[&str]) -> Result<Command, DemoError> {
    Command::parse(arguments.iter().map(OsString::from))
}

#[test]
fn command_accepts_explicit_mode_help_and_option_order() -> TestResult {
    assert_eq!(parse(&["--help"])?, Command::Help);
    assert_eq!(parse(&["--component"])?, Command::Component(Dimension(9)));
    for arguments in [
        ["--component", "--num-variables", "0"],
        ["--num-variables", "0", "--component"],
    ] {
        assert_eq!(parse(&arguments)?, Command::Component(Dimension(0)));
    }
    assert_eq!(
        parse(&["--component", "--num-variables", "17"])?,
        Command::Component(Dimension(17))
    );
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn command_rejects_missing_modes_and_duplicate_flags() -> TestResult {
    for args in [&[][..], &["--num-variables", "2"][..]] {
        assert!(matches!(parse(args), Err(DemoError::ComponentRequired)));
    }
    assert!(matches!(
        parse(&["--component", "--component"]),
        Err(DemoError::DuplicateComponent)
    ));
    assert!(matches!(
        parse(&["--num-variables", "2", "--num-variables", "3"]),
        Err(DemoError::DuplicateDimension)
    ));
    for args in [["--help", "extra"], ["--component", "--help"]] {
        assert!(matches!(parse(&args), Err(DemoError::HelpMustBeStandalone)));
    }
    assert!(matches!(
        parse(&["--num-variables", "2", "--help"]),
        Err(DemoError::HelpMustBeStandalone)
    ));
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn command_rejects_malformed_and_oversized_dimensions() -> TestResult {
    for value in ["", "-1", "+1", "x", "999", "1.0", " 1"] {
        assert!(matches!(
            parse(&["--component", "--num-variables", value]),
            Err(DemoError::InvalidDimension)
        ));
    }
    assert!(matches!(
        parse(&["--component", "--num-variables", "18"]),
        Err(DemoError::UnsupportedDimension { variables: 18 })
    ));
    assert!(matches!(
        parse(&["--component", "--num-variables"]),
        Err(DemoError::MissingDimension)
    ));
    for args in [&["unknown"][..], &["--component", "extra"][..]] {
        assert!(matches!(parse(args), Err(DemoError::UnexpectedArgument)));
    }
    assert!(matches!(
        parse(&["--component", "--num-variables", "1", "extra"]),
        Err(DemoError::ArgumentCount)
    ));
    assert!(matches!(
        parse(&["abcdefghijklmnopqrstuvwxyz0123456"]),
        Err(DemoError::ArgumentLength { bytes: 33 })
    ));
    assert!(matches!(
        Dimension::new(18),
        Err(DemoError::UnsupportedDimension { variables: 18 })
    ));
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn command_bounds_iterator_reads() -> TestResult {
    let mut reads = 0;
    let arguments = std::iter::from_fn(|| {
        reads += 1;
        Some(OsString::from("--component"))
    });
    assert!(matches!(
        Command::parse(arguments),
        Err(DemoError::DuplicateComponent)
    ));
    assert_eq!(reads, 2);
    let mut arguments = ["--component", "--num-variables", "1"]
        .into_iter()
        .map(OsString::from)
        .chain(std::iter::repeat_with(|| OsString::from("extra")));
    assert!(matches!(
        Command::parse(&mut arguments),
        Err(DemoError::ArgumentCount)
    ));
    assert_eq!(arguments.next(), Some(OsString::from("extra")));
    Ok(())
}
