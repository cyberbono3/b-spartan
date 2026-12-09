use std::error::Error;
use std::ffi::OsString;
use std::io::{Error as IoError, ErrorKind};

type TestResult = Result<(), Box<dyn Error>>;

fn output_source<E: Error>(result: Result<(), E>) -> TestResult {
    let Err(error) = result else {
        return Err(IoError::other("expected an output failure").into());
    };
    let source = error
        .source()
        .and_then(|value| value.downcast_ref::<IoError>())
        .ok_or_else(|| IoError::other("missing original output error"))?;
    assert_eq!(source.kind(), ErrorKind::WriteZero);
    Ok(())
}

#[test]
fn blake3_runner_preserves_public_command_contract() -> TestResult {
    use b_spartan_hashes::blake3::{Blake3Error, run};

    let mut output = Vec::new();
    assert!(matches!(
        run(std::iter::empty(), &mut output),
        Err(Blake3Error::ProvingUnavailable)
    ));
    assert!(output.is_empty());
    assert!(matches!(
        run([OsString::from("--prove")].into_iter(), &mut output),
        Err(Blake3Error::UnknownArgument { argument }) if argument == "--prove"
    ));
    assert!(matches!(
        run([OsString::from("--help"), OsString::from("extra")].into_iter(), &mut output),
        Err(Blake3Error::ExtraArgument { argument }) if argument == "extra"
    ));
    assert!(output.is_empty());
    run([OsString::from("--help")].into_iter(), &mut output)?;
    let text = std::str::from_utf8(&output)?;
    assert!(
        text.starts_with("Usage: blake3_prove [--check-witness | --help]\n")
    );
    assert!(text.ends_with("It does not generate or verify a proof.\n"));
    let mut empty = [];
    let failure = run(
        [OsString::from("--help")].into_iter(),
        &mut empty.as_mut_slice(),
    );
    assert!(matches!(&failure, Err(Blake3Error::Output(_))));
    output_source(failure)
}

#[test]
fn sha256_runner_preserves_public_command_contract() -> TestResult {
    use b_spartan_hashes::sha256::{Sha256Error, run};

    let mut output = Vec::new();
    assert!(matches!(
        run(std::iter::empty(), &mut output),
        Err(Sha256Error::ProvingUnavailable)
    ));
    assert!(output.is_empty());
    assert!(matches!(
        run([OsString::from("--prove")].into_iter(), &mut output),
        Err(Sha256Error::UnknownArgument { argument }) if argument == "--prove"
    ));
    assert!(matches!(
        run([OsString::from("--help"), OsString::from("extra")].into_iter(), &mut output),
        Err(Sha256Error::ExtraArgument { argument }) if argument == "extra"
    ));
    assert!(output.is_empty());
    run([OsString::from("--help")].into_iter(), &mut output)?;
    let text = std::str::from_utf8(&output)?;
    assert!(text.starts_with(
        "SHA-256 component arguments: --check-witness | --help\n"
    ));
    assert!(text.ends_with("It does not generate or verify a proof.\n"));
    let mut empty = [];
    let failure = run(
        [OsString::from("--help")].into_iter(),
        &mut empty.as_mut_slice(),
    );
    assert!(matches!(&failure, Err(Sha256Error::Output(_))));
    output_source(failure)
}

#[test]
fn keccak_runner_preserves_public_command_contract() -> TestResult {
    use b_spartan_hashes::keccak::{KeccakError, run};

    let mut output = Vec::new();
    assert!(matches!(
        run(std::iter::empty(), &mut output),
        Err(KeccakError::ProvingUnavailable)
    ));
    assert!(output.is_empty());
    assert!(matches!(
        run([OsString::from("--prove")].into_iter(), &mut output),
        Err(KeccakError::UnknownArgument { argument }) if argument == "--prove"
    ));
    assert!(matches!(
        run([OsString::from("--help"), OsString::from("extra")].into_iter(), &mut output),
        Err(KeccakError::ExtraArgument { argument }) if argument == "extra"
    ));
    assert!(output.is_empty());
    run([OsString::from("--help")].into_iter(), &mut output)?;
    let text = std::str::from_utf8(&output)?;
    assert!(text.starts_with(
        "Keccak-f component arguments: --check-witness | --help\n"
    ));
    assert!(text.ends_with("It does not generate or verify a proof.\n"));
    let mut empty = [];
    let failure = run(
        [OsString::from("--help")].into_iter(),
        &mut empty.as_mut_slice(),
    );
    assert!(matches!(&failure, Err(KeccakError::Output(_))));
    output_source(failure)
}
