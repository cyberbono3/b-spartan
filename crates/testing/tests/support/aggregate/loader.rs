use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use b_spartan_core::{CryptographicHasher, Keccak256Hash};

use super::structure::maximum_proof_bytes;
use super::{CASES, TestResult, Variant};

const MANIFEST_LIMIT: u64 = 1 << 20;
const PROOF_LIMIT: u64 = 1 << 20;
const CORPUS_LIMIT: usize = 16 << 20;

pub struct Fixture {
    pub variables: u32,
    pub variant: Variant,
    pub bytes: Vec<u8>,
    pub root: [u8; 32],
}

pub fn load() -> TestResult<Vec<Fixture>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/aggregate-v1");
    let manifest = read(&directory.join("manifest.tsv"), MANIFEST_LIMIT)?;
    let mut lines = std::str::from_utf8(&manifest)?.lines();
    assert_eq!(lines.next(), Some("aggregate-v1\t0xd0120261202\t10"));
    let mut fixtures = Vec::with_capacity(CASES.len());
    let mut total = 0_usize;
    for (variables, variant) in CASES {
        let line = lines
            .next()
            .ok_or(std::io::Error::from(ErrorKind::UnexpectedEof))?;
        let fixture = fixture(&directory, line, variables, variant)?;
        total = total
            .checked_add(fixture.bytes.len())
            .ok_or(std::io::Error::from(ErrorKind::InvalidData))?;
        assert!(total <= CORPUS_LIMIT);
        fixtures.push(fixture);
    }
    assert_eq!(lines.next(), None);
    Ok(fixtures)
}

fn fixture(
    directory: &Path,
    line: &str,
    variables: u32,
    variant: Variant,
) -> TestResult<Fixture> {
    let fields: Vec<&str> = line.split('\t').collect();
    assert_eq!(fields.len(), 4);
    let name = format!("n{variables:02}{}.bin", variant.suffix());
    assert_eq!(fields[0], name);
    let length: usize = fields[1].parse()?;
    let limit = PROOF_LIMIT
        .min(u64::try_from(maximum_proof_bytes(variables, variant)?)?);
    assert!(length <= usize::try_from(limit)?);
    let bytes = read(&directory.join(name), limit)?;
    assert_eq!(bytes.len(), length);
    assert_eq!(
        Keccak256Hash.hash_iter(bytes.iter().copied()),
        digest(fields[2])?
    );
    Ok(Fixture {
        variables,
        variant,
        bytes,
        root: digest(fields[3])?,
    })
}

fn read(path: &Path, limit: u64) -> TestResult<Vec<u8>> {
    let file = File::open(path)?;
    let length = file.metadata()?.len();
    assert!(length <= limit);
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(usize::try_from(length)?)?;
    file.take(limit + 1).read_to_end(&mut bytes)?;
    assert!(u64::try_from(bytes.len())? <= limit);
    assert_eq!(u64::try_from(bytes.len())?, length);
    Ok(bytes)
}

fn digest(text: &str) -> TestResult<[u8; 32]> {
    assert_eq!(text.len(), 64);
    let mut digest = [0; 32];
    for (output, digits) in digest
        .iter_mut()
        .zip(text.as_bytes().as_chunks::<2>().0.iter())
    {
        let digits = std::str::from_utf8(digits)?;
        *output = u8::from_str_radix(digits, 16)?;
        assert_eq!(digits, format!("{output:02x}"));
    }
    Ok(digest)
}
