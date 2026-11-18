use std::collections::TryReserveError;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;

const GENERATOR_IMAGES: [u128; 7] = [
    0x295a_c0b1_f473_1af9_676a_ac9f_a4b2_0b08,
    0x7959_d70c_e1ee_6942_53b8_5b64_02b1_e849,
    0x6cfe_46e8_277b_2e9d_f167_7bc1_710c_5c54,
    0xd748_3fda_e776_3b6f_f501_c92b_7a41_cc34,
    0x681c_6a8c_3679_2c02_92d6_dad7_72f9_2df5,
    0x496c_b27f_a3eb_e728_9596_0776_ef42_f90b,
    0x9cfc_a256_33f9_993f_4e1f_5110_70b2_3e78,
];

#[derive(Debug, Error)]
enum GenerationError {
    #[error("expected exactly --output <new-file>")]
    Arguments,
    #[error("fixture buffer reservation failed")]
    Allocation(#[from] TryReserveError),
    #[error("fixture I/O failed")]
    Io(#[from] io::Error),
}

fn polynomial_product(a: u128, b: u128) -> u128 {
    let mut coefficients = [false; 256];
    for i in 0..128 {
        for j in 0..128 {
            coefficients[i + j] ^= (a & (1 << i) != 0) && (b & (1 << j) != 0);
        }
    }
    for degree in (128..255).rev() {
        if coefficients[degree] {
            coefficients[degree] = false;
            for tail in [0, 1, 2, 7] {
                coefficients[degree - 128 + tail] ^= true;
            }
        }
    }
    let mut product = 0;
    for (bit, coefficient) in coefficients[..128].iter().enumerate() {
        product |= u128::from(*coefficient) << bit;
    }
    product
}

fn basis_image(index: usize) -> u128 {
    let mut image = 1;
    for (bit, generator) in GENERATOR_IMAGES.iter().enumerate() {
        if index & (1 << bit) != 0 {
            image = polynomial_product(image, *generator);
        }
    }
    image
}

fn append_hex(output: &mut Vec<u8>, bytes: [u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        output.push(HEX[usize::from(byte >> 4)]);
        output.push(HEX[usize::from(byte & 15)]);
    }
}

fn fixture_bytes() -> Result<Vec<u8>, GenerationError> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(16 * 1024)?;
    bytes.extend_from_slice(
        b"tower-ghash-v1\tindex,tower_le,p3_typed_be,ghash_le\n",
    );
    for index in 0..128 {
        let tower = 1_u128 << index;
        write!(bytes, "{index}\t")?;
        append_hex(&mut bytes, tower.to_le_bytes());
        write!(bytes, "\t{tower:032x}\t")?;
        append_hex(&mut bytes, basis_image(index).to_le_bytes());
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn output_path(
    arguments: [Option<OsString>; 3],
) -> Result<PathBuf, GenerationError> {
    match arguments {
        [Some(flag), Some(path), None]
            if flag == "--output" && !path.is_empty() =>
        {
            Ok(PathBuf::from(path))
        }
        _ => Err(GenerationError::Arguments),
    }
}

fn write_fixture(path: &Path) -> Result<(), GenerationError> {
    let bytes = fixture_bytes()?;
    let mut file =
        OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

fn main() -> Result<(), GenerationError> {
    let mut arguments = std::env::args_os().skip(1);
    let path =
        output_path([arguments.next(), arguments.next(), arguments.next()])?;
    write_fixture(&path)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{GenerationError, fixture_bytes, output_path, write_fixture};

    const FROZEN_VECTORS: &[u8] =
        include_bytes!("../tests/fixtures/tower-ghash-v1.tsv");
    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn generated_bytes_match_frozen_vectors() -> Result<(), GenerationError> {
        assert_eq!(fixture_bytes()?, FROZEN_VECTORS);
        Ok(())
    }

    #[test]
    fn output_argument_is_explicit_and_unique() -> Result<(), GenerationError> {
        let expected = std::path::PathBuf::from("vectors.tsv");
        assert_eq!(
            output_path([
                Some("--output".into()),
                Some("vectors.tsv".into()),
                None
            ])?,
            expected
        );
        for arguments in [
            [None, None, None],
            [Some("--output".into()), None, None],
            [Some("--unknown".into()), Some("vectors.tsv".into()), None],
            [Some("--output".into()), Some("".into()), None],
            [
                Some("--output".into()),
                Some("vectors.tsv".into()),
                Some("extra".into()),
            ],
        ] {
            assert!(matches!(
                output_path(arguments),
                Err(GenerationError::Arguments)
            ));
        }
        Ok(())
    }

    #[test]
    fn existing_output_is_preserved() -> Result<(), GenerationError> {
        let directory = std::env::temp_dir().join(format!(
            "b-spartan-field-vectors-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory)?;
        let path = directory.join("vectors.tsv");
        write_fixture(&path)?;
        let repeated = write_fixture(&path);
        let actual = fs::read(&path)?;
        fs::remove_file(&path)?;
        fs::remove_dir(&directory)?;
        assert!(matches!(
            repeated,
            Err(GenerationError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
        ));
        assert_eq!(actual, FROZEN_VECTORS);
        Ok(())
    }
}
