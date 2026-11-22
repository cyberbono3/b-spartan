use std::{
    ffi::OsString,
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
};

use super::{
    GeneratorError,
    model::{CONTRACT_HASH, Case, DIMENSIONS, Mode, decimal, parse_hex},
};

pub(crate) const INPUT_PATH: &str = ".codex/reports/b1-finalization/fixture-inputs/pcs-opening-v1/generation.tsv";
pub(crate) const OUTPUT_PATH: &str =
    ".codex/reports/b1-finalization/fixture-candidates/pcs-opening-v1";
pub(crate) const FILE_CAP: usize = 1 << 20;

pub(crate) enum Options {
    Help,
    Generate { input: PathBuf, output: PathBuf },
}

impl Options {
    pub(crate) fn parse(
        arguments: impl Iterator<Item = OsString>,
    ) -> Result<Self, GeneratorError> {
        let args: Vec<_> = arguments.take(6).collect();
        if args == [OsString::from("--help")] {
            return Ok(Self::Help);
        }
        if args.len() != 4 {
            return Err(GeneratorError::Arguments);
        }
        let mut input = None;
        let mut output = None;
        for pair in args.as_chunks::<2>().0 {
            let slot = match pair[0].to_str() {
                Some("--input") => &mut input,
                Some("--output") => &mut output,
                _ => return Err(GeneratorError::Arguments),
            };
            if slot.is_some() {
                return Err(GeneratorError::Arguments);
            }
            *slot = Some(PathBuf::from(&pair[1]));
        }
        let input = input.ok_or(GeneratorError::Arguments)?;
        let output = output.ok_or(GeneratorError::Arguments)?;
        if input != Path::new(INPUT_PATH) || output != Path::new(OUTPUT_PATH) {
            return Err(GeneratorError::Arguments);
        }
        Ok(Self::Generate { input, output })
    }
}

pub(crate) struct Input {
    pub(crate) commit: [u8; 20],
    pub(crate) tree: [u8; 20],
    pub(crate) lock: [u8; 32],
    pub(crate) limits_hash: [u8; 32],
    pub(crate) cases: Vec<Case>,
}

pub(crate) struct Records<'a> {
    lines: std::iter::Enumerate<std::str::Lines<'a>>,
}

impl<'a> Records<'a> {
    pub(crate) fn new(text: &'a str) -> Result<Self, GeneratorError> {
        if text.len() > FILE_CAP {
            return Err(GeneratorError::Size {
                actual: text.len(),
                maximum: FILE_CAP,
            });
        }
        if !text.ends_with('\n')
            || text.contains('\r')
            || text.starts_with('\u{feff}')
        {
            return Err(GeneratorError::Record { line: 0, column: 0 });
        }
        Ok(Self {
            lines: text.lines().enumerate(),
        })
    }

    pub(crate) fn next<const N: usize>(
        &mut self,
        key: &str,
    ) -> Result<[&'a str; N], GeneratorError> {
        let (index, line) = self
            .lines
            .next()
            .ok_or(GeneratorError::Record { line: 0, column: 0 })?;
        if line.len() > 4096 {
            return Err(GeneratorError::Size {
                actual: line.len(),
                maximum: 4096,
            });
        }
        let mut fields = line.split('\t');
        let mut values = [""; N];
        for (column, value) in values.iter_mut().enumerate() {
            *value = fields.next().filter(|v| !v.is_empty()).ok_or(
                GeneratorError::Record {
                    line: index + 1,
                    column,
                },
            )?;
        }
        if values.first() != Some(&key) || fields.next().is_some() {
            return Err(GeneratorError::Record {
                line: index + 1,
                column: 0,
            });
        }
        Ok(values)
    }

    pub(crate) fn fixed(
        &mut self,
        key: &str,
        value: &str,
    ) -> Result<(), GeneratorError> {
        let fields = self.next::<2>(key)?;
        if fields[1] != value {
            return Err(GeneratorError::Record { line: 0, column: 1 });
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<(), GeneratorError> {
        if let Some((index, _)) = self.lines.next() {
            return Err(GeneratorError::Record {
                line: index + 1,
                column: 0,
            });
        }
        Ok(())
    }
}

impl TryFrom<&str> for Input {
    type Error = GeneratorError;
    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let mut records = Records::new(text)?;
        records.fixed("format", "b1-fixturegen-input-v1")?;
        records.fixed("scope", "pcs-only")?;
        records.fixed("corpus", "pcs-opening-fixtures-v1")?;
        if records.next::<3>("contract")?
            != ["contract", "pcs-s5-component-v1", CONTRACT_HASH]
        {
            return Err(GeneratorError::Record { line: 4, column: 1 });
        }
        let source = records.next::<4>("source")?;
        let commit = parse_hex(source[1])?;
        let tree = parse_hex(source[2])?;
        let lock = parse_hex(source[3])?;
        for (key, expected) in [
            ("target", ["aarch64-apple-darwin", "1.98.1"]),
            ("wire", ["1", "ligerito-native-gf128-extension-v2"]),
            (
                "layout",
                [
                    "row-major/point-msb/pack-lsb128-v1",
                    "tower128-ghash-native-v1",
                ],
            ),
        ] {
            let row = records.next::<3>(key)?;
            if row[1..] != expected {
                return Err(GeneratorError::Record { line: 0, column: 1 });
            }
        }
        for (key, value) in [
            ("seed", "0xb120261117"),
            ("derivation", "factor-table-v1"),
            ("shape", "s3-numeric-shell-v1"),
            ("transcript", "core-fresh-v1"),
        ] {
            records.fixed(key, value)?;
        }
        let limits = records.next::<3>("limits")?;
        if limits[1] != "pcs-s5-fixture-limits-v1" {
            return Err(GeneratorError::Record {
                line: 13,
                column: 1,
            });
        }
        let limits_hash = parse_hex(limits[2])?;
        let mut cases = Vec::new();
        cases.try_reserve_exact(18)?;
        for variables in DIMENSIONS {
            for mode in Mode::ALL {
                let case = Case::new(variables, mode)?;
                let row = records.next::<4>("case")?;
                if row[1] != case.id()
                    || decimal(row[2], 14 + cases.len())? != variables as usize
                    || row[3] != mode.name()
                {
                    return Err(GeneratorError::Record {
                        line: 14 + cases.len(),
                        column: 1,
                    });
                }
                cases.push(case);
            }
        }
        records.finish()?;
        Ok(Self {
            commit,
            tree,
            lock,
            limits_hash,
            cases,
        })
    }
}

pub(crate) fn confined(path: &Path) -> Result<(), GeneratorError> {
    let mut prefix = PathBuf::new();
    for part in path.components() {
        let Component::Normal(name) = part else {
            return Err(GeneratorError::Path {
                path: path.to_owned(),
            });
        };
        prefix.push(name);
        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(GeneratorError::Path { path: prefix });
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(GeneratorError::Io {
                    path: prefix,
                    source,
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, GeneratorError> {
    confined(path)?;
    let file = File::open(path).map_err(|source| GeneratorError::Io {
        path: path.to_owned(),
        source,
    })?;
    let before = file.metadata().map_err(|source| GeneratorError::Io {
        path: path.to_owned(),
        source,
    })?;
    let length =
        usize::try_from(before.len()).map_err(|_| GeneratorError::Overflow)?;
    if length > FILE_CAP {
        return Err(GeneratorError::Size {
            actual: length,
            maximum: FILE_CAP,
        });
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(FILE_CAP + 1)?;
    let mut limited = file.take((FILE_CAP + 1) as u64);
    limited
        .read_to_end(&mut bytes)
        .map_err(|source| GeneratorError::Io {
            path: path.to_owned(),
            source,
        })?;
    let after = limited.into_inner().metadata().map_err(|source| {
        GeneratorError::Io {
            path: path.to_owned(),
            source,
        }
    })?;
    if bytes.len() != length
        || before.len() != after.len()
        || before.modified().map_err(|source| GeneratorError::Io {
            path: path.to_owned(),
            source,
        })? != after.modified().map_err(|source| GeneratorError::Io {
            path: path.to_owned(),
            source,
        })?
    {
        return Err(GeneratorError::Size {
            actual: bytes.len(),
            maximum: length,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    fn canonical_input() -> Result<String, GeneratorError> {
        let mut text = format!(
            "format\tb1-fixturegen-input-v1\nscope\tpcs-only\ncorpus\tpcs-opening-fixtures-v1\ncontract\tpcs-s5-component-v1\t{CONTRACT_HASH}\nsource\t{}\t{}\t{}\ntarget\taarch64-apple-darwin\t1.98.1\nwire\t1\tligerito-native-gf128-extension-v2\nlayout\trow-major/point-msb/pack-lsb128-v1\ttower128-ghash-native-v1\nseed\t0xb120261117\nderivation\tfactor-table-v1\nshape\ts3-numeric-shell-v1\ntranscript\tcore-fresh-v1\nlimits\tpcs-s5-fixture-limits-v1\t{}\n",
            "11".repeat(20),
            "22".repeat(20),
            "33".repeat(32),
            "44".repeat(32)
        );
        for n in DIMENSIONS {
            for mode in Mode::ALL {
                writeln!(
                    text,
                    "case\tpcs/opening-v1/n{n}/{}\t{n}\t{}",
                    mode.name(),
                    mode.name()
                )?;
            }
        }
        Ok(text)
    }

    #[test]
    fn complete_inventory_is_exact_and_rejects_changed_contracts()
    -> Result<(), GeneratorError> {
        let text = canonical_input()?;
        let parsed = Input::try_from(text.as_str())?;
        assert_eq!(parsed.commit, [0x11; 20]);
        assert_eq!(parsed.cases.len(), 18);
        assert_eq!(parsed.cases[17], Case::new(17, Mode::BoundaryUnit)?);
        for (from, to) in [
            ("scope\tpcs-only", "scope\tring"),
            ("\tfull_field\n", "\tmixed_zero_one\n"),
            ("wire\t1\t", "wire\t2\t"),
            ("seed\t0xb120261117", "seed\t0xb120261118"),
        ] {
            assert!(matches!(
                Input::try_from(text.replacen(from, to, 1).as_str()),
                Err(GeneratorError::Record { .. })
            ));
        }
        let extra = format!("{text}case\textra\t0\tfull_field\n");
        assert!(matches!(
            Input::try_from(extra.as_str()),
            Err(GeneratorError::Record { .. })
        ));
        assert!(matches!(
            Input::try_from(text[..text.len() - 1].as_ref()),
            Err(GeneratorError::Record { .. })
        ));
        Ok(())
    }
    #[test]
    fn cli_rejects_overrides_and_duplicates() -> Result<(), GeneratorError> {
        assert!(matches!(
            Options::parse([OsString::from("--help")].into_iter())?,
            Options::Help
        ));
        for args in [
            vec!["--seed", "1"],
            vec!["--input", INPUT_PATH, "--input", INPUT_PATH],
            vec!["--output", OUTPUT_PATH, "--input", "../generation.tsv"],
        ] {
            assert!(matches!(
                Options::parse(args.into_iter().map(OsString::from)),
                Err(GeneratorError::Arguments)
            ));
        }
        assert!(matches!(
            Options::parse(
                ["--output", OUTPUT_PATH, "--input", INPUT_PATH]
                    .into_iter()
                    .map(OsString::from)
            )?,
            Options::Generate { .. }
        ));
        Ok(())
    }

    #[test]
    fn lexical_records_reject_alternate_encodings() -> Result<(), GeneratorError>
    {
        for text in ["x\ty", "x\ty\r\n", "\u{feff}x\ty\n"] {
            assert!(matches!(
                Records::new(text),
                Err(GeneratorError::Record { .. })
            ));
        }
        let mut records = Records::new("x\ty\n\n")?;
        records.fixed("x", "y")?;
        assert!(matches!(
            records.finish(),
            Err(GeneratorError::Record { .. })
        ));
        assert!(matches!(
            decimal("01", 1),
            Err(GeneratorError::Record { .. })
        ));
        assert!(matches!(parse_hex::<1>("AA"), Err(GeneratorError::Hex)));
        assert!(matches!(
            confined(Path::new("../file")),
            Err(GeneratorError::Path { .. })
        ));
        Ok(())
    }
}
