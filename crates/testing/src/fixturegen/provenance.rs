use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use super::{
    GeneratorError,
    error::ProvenanceItem,
    input::{self, FILE_CAP, Input},
    model::{hex, parse_hex},
};

pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<(), GeneratorError> {
    input::confined(path)?;
    if bytes.len() > FILE_CAP {
        return Err(GeneratorError::Size {
            actual: bytes.len(),
            maximum: FILE_CAP,
        });
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| GeneratorError::Io {
        path: path.to_owned(),
        source,
    })?;
    file.write_all(bytes).map_err(|source| GeneratorError::Io {
        path: path.to_owned(),
        source,
    })?;
    file.sync_all().map_err(|source| GeneratorError::Io {
        path: path.to_owned(),
        source,
    })
}

pub(crate) fn directory(path: &Path) -> Result<(), GeneratorError> {
    input::confined(path)?;
    fs::create_dir(path).map_err(|source| GeneratorError::Io {
        path: path.to_owned(),
        source,
    })
}

fn command(
    program: &'static str,
    args: &[&str],
) -> Result<Vec<u8>, GeneratorError> {
    let mut process = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| GeneratorError::Io {
            path: PathBuf::from(program),
            source,
        })?;
    let pipe = process.stdout.take().ok_or(GeneratorError::Provenance {
        item: ProvenanceItem::Source,
    })?;
    let mut output = Vec::new();
    output.try_reserve_exact(FILE_CAP + 1)?;
    pipe.take((FILE_CAP + 1) as u64)
        .read_to_end(&mut output)
        .map_err(|source| GeneratorError::Io {
            path: PathBuf::from(program),
            source,
        })?;
    if output.len() > FILE_CAP {
        process.kill().map_err(|source| GeneratorError::Io {
            path: PathBuf::from(program),
            source,
        })?;
    }
    let status = process.wait().map_err(|source| GeneratorError::Io {
        path: PathBuf::from(program),
        source,
    })?;
    if output.len() > FILE_CAP {
        return Err(GeneratorError::Size {
            actual: output.len(),
            maximum: FILE_CAP,
        });
    }
    if !status.success() {
        return Err(GeneratorError::Process {
            program,
            code: status.code(),
        });
    }
    Ok(output)
}

pub(crate) struct Dependency {
    pub(crate) name: &'static str,
    pub(crate) version: &'static str,
    pub(crate) checksum: [u8; 32],
}

pub(crate) struct Provenance {
    pub(crate) source_manifest: Vec<u8>,
    pub(crate) generation_graph: Vec<u8>,
    pub(crate) verifier_graph: Vec<u8>,
    pub(crate) dependencies: Vec<Dependency>,
}

impl Provenance {
    pub(crate) fn collect(input: &Input) -> Result<Self, GeneratorError> {
        Self::collect_for(input, "b-spartan-pcs")
    }

    pub(crate) fn collect_ring(input: &Input) -> Result<Self, GeneratorError> {
        Self::collect_for(input, "b-spartan-tests")
    }

    fn collect_for(
        input: &Input,
        verifier: &str,
    ) -> Result<Self, GeneratorError> {
        Self::identity(input)?;
        let lock = input::read(Path::new("Cargo.lock"))?;
        if digest(&lock) != input.lock {
            return Err(GeneratorError::Provenance {
                item: ProvenanceItem::Lock,
            });
        }
        let toolchain = command("rustc", &["-vV"])?;
        let text = std::str::from_utf8(&toolchain)?;
        if !text.lines().any(|line| line == "release: 1.98.1") {
            return Err(GeneratorError::Provenance {
                item: ProvenanceItem::Toolchain,
            });
        }
        if !text
            .lines()
            .any(|line| line == "host: aarch64-apple-darwin")
            || !cfg!(all(
                target_arch = "aarch64",
                target_os = "macos",
                target_endian = "little",
                target_pointer_width = "64"
            ))
        {
            return Err(GeneratorError::Provenance {
                item: ProvenanceItem::Target,
            });
        }
        let source_manifest = source_manifest()?;
        let generation_graph = command(
            "cargo",
            &[
                "tree",
                "-p",
                "b-spartan-tests",
                "--no-default-features",
                "--features",
                "prover",
                "-e",
                "features",
                "--locked",
            ],
        )?;
        let verifier_graph = command(
            "cargo",
            &[
                "tree",
                "-p",
                verifier,
                "--no-default-features",
                "-e",
                "features",
                "--locked",
            ],
        )?;
        Ok(Self {
            source_manifest,
            generation_graph,
            verifier_graph,
            dependencies: dependencies(std::str::from_utf8(&lock)?)?,
        })
    }

    pub(crate) fn identity(input: &Input) -> Result<(), GeneratorError> {
        for (args, expected, item) in [
            (["rev-parse", "HEAD"], input.commit, ProvenanceItem::Source),
            (
                ["rev-parse", "HEAD^{tree}"],
                input.tree,
                ProvenanceItem::Tree,
            ),
        ] {
            let bytes = command("git", &args)?;
            if parse_hex::<20>(
                std::str::from_utf8(&bytes)?.trim_end_matches('\n'),
            )? != expected
            {
                return Err(GeneratorError::Provenance { item });
            }
        }
        if !command(
            "git",
            &["status", "--porcelain", "--untracked-files=normal"],
        )?
        .is_empty()
        {
            return Err(GeneratorError::Provenance {
                item: ProvenanceItem::Source,
            });
        }
        Ok(())
    }

    pub(crate) fn store(&self, output: &Path) -> Result<(), GeneratorError> {
        let directory_path = output.join("provenance");
        directory(&directory_path)?;
        for (name, bytes) in [
            ("source.tsv", &self.source_manifest),
            ("generation-features.txt", &self.generation_graph),
            ("verifier-features.txt", &self.verifier_graph),
        ] {
            write(&directory_path.join(name), bytes)?;
        }
        Ok(())
    }
}

fn source_manifest() -> Result<Vec<u8>, GeneratorError> {
    let names = command("git", &["ls-files", "-z"])?;
    let mut result = String::new();
    result.try_reserve_exact(FILE_CAP)?;
    for name in names
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty())
    {
        let name = std::str::from_utf8(name)?;
        if Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "rs")
            || name.ends_with("Cargo.toml")
            || name == "Cargo.lock"
            || name == "rust-toolchain.toml"
            || name == "crates/core/tests/fixtures/tower-ghash-v1.tsv"
        {
            writeln!(
                result,
                "{name}\t{}",
                hex(&digest(&input::read(Path::new(name))?))
            )?;
            if result.len() > FILE_CAP {
                return Err(GeneratorError::Size {
                    actual: result.len(),
                    maximum: FILE_CAP,
                });
            }
        }
    }
    Ok(result.into_bytes())
}

fn dependencies(lock: &str) -> Result<Vec<Dependency>, GeneratorError> {
    let mut result = Vec::new();
    result.try_reserve_exact(4)?;
    for (name, version) in [
        ("ligerito", "0.8.0"),
        ("ligerito-binary-fields", "0.7.2"),
        ("ligerito-merkle", "0.7.1"),
        ("ligerito-reed-solomon", "0.7.0"),
    ] {
        let mut selected = None;
        for package in lock.split("[[package]]\n").skip(1) {
            let mut lines = package.lines();
            if lines.next() == Some(format!("name = \"{name}\"").as_str()) {
                if selected.is_some()
                    || lines.next()
                        != Some(format!("version = \"{version}\"").as_str())
                    || lines.next()
                        != Some(
                            "source = \"registry+https://github.com/rust-lang/crates.io-index\"",
                        )
                {
                    return Err(GeneratorError::Provenance {
                        item: ProvenanceItem::Dependency,
                    });
                }
                let checksum = lines
                    .next()
                    .and_then(|line| line.strip_prefix("checksum = \""))
                    .and_then(|text| text.strip_suffix('"'))
                    .ok_or(GeneratorError::Provenance {
                        item: ProvenanceItem::Dependency,
                    })?;
                selected = Some(parse_hex(checksum)?);
            }
        }
        result.push(Dependency {
            name,
            version,
            checksum: selected.ok_or(GeneratorError::Provenance {
                item: ProvenanceItem::Dependency,
            })?,
        });
    }
    if !lock.contains("git+https://github.com/cyberbono3/Plonky3?rev=f09676cc247dca9ab257314ed89ae9284540a03f#f09676cc247dca9ab257314ed89ae9284540a03f") { return Err(GeneratorError::Provenance { item: ProvenanceItem::Dependency }); }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_archive_identity_parser_rejects_missing_or_changed_versions()
    -> Result<(), GeneratorError> {
        let lock = include_str!("../../../../Cargo.lock");
        let parsed = dependencies(lock)?;
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].name, "ligerito");
        assert_eq!(parsed[0].version, "0.8.0");
        assert_ne!(parsed[0].checksum, [0; 32]);
        assert!(matches!(
            dependencies(&lock.replacen(
                "name = \"ligerito\"\nversion = \"0.8.0\"",
                "name = \"ligerito\"\nversion = \"0.8.1\"",
                1
            )),
            Err(GeneratorError::Provenance {
                item: ProvenanceItem::Dependency
            })
        ));
        assert!(matches!(
            dependencies(""),
            Err(GeneratorError::Provenance {
                item: ProvenanceItem::Dependency
            })
        ));
        assert_eq!(
            hex(&digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[test]
    fn collectors_reject_unmatched_source_before_collecting_metadata()
    -> Result<(), GeneratorError> {
        let bytes = command("git", &["rev-parse", "HEAD"])?;
        let mut commit = parse_hex::<20>(
            std::str::from_utf8(&bytes)?.trim_end_matches('\n'),
        )?;
        commit[0] ^= 1;
        let input = Input {
            commit,
            tree: [0; 20],
            lock: [0; 32],
            limits_hash: [0; 32],
            cases: Vec::new(),
        };
        assert!(matches!(
            Provenance::collect(&input),
            Err(GeneratorError::Provenance {
                item: ProvenanceItem::Source
            })
        ));
        assert!(matches!(
            Provenance::collect_ring(&input),
            Err(GeneratorError::Provenance {
                item: ProvenanceItem::Source
            })
        ));
        Ok(())
    }
}
