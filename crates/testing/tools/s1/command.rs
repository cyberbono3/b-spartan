use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub(crate) struct CommandRequest {
    pub(crate) label: String,
    pub(crate) args: Vec<String>,
    pub(crate) environment: Vec<(String, String)>,
}

impl CommandRequest {
    pub(crate) fn new(label: &str, args: &[&str]) -> Self {
        Self {
            label: label.to_owned(),
            args: args.iter().map(ToString::to_string).collect(),
            environment: Vec::new(),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct CommandRecord {
    pub(crate) label: String,
    pub(crate) command: Vec<String>,
    pub(crate) environment: Vec<(String, String)>,
    pub(crate) exit_code: Option<i32>,
    pub(crate) output: PathBuf,
    pub(crate) output_sha256: String,
    #[serde(skip)]
    pub(crate) stdout: String,
    #[serde(skip)]
    pub(crate) stderr: String,
}

#[derive(Debug, Error)]
pub(crate) enum CommandError {
    #[error("a command requires an executable")]
    EmptyCommand,
    #[error("cannot construct the tool search path")]
    SearchPath(#[from] std::env::JoinPathsError),
    #[error("command {executable} failed to start")]
    Spawn {
        executable: String,
        #[source]
        source: io::Error,
    },
    #[error("file operation failed for {path}")]
    File {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

pub(crate) fn write_bytes(
    path: &Path,
    bytes: &[u8],
) -> Result<(), CommandError> {
    fs::write(path, bytes).map_err(|source| CommandError::File {
        path: path.to_owned(),
        source,
    })
}

pub(crate) fn read_bytes(path: &Path) -> Result<Vec<u8>, CommandError> {
    fs::read(path).map_err(|source| CommandError::File {
        path: path.to_owned(),
        source,
    })
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 15)]));
    }
    output
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct SourceIdentity {
    pub(crate) path: PathBuf,
    pub(crate) sha256: String,
}

pub(crate) fn source_files(root: &Path) -> Result<Vec<PathBuf>, CommandError> {
    let mut pending = vec![root.join("crates")];
    let mut paths = Vec::new();
    while let Some(directory) = pending.pop() {
        let entries =
            fs::read_dir(&directory).map_err(|source| CommandError::File {
                path: directory.clone(),
                source,
            })?;
        for entry in entries {
            let path = entry
                .map_err(|source| CommandError::File {
                    path: directory.clone(),
                    source,
                })?
                .path();
            if path.is_dir() {
                pending.push(path);
            } else {
                paths.push(path);
            }
        }
    }
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "deny.toml",
        "rust-toolchain.toml",
        "scripts/README.md",
    ] {
        paths.push(root.join(name));
    }
    paths.sort();
    Ok(paths)
}

pub(crate) fn snapshot(
    root: &Path,
) -> Result<Vec<SourceIdentity>, CommandError> {
    let mut sources = Vec::new();
    for path in source_files(root)? {
        let relative = path
            .strip_prefix(root)
            .map_or_else(|_| path.clone(), Path::to_owned);
        sources.push(SourceIdentity {
            path: relative,
            sha256: digest(&read_bytes(&path)?),
        });
    }
    Ok(sources)
}

fn tool_path(root: &Path) -> Result<OsString, CommandError> {
    let mut paths = vec![root.join("target/tooling/bin")];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    Ok(std::env::join_paths(paths)?)
}

pub(crate) fn run(
    root: &Path,
    output: &Path,
    request: CommandRequest,
) -> Result<CommandRecord, CommandError> {
    let (executable, args) = request
        .args
        .split_first()
        .ok_or(CommandError::EmptyCommand)?;
    let result = Command::new(executable)
        .args(args)
        .current_dir(root)
        .env("PATH", tool_path(root)?)
        .env("CARGO_TERM_COLOR", "never")
        .envs(request.environment.iter().cloned())
        .output()
        .map_err(|source| CommandError::Spawn {
            executable: executable.clone(),
            source,
        })?;
    let mut bytes = result.stdout.clone();
    bytes.extend_from_slice(&result.stderr);
    let log = output.join(format!("{}.txt", request.label));
    write_bytes(&log, &bytes)?;
    eprintln!("{}: exit {:?}", request.label, result.status.code());
    Ok(CommandRecord {
        label: request.label,
        command: request.args,
        environment: request.environment,
        exit_code: result.status.code(),
        output: log,
        output_sha256: digest(&bytes),
        stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        CommandError, CommandRequest, digest, read_bytes, run, snapshot,
        write_bytes,
    };
    use std::error::Error;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn command_status_and_output_are_preserved() -> Result<(), Box<dyn Error>> {
        let root = std::env::current_dir()?;
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let output = std::env::temp_dir()
            .join(format!("s1-command-{}-{sequence}", std::process::id()));
        fs::create_dir(&output)?;
        let record = run(
            &root,
            &output,
            CommandRequest::new("version", &["rustc", "--version"]),
        )?;
        assert_eq!(record.exit_code, Some(0));
        assert!(record.stdout.starts_with("rustc "));
        assert_eq!(digest(&read_bytes(&record.output)?), record.output_sha256);
        let failed = run(
            &root,
            &output,
            CommandRequest::new("failure", &["rustc", "--s1-invalid-option"]),
        )?;
        assert_ne!(failed.exit_code, Some(0));
        assert!(!failed.stderr.is_empty());
        fs::remove_dir_all(output)?;
        Ok(())
    }

    #[test]
    fn command_boundary_errors_are_structured() -> Result<(), Box<dyn Error>> {
        let root = std::env::current_dir()?;
        assert!(matches!(
            run(&root, &root, CommandRequest::new("empty", &[])),
            Err(CommandError::EmptyCommand)
        ));
        assert!(matches!(
            run(
                &root,
                &root,
                CommandRequest::new("missing", &["s1-nonexistent-executable"])
            ),
            Err(CommandError::Spawn { .. })
        ));
        assert!(matches!(
            read_bytes(&root.join("s1-nonexistent-file")),
            Err(CommandError::File { .. })
        ));
        assert!(matches!(
            write_bytes(&root, b"invalid directory write"),
            Err(CommandError::File { .. })
        ));
        Ok(())
    }

    #[test]
    fn source_snapshot_covers_fields_and_tooling() -> Result<(), Box<dyn Error>>
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let sources = snapshot(&root)?;
        assert!(
            sources
                .iter()
                .any(|source| source.path
                    == Path::new("crates/core/src/field.rs"))
        );
        assert!(sources.iter().any(|source| source.path
            == Path::new("crates/testing/tools/s1/command.rs")));
        assert!(
            sources
                .iter()
                .all(|source| !source.path.starts_with(".codex"))
        );
        assert!(sources.iter().all(|source| source.sha256.len() == 64));
        Ok(())
    }
}
