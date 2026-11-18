mod command;
mod measure;
mod policy;
mod validate;

use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
enum ToolError {
    #[error("usage: s1 <validate|measure> [output-directory]")]
    Arguments,
    #[error("cannot resolve workspace directory")]
    Directory(#[from] std::io::Error),
    #[error(transparent)]
    Validation(#[from] validate::ValidationError),
    #[error(transparent)]
    Measurement(#[from] measure::MeasurementError),
}

fn main() -> Result<(), ToolError> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let mut arguments = std::env::args_os().skip(1);
    let action = arguments.next().ok_or(ToolError::Arguments)?;
    let output = arguments.next().map_or_else(
        || root.join(".codex/reports/core-1-implementation/raw"),
        PathBuf::from,
    );
    if arguments.next().is_some() {
        return Err(ToolError::Arguments);
    }
    match action.to_str() {
        Some("validate") => validate::run(&root, &output)?,
        Some("measure") => measure::run(&root, &output)?,
        _ => return Err(ToolError::Arguments),
    }
    Ok(())
}
