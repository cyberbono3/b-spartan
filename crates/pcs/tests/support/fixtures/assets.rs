use super::{CORPUS_CAP, FILE_CAP, FixtureError, hex};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

pub(super) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn io(path: &Path, source: std::io::Error) -> FixtureError {
    FixtureError::Io {
        path: path.to_owned(),
        source,
    }
}

pub(super) fn read(
    path: &Path,
    maximum: usize,
) -> Result<Vec<u8>, FixtureError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|error| io(path, error))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(FixtureError::Path {
            path: path.to_owned(),
        });
    }
    if metadata.len() > maximum as u64 {
        return Err(FixtureError::Size {
            actual: metadata.len(),
            maximum,
        });
    }
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| FixtureError::Overflow)?
        .checked_add(1)
        .ok_or(FixtureError::Overflow)?;
    let file = fs::File::open(path).map_err(|error| io(path, error))?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(capacity)?;
    file.take(capacity as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| io(path, error))?;
    if bytes.len() != capacity - 1 {
        return Err(FixtureError::Size {
            actual: bytes.len() as u64,
            maximum: capacity - 1,
        });
    }
    Ok(bytes)
}

pub(super) fn checked(
    root: &Path,
    name: &str,
    length: usize,
    hash: [u8; 32],
) -> Result<Vec<u8>, FixtureError> {
    let path = confined(root, name)?;
    let bytes = read(&path, length)?;
    if bytes.len() != length || digest(&bytes) != hash {
        return Err(FixtureError::Hash { path });
    }
    Ok(bytes)
}

fn confined(root: &Path, name: &str) -> Result<PathBuf, FixtureError> {
    let mut path = root.to_owned();
    for component in Path::new(name).components() {
        let Component::Normal(part) = component else {
            return Err(FixtureError::Path {
                path: PathBuf::from(name),
            });
        };
        path.push(part);
        if fs::symlink_metadata(&path)
            .map_err(|error| io(&path, error))?
            .file_type()
            .is_symlink()
        {
            return Err(FixtureError::Path { path });
        }
    }
    let canonical = path.canonicalize().map_err(|error| io(&path, error))?;
    if !canonical.starts_with(root) {
        return Err(FixtureError::Path { path });
    }
    Ok(path)
}

pub(super) fn root() -> Result<(PathBuf, Vec<u8>), FixtureError> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = fixtures.join("opening-v1");
    if fs::symlink_metadata(&root)
        .map_err(|error| io(&root, error))?
        .file_type()
        .is_symlink()
    {
        return Err(FixtureError::Path { path: root });
    }
    let root = root.canonicalize().map_err(|error| io(&root, error))?;
    inventory(&root)?;
    let anchor = read(&fixtures.join("opening-v1.sha256"), 65)?;
    if anchor.len() != 65 || anchor.last() != Some(&b'\n') {
        return Err(FixtureError::Record { line: 0 });
    }
    let expected = hex::<32>(std::str::from_utf8(&anchor[..64])?)?;
    let manifest = read(&root.join("manifest.tsv"), FILE_CAP)?;
    if digest(&manifest) != expected {
        return Err(FixtureError::Hash {
            path: root.join("manifest.tsv"),
        });
    }
    Ok((root, manifest))
}

fn inventory(root: &Path) -> Result<(), FixtureError> {
    let mut expected = vec![PathBuf::from("manifest.tsv")];
    expected.extend(
        (0..30).map(|slot| PathBuf::from(format!("proofs/{slot:03}.bin"))),
    );
    expected.extend(
        (0..18).map(|slot| PathBuf::from(format!("cuts/{slot:03}.u64le"))),
    );
    let mut actual = Vec::new();
    actual.try_reserve_exact(49)?;
    let mut total = 0_u64;
    for entry in fs::read_dir(root).map_err(|error| io(root, error))? {
        let entry = entry.map_err(|error| io(root, error))?;
        let name = entry.file_name();
        let path = entry.path();
        if name == "proofs" || name == "cuts" {
            if !entry
                .file_type()
                .map_err(|error| io(&path, error))?
                .is_dir()
            {
                return Err(FixtureError::Path { path });
            }
            for child in
                fs::read_dir(&path).map_err(|error| io(&path, error))?
            {
                let child = child.map_err(|error| io(&path, error))?;
                inspect(root, &child, &mut actual, &mut total)?;
            }
        } else {
            inspect(root, &entry, &mut actual, &mut total)?;
        }
    }
    expected.sort();
    actual.sort();
    if actual != expected {
        return Err(FixtureError::Path {
            path: root.to_owned(),
        });
    }
    Ok(())
}

fn inspect(
    root: &Path,
    entry: &fs::DirEntry,
    names: &mut Vec<PathBuf>,
    total: &mut u64,
) -> Result<(), FixtureError> {
    let path = entry.path();
    if names.len() >= 49
        || !entry
            .file_type()
            .map_err(|error| io(&path, error))?
            .is_file()
    {
        return Err(FixtureError::Path { path });
    }
    let size = entry.metadata().map_err(|error| io(&path, error))?.len();
    *total = total.checked_add(size).ok_or(FixtureError::Overflow)?;
    if size > FILE_CAP as u64 || *total > CORPUS_CAP as u64 {
        return Err(FixtureError::Size {
            actual: *total,
            maximum: CORPUS_CAP,
        });
    }
    names.push(
        path.strip_prefix(root)
            .map_err(|_| FixtureError::Path { path: path.clone() })?
            .to_owned(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn bounded_asset_snapshots_reject_missing_changed_oversized_and_escaping_files()
    -> Result<(), FixtureError> {
        let directory = std::env::temp_dir().join(format!(
            "pcs-s5-loader-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).map_err(|error| io(&directory, error))?;
        let root = directory
            .canonicalize()
            .map_err(|error| io(&directory, error))?;
        let result = snapshot_controls(&root);
        fs::remove_dir_all(&directory)
            .map_err(|error| io(&directory, error))?;
        result
    }

    fn snapshot_controls(root: &Path) -> Result<(), FixtureError> {
        let path = root.join("proof.bin");
        assert!(
            matches!(read(&path, 32), Err(FixtureError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound)
        );
        fs::write(&path, [0; 32]).map_err(|error| io(&path, error))?;
        assert_eq!(checked(root, "proof.bin", 32, digest(&[0; 32]))?, [0; 32]);
        assert!(matches!(
            read(&path, 31),
            Err(FixtureError::Size {
                actual: 32,
                maximum: 31
            })
        ));
        assert!(matches!(
            checked(root, "proof.bin", 32, digest(&[1; 32])),
            Err(FixtureError::Hash { .. })
        ));
        assert!(matches!(
            confined(root, "../proof.bin"),
            Err(FixtureError::Path { .. })
        ));
        assert!(matches!(
            confined(root, "/proof.bin"),
            Err(FixtureError::Path { .. })
        ));
        fs::write(&path, [1; 32]).map_err(|error| io(&path, error))?;
        assert!(matches!(
            checked(root, "proof.bin", 32, digest(&[0; 32])),
            Err(FixtureError::Hash { .. })
        ));
        assert!(matches!(inventory(root), Err(FixtureError::Path { .. })));
        Ok(())
    }
}
