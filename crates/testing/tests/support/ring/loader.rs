use super::{
    config,
    error::FixtureError,
    fixture_format::{self, Records},
    record::{self, Record, digest},
};
use std::{
    fs,
    io::Read as _,
    path::{Component, Path, PathBuf},
};

// Replaced only when independently reviewed candidates are installed.
const MANIFEST_SHA256: &str =
    "837d083c1715a4b06b9db9cb6268a3c1fccae13a6f32f416e001020dffc206de";
const COMPLETE_SHA256: &str =
    "3b56dda931275571329e252193073d54cf69ea126e959d2f3109666c53154b28";

pub(crate) struct Corpus {
    pub(crate) records: Vec<Record>,
    root: PathBuf,
}

impl Corpus {
    pub(crate) fn load() -> Result<Self, FixtureError> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/ring-opening-v1");
        let manifest = read(&root, "manifest.tsv")?;
        if digest(&manifest) != fixture_format::hex(MANIFEST_SHA256)? {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Metadata,
            ));
        }
        let complete = read(&root, "COMPLETE.tsv")?;
        if digest(&complete) != fixture_format::hex(COMPLETE_SHA256)? {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Metadata,
            ));
        }
        let mut rows = Records::new(std::str::from_utf8(&manifest)?)?;
        let limits = header(&mut rows, &root)?;
        completion(&complete, &root, digest(&manifest), limits)?;
        let mut records = Vec::new();
        records.try_reserve_exact(32)?;
        let mut total = 0_usize;
        for (case, mutation) in record::inventory() {
            let record =
                Record::parse(&rows.next::<29>("case")?, case, mutation)?;
            let proof = asset(&root, &record)?;
            total = total
                .checked_add(proof.len())
                .ok_or(FixtureError::Overflow)?;
            records.push(record);
        }
        rows.finish()?;
        if total > 32 << 20 {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Resources,
            ));
        }
        names(
            &root,
            &["COMPLETE.tsv", "manifest.tsv", "proofs", "provenance"],
        )?;
        let proofs: Vec<_> = (0..28).map(|i| format!("{i:03}.bin")).collect();
        names(
            &root.join("proofs"),
            &proofs.iter().map(String::as_str).collect::<Vec<_>>(),
        )?;
        names(
            &root.join("provenance"),
            &[
                "generation-features.txt",
                "limits.tsv",
                "oracle-results.tsv",
                "source.tsv",
                "verifier-features.txt",
            ],
        )?;
        Ok(Self { records, root })
    }
    pub(crate) fn proof(
        &self,
        record: &Record,
    ) -> Result<Vec<u8>, FixtureError> {
        asset(&self.root, record)
    }
}

fn header(
    rows: &mut Records<'_, FixtureError>,
    root: &Path,
) -> Result<[u8; 32], FixtureError> {
    rows.fixed(["format", "ring-opening-manifest-v1"])?;
    rows.fixed(["corpus", "ring-opening-fixtures-v1"])?;
    rows.fixed(["contract", "pr4-ring-consumer-v1", config::CONTRACT_HASH])?;
    let source = rows.next::<4>("source")?;
    for value in &source[1..3] {
        if fixture_format::hex::<20>(value)? == [0; 20] {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Metadata,
            ));
        }
    }
    check_hash(root, "provenance/source.tsv", source[3])?;
    let lock = rows.next::<2>("lock")?;
    if fixture_format::hex::<32>(lock[1])?
        != digest(include_bytes!("../../../../../Cargo.lock"))
    {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Metadata,
        ));
    }
    rows.fixed(["target", "aarch64-apple-darwin", "1.98.1"])?;
    let features = rows.next::<3>("features")?;
    check_hash(root, "provenance/generation-features.txt", features[1])?;
    check_hash(root, "provenance/verifier-features.txt", features[2])?;
    rows.fixed(["wire", "1", "1", "ligerito-native-gf128-extension-v2"])?;
    rows.fixed([
        "layout",
        "row-major/point-msb/pack-lsb128-v1",
        "tower128-ghash-native-v1",
    ])?;
    rows.fixed(["seed", "0xb120261117"])?;
    rows.fixed(["derivation", "ring-factored-table-v1"])?;
    rows.fixed(["shape", "s3-numeric-shell-v1"])?;
    rows.fixed(["transcript", "core-fresh-ring-component-context-v1"])?;
    let limits = rows.next::<3>("limits")?;
    if limits[1] != "pr4-ring-fixture-limits-v1" {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Metadata,
        ));
    }
    check_hash(root, "provenance/limits.tsv", limits[2])?;
    dependencies(rows)?;
    rows.fixed([
        "p3",
        "https://github.com/cyberbono3/Plonky3",
        "f09676cc247dca9ab257314ed89ae9284540a03f",
    ])?;
    Ok(fixture_format::hex(limits[2])?)
}

fn dependencies(
    rows: &mut Records<'_, FixtureError>,
) -> Result<(), FixtureError> {
    for (name, version, hash) in [
        (
            "ligerito",
            "0.8.0",
            "2e14d2d13954c21a5152d4b2e35b8256f68b0064f332b2b327818fc74b166785",
        ),
        (
            "ligerito-binary-fields",
            "0.7.2",
            "793e9a4386f3a39711a35e33fd0753730e07051bc8f6c3316c5f97ea51269742",
        ),
        (
            "ligerito-merkle",
            "0.7.1",
            "f249dc3421f2e799c78457b928c864a1a69045c61eb18611d1bd541cbc49adcd",
        ),
        (
            "ligerito-reed-solomon",
            "0.7.0",
            "62a532eaec331489295f88c9344a047efbebdc0865d4e01963a90ff87e870e41",
        ),
    ] {
        rows.fixed(["dependency", name, version, hash])?;
    }
    Ok(())
}

fn completion(
    bytes: &[u8],
    root: &Path,
    manifest: [u8; 32],
    limits: [u8; 32],
) -> Result<(), FixtureError> {
    let mut rows = Records::new(std::str::from_utf8(bytes)?)?;
    rows.fixed(["format", "ring-opening-candidate-complete-v1"])?;
    rows.fixed(["manifest", &record::hex(&manifest)])?;
    rows.fixed(["limits", &record::hex(&limits)])?;
    let oracle = rows.next::<2>("oracle")?;
    check_hash(root, "provenance/oracle-results.tsv", oracle[1])?;
    rows.fixed(["cases", "32"])?;
    rows.fixed(["proofs", "28"])?;
    let elapsed = rows.next::<2>("elapsed_ms")?;
    if fixture_format::decimal(elapsed[1], rows.number)? > 3_600_000 {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Resources,
        ));
    }
    rows.finish()
}

fn check_hash(root: &Path, path: &str, hash: &str) -> Result<(), FixtureError> {
    if digest(&read(root, path)?) != fixture_format::hex(hash)? {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Metadata,
        ));
    }
    Ok(())
}

fn asset(root: &Path, record: &Record) -> Result<Vec<u8>, FixtureError> {
    if !(0..28).any(|i| record.path == format!("proofs/{i:03}.bin")) {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Metadata,
        ));
    }
    let bytes = read(root, &record.path)?;
    if bytes.len() != record.length || digest(&bytes) != record.hash {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Proof,
        ));
    }
    Ok(bytes)
}

fn read(root: &Path, relative: &str) -> Result<Vec<u8>, FixtureError> {
    for ancestor in root.ancestors() {
        let metadata = fs::symlink_metadata(ancestor).map_err(|source| {
            FixtureError::Io {
                path: ancestor.into(),
                source,
            }
        })?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Metadata,
            ));
        }
    }
    let mut path = root.to_owned();
    for component in Path::new(relative).components() {
        let Component::Normal(part) = component else {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Metadata,
            ));
        };
        path.push(part);
        let metadata =
            fs::symlink_metadata(&path).map_err(|source| FixtureError::Io {
                path: path.clone(),
                source,
            })?;
        if metadata.file_type().is_symlink() {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Metadata,
            ));
        }
    }
    let metadata =
        fs::symlink_metadata(&path).map_err(|source| FixtureError::Io {
            path: path.clone(),
            source,
        })?;
    if !metadata.is_file() {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Metadata,
        ));
    }
    let file = fs::File::open(&path).map_err(|source| FixtureError::Io {
        path: path.clone(),
        source,
    })?;
    let before = file.metadata().map_err(|source| FixtureError::Io {
        path: path.clone(),
        source,
    })?;
    if before.len() > config::FILE_CAP as u64 {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Resources,
        ));
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(config::FILE_CAP + 1)?;
    let mut bounded = file.take((config::FILE_CAP + 1) as u64);
    bounded
        .read_to_end(&mut bytes)
        .map_err(|source| FixtureError::Io {
            path: path.clone(),
            source,
        })?;
    let after = bounded
        .into_inner()
        .metadata()
        .map_err(|source| FixtureError::Io { path, source })?;
    if bytes.len() as u64 != before.len()
        || before.len() != after.len()
        || before.modified().map_err(|source| FixtureError::Io {
            path: root.join(relative),
            source,
        })? != after.modified().map_err(|source| FixtureError::Io {
            path: root.join(relative),
            source,
        })?
    {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Proof,
        ));
    }
    Ok(bytes)
}

fn names(directory: &Path, expected: &[&str]) -> Result<(), FixtureError> {
    let entries =
        fs::read_dir(directory).map_err(|source| FixtureError::Io {
            path: directory.into(),
            source,
        })?;
    let maximum = expected
        .len()
        .checked_add(1)
        .ok_or(FixtureError::Overflow)?;
    let mut actual = Vec::new();
    actual.try_reserve_exact(maximum)?;
    for entry in entries.take(maximum) {
        actual.push(
            entry
                .map_err(|source| FixtureError::Io {
                    path: directory.into(),
                    source,
                })?
                .file_name(),
        );
    }
    actual.sort();
    if actual
        .iter()
        .map(|name| name.to_str())
        .ne(expected.iter().copied().map(Some))
    {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Metadata,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::error::FixtureCheckpoint;
    use super::*;

    fn io(path: &Path, source: std::io::Error) -> FixtureError {
        FixtureError::Io {
            path: path.into(),
            source,
        }
    }

    #[test]
    fn bounded_loader_rejects_changed_missing_oversized_and_unconfined_assets()
    -> Result<(), FixtureError> {
        let temporary = std::env::temp_dir();
        let root = fs::canonicalize(&temporary)
            .map_err(|source| io(&temporary, source))?
            .join(format!("b-spartan-ring-fixtures-{}", std::process::id()));
        fs::create_dir(&root).map_err(|source| io(&root, source))?;
        let path = root.join("sample.bin");
        fs::write(&path, b"accepted").map_err(|source| io(&path, source))?;
        assert_eq!(read(&root, "sample.bin")?, b"accepted");
        names(&root, &["sample.bin"])?;
        check_hash(&root, "sample.bin", &record::hex(&digest(b"accepted")))?;
        assert!(matches!(
            check_hash(&root, "sample.bin", &record::hex(&[0; 32])),
            Err(FixtureError::Integrity(FixtureCheckpoint::Metadata))
        ));
        let missing_root = root.join("missing-root");
        assert!(matches!(
            read(&missing_root, "sample.bin"),
            Err(FixtureError::Io { path, source })
                if path == missing_root && source.kind() == std::io::ErrorKind::NotFound
        ));
        assert!(
            matches!(read(&root, "missing.bin"), Err(FixtureError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound)
        );
        assert!(matches!(
            read(&root, "../sample.bin"),
            Err(FixtureError::Integrity(FixtureCheckpoint::Metadata))
        ));
        assert!(matches!(
            names(&root, &[]),
            Err(FixtureError::Integrity(FixtureCheckpoint::Metadata))
        ));
        let mut stale = Records::new("format\tring-opening-manifest-v0\n")?;
        assert!(matches!(
            header(&mut stale, &root),
            Err(FixtureError::Metadata(
                fixture_format::MetadataError::Record { line: 1, column: 1 }
            ))
        ));
        let oversized = root.join("oversized.bin");
        fs::File::create(&oversized)
            .and_then(|file| file.set_len(config::FILE_CAP as u64 + 1))
            .map_err(|source| io(&oversized, source))?;
        assert!(matches!(
            read(&root, "oversized.bin"),
            Err(FixtureError::Integrity(FixtureCheckpoint::Resources))
        ));
        let directory = root.join("directory");
        fs::create_dir(&directory).map_err(|source| io(&directory, source))?;
        assert!(matches!(
            read(&root, "directory"),
            Err(FixtureError::Integrity(FixtureCheckpoint::Metadata))
        ));
        #[cfg(unix)]
        check_permissions(&root)?;
        #[cfg(unix)]
        check_symlinks(&root)?;
        fs::remove_dir_all(&root).map_err(|source| io(&root, source))?;
        Ok(())
    }

    #[cfg(unix)]
    fn check_symlinks(root: &Path) -> Result<(), FixtureError> {
        let link = root.join("link");
        std::os::unix::fs::symlink("sample.bin", &link)
            .map_err(|source| io(&link, source))?;
        assert!(matches!(
            read(root, "link"),
            Err(FixtureError::Integrity(FixtureCheckpoint::Metadata))
        ));
        let parent = root.join("linked-root");
        std::os::unix::fs::symlink(root, &parent)
            .map_err(|source| io(&parent, source))?;
        assert!(matches!(
            read(&parent, "sample.bin"),
            Err(FixtureError::Integrity(FixtureCheckpoint::Metadata))
        ));
        Ok(())
    }

    #[cfg(unix)]
    fn check_permissions(root: &Path) -> Result<(), FixtureError> {
        use std::os::unix::fs::PermissionsExt;

        let path = root.join("sample.bin");
        let permissions = fs::metadata(&path)
            .map_err(|source| io(&path, source))?
            .permissions();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o0))
            .map_err(|source| io(&path, source))?;
        let expected = fs::File::open(&path).map(drop);
        let actual = read(root, "sample.bin");
        fs::set_permissions(&path, permissions)
            .map_err(|source| io(&path, source))?;
        match expected {
            Ok(()) => assert_eq!(actual?, b"accepted"),
            Err(expected) => {
                assert_eq!(
                    expected.kind(),
                    std::io::ErrorKind::PermissionDenied
                );
                assert!(matches!(
                    actual,
                    Err(FixtureError::Io { path: actual_path, source })
                        if actual_path == path && source.kind() == expected.kind()
                ));
            }
        }
        Ok(())
    }
}
