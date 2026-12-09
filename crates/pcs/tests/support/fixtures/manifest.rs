use super::{
    DIMENSIONS, FILE_CAP, FixtureError, MODES, assets::digest, decimal, hex,
};

pub(super) struct Manifest {
    pub(super) cases: Vec<Case>,
    pub(super) cuts: Vec<Cutset>,
}

pub(super) struct Case {
    pub(super) id: String,
    pub(super) n: usize,
    pub(super) mode: usize,
    pub(super) expected: Expected,
    pub(super) slot: usize,
    pub(super) length: usize,
    pub(super) hash: [u8; 32],
    pub(super) root: [u8; 32],
    pub(super) point: Vec<[u8; 16]>,
    pub(super) value: [u8; 16],
}

pub(super) struct Cutset {
    pub(super) parent: String,
    pub(super) slot: usize,
    pub(super) count: usize,
    pub(super) hash: [u8; 32],
    pub(super) coverage: [u8; 32],
}

pub(super) use super::fixture_outcome::Expected;

type Records<'a> = super::fixture_format::Records<'a, FixtureError>;

const CAPTURE_LOCK_SHA256: &str =
    "85feddb03916d412a9b89f095a88b45c4f1eb74426f0f5ed2f5ad01e94cb6d26";
const BLAKE3_REPLAY_LOCK_SHA256: &str =
    "441c8c6badf642129cdde3eea459342b13320fb0241efcb189672cc40140e9b2";
const COMMAND_REPLAY_LOCK_SHA256: &str =
    "2036d324f1804432cdf0924a26d32ac78344a2251a93fe80a1cd81699b70d10f";

const SHA256_REPLAY_LOCK_SHA256: &str =
    "7d93524e67fc131c06457f9f34994dfe5830dd7c2c41ccdfac837943dfb22bc2";
const SHA256_REPLAY_LOCK_DIGEST: [u8; 32] = [
    0x7d, 0x93, 0x52, 0x4e, 0x67, 0xfc, 0x13, 0x1c, 0x06, 0x45, 0x7f, 0x9f,
    0x34, 0x99, 0x4d, 0xfe, 0x58, 0x30, 0xdd, 0x7c, 0x2c, 0x41, 0xcc, 0xdf,
    0xac, 0x83, 0x79, 0x43, 0xdf, 0xb2, 0x2b, 0xc2,
];
const KECCAK_REPLAY_LOCK_SHA256: &str =
    "ebb49e5c086e2fdd1c78c07871e24c175ef2512d321a7bcb0093dea0d217cc04";
const KECCAK_REPLAY_LOCK_DIGEST: [u8; 32] = [
    0xeb, 0xb4, 0x9e, 0x5c, 0x08, 0x6e, 0x2f, 0xdd, 0x1c, 0x78, 0xc0, 0x78,
    0x71, 0xe2, 0x4c, 0x17, 0x5e, 0xf2, 0x51, 0x2d, 0x32, 0x1a, 0x7b, 0xcb,
    0x00, 0x93, 0xde, 0xa0, 0xd2, 0x17, 0xcc, 0x04,
];
const HASHES_REPLAY_LOCK_SHA256: &str =
    "c44c54e10a4dff4588cd883a77eede522f9e1de188f4d1a09775338ca03a6753";
const HASHES_REPLAY_LOCK_DIGEST: [u8; 32] = [
    0xc4, 0x4c, 0x54, 0xe1, 0x0a, 0x4d, 0xff, 0x45, 0x88, 0xcd, 0x88, 0x3a,
    0x77, 0xee, 0xde, 0x52, 0x2f, 0x9e, 0x1d, 0xe1, 0x88, 0xf4, 0xd1, 0xa0,
    0x97, 0x75, 0x33, 0x8c, 0xa0, 0x3a, 0x67, 0x53,
];

impl Manifest {
    pub(super) fn parse(text: &str) -> Result<Self, FixtureError> {
        let mut records = Records::new(text)?;
        header(&mut records)?;
        let mut cases = Vec::new();
        cases.try_reserve_exact(59)?;
        for _ in 0..59 {
            cases.push(Case::parse(&records.next::<24>("case")?)?);
        }
        if cases.windows(2).any(|pair| pair[0].id >= pair[1].id) {
            return Err(FixtureError::Record {
                line: records.number,
            });
        }
        inventory(&cases)?;
        let mut cuts = Vec::new();
        cuts.try_reserve_exact(18)?;
        for case in cases
            .iter()
            .filter(|case| case.expected == Expected::Accept)
        {
            cuts.push(Cutset::parse(records.next::<7>("cuts")?, case)?);
        }
        records.finish()?;
        Ok(Self { cases, cuts })
    }
}

fn header(records: &mut Records<'_>) -> Result<(), FixtureError> {
    records.fixed(["format", "pcs-opening-manifest-v1"])?;
    records.fixed(["corpus", "pcs-opening-fixtures-v1"])?;
    records.fixed([
        "contract",
        "pcs-s5-component-v1",
        "dbe5dd20e898bf600b8f5318331d72ac89362c68cde5a149e5c7ed7a343d6558",
    ])?;
    let source = records.next::<5>("source")?;
    for value in &source[1..4] {
        hex::<20>(value)?;
    }
    hex::<32>(source[4])?;
    lock_identity(
        records,
        digest(include_bytes!("../../../../../Cargo.lock")),
    )?;
    records.fixed(["target", "aarch64-apple-darwin", "1.98.1"])?;
    let features = records.next::<3>("features")?;
    hex::<32>(features[1])?;
    hex::<32>(features[2])?;
    records.fixed(["wire", "1", "ligerito-native-gf128-extension-v2"])?;
    records.fixed([
        "layout",
        "row-major/point-msb/pack-lsb128-v1",
        "tower128-ghash-native-v1",
    ])?;
    records.fixed(["seed", "0xb120261117"])?;
    records.fixed(["transcript", "core-fresh-v1"])?;
    dependencies(records)?;
    records.fixed([
        "p3",
        "https://github.com/cyberbono3/Plonky3",
        "f09676cc247dca9ab257314ed89ae9284540a03f",
    ])
}

fn lock_identity(
    records: &mut Records<'_>,
    replay_digest: [u8; 32],
) -> Result<(), FixtureError> {
    let lock = records.next::<2>("lock")?;
    let captured = hex::<32>(CAPTURE_LOCK_SHA256)?;
    let qualified = hex::<32>(BLAKE3_REPLAY_LOCK_SHA256)?;
    let command = hex::<32>(COMMAND_REPLAY_LOCK_SHA256)?;
    if hex::<32>(lock[1])? != captured
        || ![
            captured,
            qualified,
            command,
            SHA256_REPLAY_LOCK_DIGEST,
            KECCAK_REPLAY_LOCK_DIGEST,
            HASHES_REPLAY_LOCK_DIGEST,
        ]
        .contains(&replay_digest)
    {
        return Err(FixtureError::Record {
            line: records.number,
        });
    }
    Ok(())
}

fn dependencies(records: &mut Records<'_>) -> Result<(), FixtureError> {
    let lock = include_str!("../../../../../Cargo.lock");
    for (name, version) in [
        ("ligerito", "0.8.0"),
        ("ligerito-binary-fields", "0.7.2"),
        ("ligerito-merkle", "0.7.1"),
        ("ligerito-reed-solomon", "0.7.0"),
    ] {
        let row = records.next::<4>("dependency")?;
        hex::<32>(row[3])?;
        let package = format!(
            "name = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"",
            row[3]
        );
        if row[1] != name || row[2] != version || !lock.contains(&package) {
            return Err(FixtureError::Record {
                line: records.number,
            });
        }
    }
    Ok(())
}

impl Case {
    fn parse(row: &[&str; 24]) -> Result<Self, FixtureError> {
        let n = decimal(row[2])?;
        let dimension = DIMENSIONS
            .iter()
            .position(|&value| n == value)
            .ok_or(FixtureError::Record { line: 0 })?;
        let mode = MODES
            .iter()
            .position(|&value| row[3] == value)
            .ok_or(FixtureError::Record { line: 0 })?;
        let parent = format!("pcs/opening-v1/n{n}/{}", row[3]);
        validate_shape(row, n)?;
        let expected = Expected::try_from(row[16])?;
        let suffix = row[15];
        let id = if suffix == "-" {
            parent.clone()
        } else {
            format!("{parent}/{suffix}")
        };
        if row[1] != id
            || row[1].len() > 256
            || row[17] != expected.checkpoint(n <= 8)
        {
            return Err(FixtureError::Context { case: id });
        }
        let slot = proof_slot(dimension, mode, suffix)?;
        let expected_parent = if suffix == "-" { "-" } else { parent.as_str() };
        if row[14] != expected_parent
            || (suffix == "-") != (expected == Expected::Accept)
            || row[18] != format!("proofs/{slot:03}.bin")
        {
            return Err(FixtureError::Context { case: id });
        }
        let length = decimal(row[19])?;
        if !(16..=FILE_CAP).contains(&length) {
            return Err(FixtureError::Size {
                actual: length as u64,
                maximum: FILE_CAP,
            });
        }
        let point = point(row[22], n)?;
        Ok(Self {
            id,
            n,
            mode,
            expected,
            slot,
            length,
            hash: hex(row[20])?,
            root: hex(row[21])?,
            point,
            value: hex(row[23])?,
        })
    }
}

fn validate_shape(row: &[&str; 24], n: usize) -> Result<(), FixtureError> {
    let branch = match n {
        0..=8 => "direct",
        9..=16 => "small_recursive",
        _ => "large_recursive",
    };
    let p = 1_usize << n;
    for (text, expected) in
        row[5..14].iter().zip([p, 1, 0, 0, p, 1, 128, 256, p])
    {
        if decimal(text)? != expected {
            return Err(FixtureError::Context {
                case: row[1].to_owned(),
            });
        }
    }
    if row[4] != branch {
        return Err(FixtureError::Context {
            case: row[1].to_owned(),
        });
    }
    Ok(())
}

fn point(text: &str, n: usize) -> Result<Vec<[u8; 16]>, FixtureError> {
    if n == 0 {
        return if text == "-" {
            Ok(Vec::new())
        } else {
            Err(FixtureError::Hex)
        };
    }
    if text.len() != n * 32 || !text.is_ascii() {
        return Err(FixtureError::Hex);
    }
    let mut point = Vec::new();
    point.try_reserve_exact(n)?;
    for chunk in text.as_bytes().as_chunks::<32>().0 {
        point.push(hex(std::str::from_utf8(chunk)?)?);
    }
    Ok(point)
}

fn proof_slot(
    dimension: usize,
    mode: usize,
    suffix: &str,
) -> Result<usize, FixtureError> {
    let parent = dimension * 3 + mode;
    match suffix {
        "-" | "value-plus-one" => Ok(parent),
        "root-from-mixed" if mode == 0 => Ok(parent),
        "point-first-plus-one" if mode == 0 && dimension > 0 => Ok(parent),
        "table-first-plus-one" if mode == 0 && dimension < 3 => {
            Ok(18 + dimension)
        }
        "level0-row0-field0-plus-one" if mode == 0 && dimension >= 3 => {
            Ok(21 + (dimension - 3) * 3)
        }
        "level0-sibling0-bit0" if mode == 0 && dimension >= 3 => {
            Ok(22 + (dimension - 3) * 3)
        }
        "terminal-first-plus-one" if mode == 0 && dimension >= 3 => {
            Ok(23 + (dimension - 3) * 3)
        }
        _ => Err(FixtureError::Record { line: 0 }),
    }
}

fn inventory(cases: &[Case]) -> Result<(), FixtureError> {
    let mut expected = Vec::new();
    expected.try_reserve_exact(59)?;
    for n in DIMENSIONS {
        for (mode, name) in MODES.iter().enumerate() {
            push_case_ids(&mut expected, n, mode, name);
        }
    }
    expected.sort();
    if !cases.iter().map(|case| &case.id).eq(expected.iter()) {
        return Err(FixtureError::Record { line: 0 });
    }
    validate_shared_proofs(cases)
}

fn push_case_ids(
    expected: &mut Vec<String>,
    n: usize,
    mode: usize,
    name: &str,
) {
    let base = format!("pcs/opening-v1/n{n}/{name}");
    expected.push(base.clone());
    expected.push(format!("{base}/value-plus-one"));
    if mode == 0 {
        expected.push(format!("{base}/root-from-mixed"));
        if n > 0 {
            expected.push(format!("{base}/point-first-plus-one"));
        }
        if n <= 8 {
            expected.push(format!("{base}/table-first-plus-one"));
        } else {
            for suffix in [
                "level0-row0-field0-plus-one",
                "level0-sibling0-bit0",
                "terminal-first-plus-one",
            ] {
                expected.push(format!("{base}/{suffix}"));
            }
        }
    }
}

fn validate_shared_proofs(cases: &[Case]) -> Result<(), FixtureError> {
    for case in cases {
        if case.slot < 18 {
            let parent = cases
                .iter()
                .find(|parent| {
                    parent.expected == Expected::Accept
                        && parent.slot == case.slot
                })
                .ok_or(FixtureError::Record { line: 0 })?;
            if case.length != parent.length || case.hash != parent.hash {
                return Err(FixtureError::Context {
                    case: case.id.clone(),
                });
            }
        }
    }
    Ok(())
}

impl Cutset {
    fn parse(row: [&str; 7], parent: &Case) -> Result<Self, FixtureError> {
        let count = decimal(row[3])?;
        let length = count.checked_mul(8).ok_or(FixtureError::Overflow)?;
        if row[1] != parent.id
            || row[2] != format!("cuts/{:03}.u64le", parent.slot)
            || decimal(row[4])? != length
            || count == 0
            || length > FILE_CAP
        {
            return Err(FixtureError::Context {
                case: parent.id.clone(),
            });
        }
        Ok(Self {
            parent: parent.id.clone(),
            slot: parent.slot,
            count,
            hash: hex(row[5])?,
            coverage: hex(row[6])?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use b_spartan_pcs::{OpeningError, OpeningPart};

    #[test]
    fn qualified_replay_preserves_the_original_capture_identity()
    -> Result<(), FixtureError> {
        let text = include_str!("../../fixtures/opening-v1/manifest.tsv");
        let valid = Manifest::parse(text)?;
        assert_eq!(valid.cases.len(), 59);
        assert_eq!(valid.cuts.len(), 18);
        for wrong in [
            BLAKE3_REPLAY_LOCK_SHA256,
            COMMAND_REPLAY_LOCK_SHA256,
            SHA256_REPLAY_LOCK_SHA256,
            KECCAK_REPLAY_LOCK_SHA256,
            HASHES_REPLAY_LOCK_SHA256,
            &"00".repeat(32),
        ] {
            let altered = text.replacen(CAPTURE_LOCK_SHA256, wrong, 1);
            assert!(matches!(
                Manifest::parse(&altered),
                Err(FixtureError::Record { line: 5 })
            ));
        }
        assert_eq!(Manifest::parse(text)?.cases.len(), 59);
        Ok(())
    }

    #[test]
    fn only_the_capture_and_qualified_replay_locks_are_admitted()
    -> Result<(), FixtureError> {
        let text = format!("lock\t{CAPTURE_LOCK_SHA256}\n");
        let current = digest(include_bytes!("../../../../../Cargo.lock"));
        for replay in [
            CAPTURE_LOCK_SHA256,
            BLAKE3_REPLAY_LOCK_SHA256,
            COMMAND_REPLAY_LOCK_SHA256,
            SHA256_REPLAY_LOCK_SHA256,
            KECCAK_REPLAY_LOCK_SHA256,
            HASHES_REPLAY_LOCK_SHA256,
        ] {
            let mut records = Records::new(&text)?;
            let replay_digest = hex::<32>(replay)?;
            lock_identity(&mut records, replay_digest)?;
            records.finish()?;
        }
        assert!(matches!(
            lock_identity(&mut Records::new(&text)?, [0; 32]),
            Err(FixtureError::Record { line: 1 })
        ));
        assert!(matches!(
            lock_identity(&mut Records::new("lock\t00FF\n")?, current),
            Err(FixtureError::Hex)
        ));
        assert!(matches!(
            lock_identity(&mut Records::new("unknown\tvalue\n")?, current),
            Err(FixtureError::Record { line: 1 })
        ));
        lock_identity(&mut Records::new(&text)?, current)?;
        Ok(())
    }

    #[test]
    fn unqualified_dependency_and_workspace_lock_changes_reject()
    -> Result<(), FixtureError> {
        let text = format!("lock\t{CAPTURE_LOCK_SHA256}\n");
        let lock = include_str!("../../../../../Cargo.lock");
        lock_identity(&mut Records::new(&text)?, digest(lock.as_bytes()))?;
        for (original, replacement) in [
            (
                "name = \"ligerito\"\nversion = \"0.8.0\"",
                "name = \"ligerito\"\nversion = \"0.8.1\"",
            ),
            (
                "2e14d2d13954c21a5152d4b2e35b8256f68b0064f332b2b327818fc74b166785",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "f09676cc247dca9ab257314ed89ae9284540a03f",
                "0000000000000000000000000000000000000000",
            ),
            ("b-spartan-hashes", "unqualified-hashes-application"),
            // The qualified application closure requires core and excludes testing.
            ("\"b-spartan-core\",\n \"p3-blake3\"", "\"p3-blake3\""),
            (
                "\"p3-blake3\",\n \"p3-keccak\"",
                "\"b-spartan-tests\",\n \"p3-blake3\",\n \"p3-keccak\"",
            ),
        ] {
            let altered = lock.replacen(original, replacement, 1);
            assert_ne!(altered, lock);
            assert!(matches!(
                lock_identity(
                    &mut Records::new(&text)?,
                    digest(altered.as_bytes())
                ),
                Err(FixtureError::Record { line: 1 })
            ));
        }
        Ok(())
    }

    #[test]
    fn records_require_exact_canonical_columns_and_line_endings()
    -> Result<(), FixtureError> {
        let mut valid = Records::new("format\tpcs-opening-manifest-v1\n")?;
        valid.fixed(["format", "pcs-opening-manifest-v1"])?;
        for invalid in [
            "format\tvalue",
            "\u{feff}format\tvalue\n",
            "format\tvalue\r\n",
        ] {
            assert!(matches!(
                Records::new(invalid),
                Err(FixtureError::Record { line: 0 })
            ));
        }
        for invalid in [
            "\n",
            "format\t\n",
            "format\tvalue\textra\n",
            "unknown\tvalue\n",
        ] {
            assert!(matches!(
                Records::new(invalid)?.next::<2>("format"),
                Err(FixtureError::Record { line: 1 })
            ));
        }
        assert!(matches!(
            Manifest::parse("format\tpcs-opening-manifest-v1\n"),
            Err(FixtureError::Record { line: 2 })
        ));
        Ok(())
    }

    #[test]
    fn scalar_context_rejects_wrong_shape_checkpoint_parent_and_asset()
    -> Result<(), FixtureError> {
        let digest = "00".repeat(32);
        let value = "00".repeat(16);
        let row = [
            "case",
            "pcs/opening-v1/n0/full_field",
            "0",
            "full_field",
            "direct",
            "1",
            "1",
            "0",
            "0",
            "1",
            "1",
            "128",
            "256",
            "1",
            "-",
            "-",
            "accept",
            "pcs.direct",
            "proofs/000.bin",
            "32",
            &digest,
            &digest,
            "-",
            &value,
        ];
        let parsed = Case::parse(&row)?;
        assert_eq!(parsed.slot, 0);
        assert_eq!(parsed.expected, Expected::Accept);
        for (column, wrong) in [
            (4, "small_recursive"),
            (5, "2"),
            (14, "parent"),
            (17, "pcs.terminal"),
            (18, "../000.bin"),
        ] {
            let mut altered = row;
            altered[column] = wrong;
            assert!(matches!(
                Case::parse(&altered),
                Err(FixtureError::Context { .. })
            ));
        }
        let mut altered = row;
        altered[22] = "00";
        assert!(matches!(Case::parse(&altered), Err(FixtureError::Hex)));
        Ok(())
    }

    #[test]
    fn expected_errors_preserve_exact_owner_coordinates()
    -> Result<(), FixtureError> {
        assert!(
            Expected::try_from("Sumcheck:0:0")?
                .matches(&Err(OpeningError::Sumcheck { level: 0, round: 0 }))
        );
        let authentication = Expected::try_from("Authentication:1")?;
        assert!(
            authentication
                .matches(&Err(OpeningError::Authentication { level: 1 }))
        );
        assert!(
            !authentication
                .matches(&Err(OpeningError::Authentication { level: 0 }))
        );
        let siblings = Expected::try_from("Count:Siblings:7:8")?;
        assert!(siblings.matches(&Err(OpeningError::Count {
            part: OpeningPart::Siblings,
            expected: 7,
            actual: 8,
        })));
        assert!(!siblings.matches(&Err(OpeningError::Count {
            part: OpeningPart::Siblings,
            expected: 6,
            actual: 8,
        })));
        assert!(!siblings.matches(&Err(OpeningError::Count {
            part: OpeningPart::Siblings,
            expected: 7,
            actual: 9,
        })));
        for invalid in [
            "Sumcheck:0:1",
            "Authentication:01",
            "Count:Siblings:1",
            "unknown",
        ] {
            assert!(matches!(
                Expected::try_from(invalid).map_err(FixtureError::from),
                Err(FixtureError::Record { .. })
            ));
        }
        Ok(())
    }
}
