use std::error::Error;

use b_spartan_core::{LayoutLimits, OriginalDimensions, PackedShape};
use b_spartan_pcs::{
    AdmissionError, CandidateGeometry, GeometryLimits, GeometryQuantity as Q,
    GeometryResources, ParameterError, PcsBranch, PcsEventCounts, PcsProfile,
};

type TestResult = Result<(), Box<dyn Error>>;

const ARITHMETIC_LIMITS: GeometryLimits = GeometryLimits {
    max_packed_elements: usize::MAX,
    max_row_width: usize::MAX,
    max_encoded_rows: usize::MAX,
    max_tree_depth: usize::MAX,
    max_allocation_bytes: usize::MAX,
    max_work_units: usize::MAX,
};

struct RecursiveCase {
    variables: u32,
    folds: &'static [u32],
    domains: &'static [usize],
    terminal: usize,
    rounds: usize,
    numerator: usize,
}

const RECURSIVE_CASES: [RecursiveCase; 20] = [
    RecursiveCase {
        variables: 9,
        folds: &[1, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 2,
        numerator: 165,
    },
    RecursiveCase {
        variables: 10,
        folds: &[2, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 3,
        numerator: 167,
    },
    RecursiveCase {
        variables: 11,
        folds: &[3, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 4,
        numerator: 169,
    },
    RecursiveCase {
        variables: 12,
        folds: &[4, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 5,
        numerator: 171,
    },
    RecursiveCase {
        variables: 13,
        folds: &[5, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 6,
        numerator: 173,
    },
    RecursiveCase {
        variables: 14,
        folds: &[6, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 7,
        numerator: 175,
    },
    RecursiveCase {
        variables: 15,
        folds: &[7, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 8,
        numerator: 177,
    },
    RecursiveCase {
        variables: 16,
        folds: &[8, 1],
        domains: &[1024, 512],
        terminal: 128,
        rounds: 9,
        numerator: 179,
    },
    RecursiveCase {
        variables: 17,
        folds: &[8, 1],
        domains: &[2048, 1024],
        terminal: 256,
        rounds: 9,
        numerator: 179,
    },
    RecursiveCase {
        variables: 18,
        folds: &[8, 2],
        domains: &[4096, 1024],
        terminal: 256,
        rounds: 10,
        numerator: 181,
    },
    RecursiveCase {
        variables: 19,
        folds: &[8, 3],
        domains: &[8192, 1024],
        terminal: 256,
        rounds: 11,
        numerator: 183,
    },
    RecursiveCase {
        variables: 20,
        folds: &[8, 4],
        domains: &[16384, 1024],
        terminal: 256,
        rounds: 12,
        numerator: 185,
    },
    RecursiveCase {
        variables: 21,
        folds: &[8, 5],
        domains: &[32768, 1024],
        terminal: 256,
        rounds: 13,
        numerator: 187,
    },
    RecursiveCase {
        variables: 22,
        folds: &[8, 6],
        domains: &[65536, 1024],
        terminal: 256,
        rounds: 14,
        numerator: 189,
    },
    RecursiveCase {
        variables: 23,
        folds: &[8, 7],
        domains: &[131_072, 1024],
        terminal: 256,
        rounds: 15,
        numerator: 191,
    },
    RecursiveCase {
        variables: 24,
        folds: &[8, 8],
        domains: &[262_144, 1024],
        terminal: 256,
        rounds: 16,
        numerator: 193,
    },
    RecursiveCase {
        variables: 25,
        folds: &[8, 8, 1],
        domains: &[524_288, 2048, 1024],
        terminal: 256,
        rounds: 17,
        numerator: 355,
    },
    RecursiveCase {
        variables: 26,
        folds: &[8, 8, 2],
        domains: &[1_048_576, 4096, 1024],
        terminal: 256,
        rounds: 18,
        numerator: 357,
    },
    RecursiveCase {
        variables: 27,
        folds: &[8, 8, 3],
        domains: &[2_097_152, 8192, 1024],
        terminal: 256,
        rounds: 19,
        numerator: 359,
    },
    RecursiveCase {
        variables: 28,
        folds: &[8, 8, 4],
        domains: &[4_194_304, 16384, 1024],
        terminal: 256,
        rounds: 20,
        numerator: 361,
    },
];

#[test]
fn direct_geometries_match_all_nine_hand_calculations() -> TestResult {
    for (packed, encoded_rows, tree_depth) in [
        (1, 4, 2),
        (2, 8, 3),
        (4, 16, 4),
        (8, 32, 5),
        (16, 64, 6),
        (32, 128, 7),
        (64, 256, 8),
        (128, 512, 9),
        (256, 1024, 10),
    ] {
        let geometry = CandidateGeometry::new(packed, &ARITHMETIC_LIMITS)?;
        assert_eq!(geometry.packed_elements(), packed);
        assert_eq!(geometry.branch(), PcsBranch::Direct);
        assert_eq!(geometry.terminal_elements(), packed);
        assert_eq!(geometry.levels().len(), 1);
        let level = &geometry.levels()[0];
        assert_eq!(level.input_elements, packed);
        assert_eq!(level.row_count, packed);
        assert_eq!(level.row_width, 1);
        assert_eq!(level.fold_variables, 0);
        assert_eq!(level.encoded_rows, encoded_rows);
        assert_eq!(level.tree_depth, tree_depth);
        assert_eq!(level.queries, 0);
        assert_eq!(
            geometry.events(),
            &PcsEventCounts {
                commitments: 1,
                native_recursive_steps: 0,
                initial_coefficients: 0,
                product_rounds: 0,
                query_events: 0,
                queried_rows: 0,
                row_batches: 0,
                beta_glues: 0,
                conditional_field_numerator: 0,
            }
        );
    }
    Ok(())
}

#[test]
fn recursive_geometries_match_twenty_independent_schedules() -> TestResult {
    for expected in RECURSIVE_CASES {
        let packed = 1_usize
            .checked_shl(expected.variables)
            .ok_or("test table shift overflow")?;
        let geometry = CandidateGeometry::new(packed, &ARITHMETIC_LIMITS)?;
        let branch = if expected.variables <= 16 {
            PcsBranch::SmallRecursive
        } else {
            PcsBranch::LargeRecursive
        };
        assert_eq!(geometry.branch(), branch);
        assert_eq!(geometry.packed_elements(), packed);
        assert_eq!(geometry.terminal_elements(), expected.terminal);
        assert_eq!(geometry.levels().len(), expected.folds.len());
        let mut input = packed;
        for ((level, fold), domain) in geometry
            .levels()
            .iter()
            .zip(expected.folds)
            .zip(expected.domains)
        {
            let rows = domain / 4;
            assert_eq!(level.input_elements, input);
            assert_eq!(level.row_count, rows);
            assert_eq!(level.row_width, input / rows);
            assert_eq!(level.fold_variables, *fold);
            assert_eq!(level.encoded_rows, *domain);
            assert_eq!(level.tree_depth, domain.ilog2());
            assert_eq!(level.queries, 160);
            input = rows;
        }
        assert_eq!(input, expected.terminal);
        let commitments = expected.folds.len();
        assert_eq!(
            geometry.events(),
            &PcsEventCounts {
                commitments,
                native_recursive_steps: commitments - 1,
                initial_coefficients: 1,
                product_rounds: expected.rounds,
                query_events: commitments,
                queried_rows: commitments * 160,
                row_batches: commitments - 1,
                beta_glues: commitments - 1,
                conditional_field_numerator: expected.numerator,
            }
        );
    }
    Ok(())
}

#[test]
fn resource_reports_match_independent_branch_boundary_totals() -> TestResult {
    for (packed, commitment, opening, allocation, work) in [
        (1, 304, 48, 352, 13),
        (256, 85_984, 4_128, 90_112, 3_583),
        (
            512,
            RESOURCES_512.commitment_payload_bytes,
            RESOURCES_512.opening_payload_bytes,
            RESOURCES_512.allocation_bytes,
            RESOURCES_512.work_units,
        ),
        (65_536, 5_361_600, 761_584, 6_123_184, 376_825),
        (131_072, 10_723_264, 773_872, 11_497_136, 709_305),
        (
            16_777_216,
            1_364_262_848,
            1_460_288,
            1_365_723_136,
            84_827_118,
        ),
        (
            33_554_432,
            2_728_632_224,
            1_527_568,
            2_730_159_792,
            169_574_224,
        ),
        (
            268_435_456,
            21_828_599_712,
            1_594_272,
            21_830_193_984,
            1_355_956_697,
        ),
    ] {
        let geometry = CandidateGeometry::new(packed, &ARITHMETIC_LIMITS)?;
        assert_eq!(
            geometry.resources(),
            &GeometryResources {
                commitment_payload_bytes: commitment,
                opening_payload_bytes: opening,
                allocation_bytes: allocation,
                work_units: work,
            }
        );
    }
    Ok(())
}

const RESOURCES_512: GeometryResources = GeometryResources {
    commitment_payload_bytes: 159_680,
    opening_payload_bytes: 111_008,
    allocation_bytes: 270_688,
    work_units: 11_044,
};

const EXACT_512: GeometryLimits = GeometryLimits {
    max_packed_elements: 512,
    max_row_width: 2,
    max_encoded_rows: 1024,
    max_tree_depth: 10,
    max_allocation_bytes: RESOURCES_512.allocation_bytes,
    max_work_units: RESOURCES_512.work_units,
};

#[test]
fn exact_and_aggregate_caps_enforce_all_resource_limits() -> TestResult {
    CandidateGeometry::new(512, &EXACT_512)?;
    for (limits, quantity, actual, limit) in [
        (
            GeometryLimits {
                max_packed_elements: 511,
                ..EXACT_512
            },
            Q::PackedElements,
            512,
            511,
        ),
        (
            GeometryLimits {
                max_row_width: 1,
                ..EXACT_512
            },
            Q::RowWidth,
            2,
            1,
        ),
        (
            GeometryLimits {
                max_encoded_rows: 1023,
                ..EXACT_512
            },
            Q::EncodedRows,
            1024,
            1023,
        ),
        (
            GeometryLimits {
                max_tree_depth: 9,
                ..EXACT_512
            },
            Q::TreeDepth,
            10,
            9,
        ),
        (
            GeometryLimits {
                max_allocation_bytes: RESOURCES_512.allocation_bytes - 1,
                ..EXACT_512
            },
            Q::AllocationBytes,
            RESOURCES_512.allocation_bytes,
            RESOURCES_512.allocation_bytes - 1,
        ),
        (
            GeometryLimits {
                max_work_units: RESOURCES_512.work_units - 1,
                ..EXACT_512
            },
            Q::WorkUnits,
            RESOURCES_512.work_units,
            RESOURCES_512.work_units - 1,
        ),
        (
            GeometryLimits {
                max_allocation_bytes: 200_000,
                ..EXACT_512
            },
            Q::AllocationBytes,
            RESOURCES_512.allocation_bytes,
            200_000,
        ),
        (
            GeometryLimits {
                max_work_units: 8_000,
                ..EXACT_512
            },
            Q::WorkUnits,
            RESOURCES_512.work_units,
            8_000,
        ),
    ] {
        assert_eq!(
            CandidateGeometry::new(512, &limits).err(),
            Some(ParameterError::LimitExceeded {
                quantity,
                actual,
                limit
            })
        );
    }
    Ok(())
}

#[test]
fn invalid_and_unsupported_packed_sizes_reject_without_tables() -> TestResult {
    CandidateGeometry::new(1, &ARITHMETIC_LIMITS)?;
    for elements in [0, 3, 255, 257, 511, 513, usize::MAX] {
        assert_eq!(
            CandidateGeometry::new(elements, &ARITHMETIC_LIMITS).err(),
            Some(ParameterError::InvalidPackedSize { elements })
        );
    }
    for elements in [1 << 29, usize::MAX / 2 + 1] {
        assert_eq!(
            CandidateGeometry::new(elements, &ARITHMETIC_LIMITS).err(),
            Some(ParameterError::UnsupportedDimension {
                variables: elements.ilog2()
            })
        );
    }
    Ok(())
}

#[test]
fn the_checked_core_shape_supplies_trusted_packed_size() -> TestResult {
    let limits = LayoutLimits {
        max_batch_size: usize::MAX,
        max_rows: usize::MAX,
        max_input_wires: usize::MAX,
        max_public_bits: usize::MAX,
        max_private_bits: usize::MAX,
        max_table_elements: usize::MAX,
        max_table_bytes: usize::MAX,
    };
    for (batch_size, packed, branch) in [
        (1, 1, PcsBranch::Direct),
        (257, 512, PcsBranch::SmallRecursive),
        (65_537, 131_072, PcsBranch::LargeRecursive),
    ] {
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &limits,
        )?;
        assert_eq!(shape.dimensions().packed_elements, packed);
        let geometry = CandidateGeometry::new(
            shape.dimensions().packed_elements,
            &ARITHMETIC_LIMITS,
        )?;
        assert_eq!(geometry.packed_elements(), packed);
        assert_eq!(geometry.branch(), branch);
    }
    Ok(())
}

#[test]
fn successful_geometry_never_grants_runtime_admission() -> TestResult {
    let profile = PcsProfile::try_from("ligerito-native-gf128-extension-v2")?;
    assert_eq!(profile, PcsProfile::LigeritoNativeGf128ExtensionV2);
    for (packed, branch) in [
        (1, PcsBranch::Direct),
        (512, PcsBranch::SmallRecursive),
        (131_072, PcsBranch::LargeRecursive),
    ] {
        let geometry = CandidateGeometry::new(packed, &ARITHMETIC_LIMITS)?;
        assert_eq!(geometry.branch(), branch);
    }
    assert_eq!(
        profile.check_admission(),
        Err(AdmissionError::UnapprovedProfile { profile })
    );
    Ok(())
}

#[test]
fn unknown_profiles_reject_exact_identifiers() -> TestResult {
    PcsProfile::try_from("ligerito-native-gf128-extension-v2")?;
    for identifier in [
        "",
        "ligerito-native-gf128-extension-v1",
        "ligerito-native-gf128-extension-v3",
        "ligerito-native-gf128-extension-v2 ",
        "ligerito-native-gf128-extension-v2\0",
        "LIGERITO-NATIVE-GF128-EXTENSION-V2",
    ] {
        assert_eq!(
            PcsProfile::try_from(identifier),
            Err(AdmissionError::UnknownProfile)
        );
    }
    Ok(())
}
