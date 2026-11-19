use thiserror::Error;

const QUERIES: usize = 160;

/// The selected draft identifier, without runtime approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcsProfile {
    LigeritoNativeGf128ExtensionV2,
}

/// Unknown identifiers and known profiles lacking technical approval.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdmissionError {
    #[error("unknown PCS profile")]
    UnknownProfile,
    #[error("PCS profile {profile:?} has no runtime approval")]
    UnapprovedProfile { profile: PcsProfile },
}

impl TryFrom<&str> for PcsProfile {
    type Error = AdmissionError;

    fn try_from(identifier: &str) -> Result<Self, Self::Error> {
        match identifier {
            "ligerito-native-gf128-extension-v2" => {
                Ok(Self::LigeritoNativeGf128ExtensionV2)
            }
            _ => Err(AdmissionError::UnknownProfile),
        }
    }
}

impl PcsProfile {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn check_admission(self) -> Result<(), AdmissionError> {
        match self {
            Self::LigeritoNativeGf128ExtensionV2 => {
                Err(AdmissionError::UnapprovedProfile { profile: self })
            }
        }
    }
}

/// Candidate O2 branch; none is an approved runtime profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcsBranch {
    Direct,
    SmallRecursive,
    LargeRecursive,
}

/// Caller caps on the geometry model, not a complete native resource budget.
pub struct GeometryLimits {
    pub max_packed_elements: usize,
    pub max_row_width: usize,
    pub max_encoded_rows: usize,
    pub max_tree_depth: usize,
    pub max_allocation_bytes: usize,
    pub max_work_units: usize,
}

/// The dimension or modeled aggregate involved in a parameter error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeometryQuantity {
    PackedElements,
    RowWidth,
    EncodedRows,
    TreeDepth,
    AllocationBytes,
    WorkUnits,
}

/// Invalid sizes, unsupported folds, representation failures and caller caps.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParameterError {
    #[error("packed table size {elements} is not a nonzero power of two")]
    InvalidPackedSize { elements: usize },
    #[error("packed table dimension {variables} exceeds 28")]
    UnsupportedDimension { variables: u32 },
    #[error("fold {fold_variables} is invalid for {input_elements} elements")]
    InvalidFold {
        input_elements: usize,
        fold_variables: u32,
    },
    #[error("{queries} queries do not fit the selected domain {encoded_rows}")]
    InvalidQueryDomain { queries: usize, encoded_rows: usize },
    #[error("row width {width} does not fit the native u32 prefix")]
    RowWidthOverflow { width: usize },
    #[error("{quantity:?} arithmetic overflows the platform size")]
    Overflow { quantity: GeometryQuantity },
    #[error("{quantity:?} {actual} exceeds caller limit {limit}")]
    LimitExceeded {
        quantity: GeometryQuantity,
        actual: usize,
        limit: usize,
    },
}

/// A read-only report of one commitment, including the original commitment.
#[derive(Debug, PartialEq, Eq)]
pub struct LevelGeometry {
    pub input_elements: usize,
    pub row_count: usize,
    pub row_width: usize,
    pub fold_variables: u32,
    pub encoded_rows: usize,
    pub tree_depth: u32,
    pub queries: usize,
}

impl LevelGeometry {
    fn new(
        input_elements: usize,
        fold_variables: u32,
        queries: usize,
        limits: &GeometryLimits,
    ) -> Result<Self, ParameterError> {
        use GeometryQuantity as Q;

        let row_width = 1_usize.checked_shl(fold_variables).ok_or(
            ParameterError::InvalidFold {
                input_elements,
                fold_variables,
            },
        )?;
        if row_width > input_elements
            || (queries != 0
                && (fold_variables == 0 || row_width == input_elements))
            || (queries == 0 && fold_variables != 0)
        {
            return Err(ParameterError::InvalidFold {
                input_elements,
                fold_variables,
            });
        }
        u32::try_from(row_width).map_err(|_| {
            ParameterError::RowWidthOverflow { width: row_width }
        })?;
        bounded(row_width, limits.max_row_width, Q::RowWidth)?;
        let row_count = input_elements / row_width;
        let encoded_rows = checked(row_count.checked_mul(4), Q::EncodedRows)?;
        if queries != 0 && (queries != QUERIES || queries > encoded_rows) {
            return Err(ParameterError::InvalidQueryDomain {
                queries,
                encoded_rows,
            });
        }
        bounded(encoded_rows, limits.max_encoded_rows, Q::EncodedRows)?;
        let tree_depth = encoded_rows.ilog2();
        bounded(tree_depth as usize, limits.max_tree_depth, Q::TreeDepth)?;
        Ok(Self {
            input_elements,
            row_count,
            row_width,
            fold_variables,
            encoded_rows,
            tree_depth,
            queries,
        })
    }
}

enum Levels {
    One([LevelGeometry; 1]),
    Two([LevelGeometry; 2]),
    Three([LevelGeometry; 3]),
}

impl Levels {
    fn as_slice(&self) -> &[LevelGeometry] {
        match self {
            Self::One(levels) => levels,
            Self::Two(levels) => levels,
            Self::Three(levels) => levels,
        }
    }
}

/// Conditional event counts; these are not a composed security bound.
#[derive(Debug, PartialEq, Eq)]
pub struct PcsEventCounts {
    pub commitments: usize,
    pub native_recursive_steps: usize,
    pub initial_coefficients: usize,
    pub product_rounds: usize,
    pub query_events: usize,
    pub queried_rows: usize,
    pub row_batches: usize,
    pub beta_glues: usize,
    pub conditional_field_numerator: usize,
}

impl PcsEventCounts {
    fn new(levels: &[LevelGeometry]) -> Self {
        let recursive = usize::from(levels[0].queries != 0);
        let commitments = levels.len();
        let product_rounds = levels
            .iter()
            .map(|level| level.fold_variables as usize)
            .sum::<usize>();
        let row_batches = commitments - 1;
        Self {
            commitments,
            native_recursive_steps: row_batches,
            initial_coefficients: recursive,
            product_rounds,
            query_events: recursive * commitments,
            queried_rows: recursive * commitments * QUERIES,
            row_batches,
            beta_glues: row_batches,
            conditional_field_numerator: recursive
                + 2 * product_rounds
                + QUERIES * row_batches,
        }
    }
}

/// Geometry-derived payload and visit bounds, excluding native scratch and codec overhead.
#[derive(Debug, PartialEq, Eq)]
pub struct GeometryResources {
    pub commitment_payload_bytes: usize,
    pub opening_payload_bytes: usize,
    pub allocation_bytes: usize,
    pub work_units: usize,
}

impl GeometryResources {
    fn new(
        levels: &[LevelGeometry],
        terminal_elements: usize,
        events: &PcsEventCounts,
    ) -> Result<Self, ParameterError> {
        use GeometryQuantity as Q;

        let mut commitment_payload_bytes = 0_usize;
        let mut opening_payload_bytes = checked(
            terminal_elements
                .checked_add(3 * events.product_rounds)
                .and_then(|fields| fields.checked_mul(16))
                .and_then(|bytes| bytes.checked_add(32 * events.commitments)),
            Q::AllocationBytes,
        )?;
        let mut work_units = checked(
            terminal_elements.checked_add(3 * events.product_rounds),
            Q::WorkUnits,
        )?;
        for level in levels {
            let encoded_elements = checked(
                level.input_elements.checked_mul(4),
                Q::AllocationBytes,
            )?;
            let tree_nodes = checked(
                level
                    .encoded_rows
                    .checked_mul(2)
                    .and_then(|nodes| nodes.checked_sub(1)),
                Q::AllocationBytes,
            )?;
            let commitment_bytes = checked(
                level
                    .input_elements
                    .checked_add(encoded_elements)
                    .and_then(|fields| fields.checked_mul(16))
                    .and_then(|bytes| {
                        tree_nodes
                            .checked_mul(32)
                            .and_then(|tree| bytes.checked_add(tree))
                    }),
                Q::AllocationBytes,
            )?;
            commitment_payload_bytes = checked(
                commitment_payload_bytes.checked_add(commitment_bytes),
                Q::AllocationBytes,
            )?;
            let query_elements = checked(
                level.queries.checked_mul(level.row_width),
                Q::AllocationBytes,
            )?;
            let siblings = checked(
                level.queries.checked_mul(level.tree_depth as usize),
                Q::AllocationBytes,
            )?;
            let query_bytes = checked(
                query_elements
                    .checked_mul(16)
                    .and_then(|bytes| {
                        siblings
                            .checked_mul(32)
                            .and_then(|paths| bytes.checked_add(paths))
                    })
                    .and_then(|bytes| {
                        level
                            .queries
                            .checked_mul(4)
                            .and_then(|indices| bytes.checked_add(indices))
                    }),
                Q::AllocationBytes,
            )?;
            opening_payload_bytes = checked(
                opening_payload_bytes.checked_add(query_bytes),
                Q::AllocationBytes,
            )?;
            work_units = checked(
                work_units
                    .checked_add(level.input_elements)
                    .and_then(|work| work.checked_add(encoded_elements))
                    .and_then(|work| work.checked_add(tree_nodes))
                    .and_then(|work| work.checked_add(query_elements))
                    .and_then(|work| work.checked_add(siblings))
                    .and_then(|work| work.checked_add(level.queries)),
                Q::WorkUnits,
            )?;
        }
        let allocation_bytes = checked(
            commitment_payload_bytes.checked_add(opening_payload_bytes),
            Q::AllocationBytes,
        )?;
        Ok(Self {
            commitment_payload_bytes,
            opening_payload_bytes,
            allocation_bytes,
            work_units,
        })
    }
}

/// Allocation-free O2 geometry derived from trusted packed size, never an admission token.
pub struct CandidateGeometry {
    packed_elements: usize,
    branch: PcsBranch,
    levels: Levels,
    terminal_elements: usize,
    events: PcsEventCounts,
    resources: GeometryResources,
}

impl CandidateGeometry {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn new(
        packed_elements: usize,
        limits: &GeometryLimits,
    ) -> Result<Self, ParameterError> {
        use GeometryQuantity as Q;

        if !packed_elements.is_power_of_two() {
            return Err(ParameterError::InvalidPackedSize {
                elements: packed_elements,
            });
        }
        let variables = packed_elements.ilog2();
        if variables > 28 {
            return Err(ParameterError::UnsupportedDimension { variables });
        }
        bounded(
            packed_elements,
            limits.max_packed_elements,
            Q::PackedElements,
        )?;
        let (branch, levels, terminal_elements) = match variables {
            0..=8 => (
                PcsBranch::Direct,
                Levels::One([LevelGeometry::new(
                    packed_elements,
                    0,
                    0,
                    limits,
                )?]),
                packed_elements,
            ),
            9..=16 => (
                PcsBranch::SmallRecursive,
                Levels::Two([
                    LevelGeometry::new(
                        packed_elements,
                        variables - 8,
                        QUERIES,
                        limits,
                    )?,
                    LevelGeometry::new(256, 1, QUERIES, limits)?,
                ]),
                128,
            ),
            17..=24 => (
                PcsBranch::LargeRecursive,
                Levels::Two([
                    LevelGeometry::new(packed_elements, 8, QUERIES, limits)?,
                    LevelGeometry::new(
                        packed_elements / 256,
                        variables - 16,
                        QUERIES,
                        limits,
                    )?,
                ]),
                256,
            ),
            _ => (
                PcsBranch::LargeRecursive,
                Levels::Three([
                    LevelGeometry::new(packed_elements, 8, QUERIES, limits)?,
                    LevelGeometry::new(
                        packed_elements / 256,
                        8,
                        QUERIES,
                        limits,
                    )?,
                    LevelGeometry::new(
                        packed_elements / 65536,
                        variables - 24,
                        QUERIES,
                        limits,
                    )?,
                ]),
                256,
            ),
        };
        let events = PcsEventCounts::new(levels.as_slice());
        let resources = GeometryResources::new(
            levels.as_slice(),
            terminal_elements,
            &events,
        )?;
        bounded(
            resources.allocation_bytes,
            limits.max_allocation_bytes,
            Q::AllocationBytes,
        )?;
        bounded(resources.work_units, limits.max_work_units, Q::WorkUnits)?;
        Ok(Self {
            packed_elements,
            branch,
            levels,
            terminal_elements,
            events,
            resources,
        })
    }

    #[must_use]
    pub const fn packed_elements(&self) -> usize {
        self.packed_elements
    }

    #[must_use]
    pub const fn branch(&self) -> PcsBranch {
        self.branch
    }

    #[must_use]
    pub fn levels(&self) -> &[LevelGeometry] {
        self.levels.as_slice()
    }

    #[must_use]
    pub const fn terminal_elements(&self) -> usize {
        self.terminal_elements
    }

    #[must_use]
    pub const fn events(&self) -> &PcsEventCounts {
        &self.events
    }

    #[must_use]
    pub const fn resources(&self) -> &GeometryResources {
        &self.resources
    }
}

fn checked(
    value: Option<usize>,
    quantity: GeometryQuantity,
) -> Result<usize, ParameterError> {
    value.ok_or(ParameterError::Overflow { quantity })
}

fn bounded(
    value: usize,
    limit: usize,
    quantity: GeometryQuantity,
) -> Result<(), ParameterError> {
    if value > limit {
        return Err(ParameterError::LimitExceeded {
            quantity,
            actual: value,
            limit,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{
        GeometryLimits, GeometryQuantity, LevelGeometry, ParameterError,
    };

    type TestResult = Result<(), Box<dyn Error>>;

    const LIMITS: GeometryLimits = GeometryLimits {
        max_packed_elements: usize::MAX,
        max_row_width: usize::MAX,
        max_encoded_rows: usize::MAX,
        max_tree_depth: usize::MAX,
        max_allocation_bytes: usize::MAX,
        max_work_units: usize::MAX,
    };

    #[test]
    fn recursive_folds_reject_zero_scalar_and_invalid_shifts() -> TestResult {
        LevelGeometry::new(512, 1, 160, &LIMITS)?;
        for (fold_variables, queries) in
            [(0, 160), (9, 160), (10, 160), (usize::BITS, 160), (1, 0)]
        {
            assert_eq!(
                LevelGeometry::new(512, fold_variables, queries, &LIMITS),
                Err(ParameterError::InvalidFold {
                    input_elements: 512,
                    fold_variables
                }),
            );
        }
        Ok(())
    }

    #[test]
    fn query_checks_reject_changed_counts_and_too_small_domains() -> TestResult
    {
        LevelGeometry::new(256, 1, 160, &LIMITS)?;
        for (fold_variables, queries, encoded_rows) in
            [(1, 159, 512), (1, 161, 512), (3, 160, 128)]
        {
            assert_eq!(
                LevelGeometry::new(256, fold_variables, queries, &LIMITS),
                Err(ParameterError::InvalidQueryDomain {
                    queries,
                    encoded_rows
                }),
            );
        }
        Ok(())
    }

    #[test]
    fn encoded_domain_overflow_rejects_before_tree_depth() -> TestResult {
        LevelGeometry::new(1, 0, 0, &LIMITS)?;
        assert_eq!(
            LevelGeometry::new(usize::MAX / 2 + 1, 0, 0, &LIMITS),
            Err(ParameterError::Overflow {
                quantity: GeometryQuantity::EncodedRows
            }),
        );
        Ok(())
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn native_row_prefix_rejects_width_beyond_u32() -> TestResult {
        LevelGeometry::new(512, 1, 160, &LIMITS)?;
        assert_eq!(
            LevelGeometry::new(1_usize << 33, 32, 160, &LIMITS),
            Err(ParameterError::RowWidthOverflow {
                width: 1_usize << 32
            }),
        );
        Ok(())
    }
}
