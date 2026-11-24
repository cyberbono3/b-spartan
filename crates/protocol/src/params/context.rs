use std::mem::size_of;

use b_spartan_core::{CodecBudget, LayoutDimensions, OriginalDimensions};
use b_spartan_pcs::{CandidateGeometry, PcsProfile};

use crate::r1cs::{CircuitDigest, Statement};

use super::resources::{PREFLIGHT_WORK, bound, charge_work, sum};
use super::{
    ConditionalLedger, ContextField, PolicyError, PolicyQuantity,
    PolicyResources, ProtocolVersion, SecurityRequirement, VerifierPolicy,
};

/// Untrusted typed echoes of caller context, without a whole-proof byte grammar.
pub struct ContextEcho<'a> {
    pub version: ProtocolVersion,
    pub profile: PcsProfile,
    pub security: SecurityRequirement,
    pub circuit: CircuitDigest,
    pub original: OriginalDimensions,
    pub dimensions: &'a LayoutDimensions,
    pub layout_id: u32,
    pub basis_id: u32,
    pub public_bits: &'a [u8],
    pub batch_identity: &'a [u8],
}

/// Checked diagnostic context; it cannot authorize proving or verification.
pub struct ExpectedContext<'a> {
    pub(super) policy: &'a VerifierPolicy,
    pub(super) statement: &'a Statement<'a>,
    pub(super) geometry: CandidateGeometry,
    pub(super) ledger: ConditionalLedger,
    pub(super) resources: PolicyResources,
}

impl<'a> ExpectedContext<'a> {
    #[must_use]
    pub const fn statement(&self) -> &'a Statement<'a> {
        self.statement
    }

    #[must_use]
    pub const fn geometry(&self) -> &CandidateGeometry {
        &self.geometry
    }

    #[must_use]
    pub const fn ledger(&self) -> &ConditionalLedger {
        &self.ledger
    }

    #[must_use]
    pub const fn resources(&self) -> &PolicyResources {
        &self.resources
    }

    pub(super) fn validate_echo(
        &self,
        echo: &ContextEcho<'_>,
        budget: &mut CodecBudget,
    ) -> Result<(), PolicyError> {
        self.echo_resources(echo, budget)?;
        self.validate_identifiers(echo)?;
        self.validate_security(echo.security)?;
        self.validate_shape(echo)?;
        for (matches, field) in [
            (
                echo.public_bits == self.statement.public_bits(),
                ContextField::PublicInputs,
            ),
            (
                echo.batch_identity
                    == self.statement.batch_identity().as_bytes(),
                ContextField::BatchIdentity,
            ),
        ] {
            same(matches, field)?;
        }
        Ok(())
    }

    fn echo_resources(
        &self,
        echo: &ContextEcho<'_>,
        budget: &mut CodecBudget,
    ) -> Result<(), PolicyError> {
        use PolicyQuantity as Q;
        let extra = sum(
            &[
                echo.public_bits.len(),
                echo.batch_identity.len(),
                size_of::<ContextEcho<'_>>(),
                size_of::<LayoutDimensions>(),
            ],
            Q::PeakBytes,
        )?;
        let live = sum(&[self.resources.live_bytes, extra], Q::PeakBytes)?;
        bound(live, self.policy.limits.max_peak_bytes, Q::PeakBytes)?;
        let work = sum(
            &[
                self.statement.public_bits().len(),
                self.statement.batch_identity().as_bytes().len(),
                64,
            ],
            Q::WorkUnits,
        )?;
        bound(
            sum(&[PREFLIGHT_WORK, work], Q::WorkUnits)?,
            self.policy.limits.max_work_units,
            Q::WorkUnits,
        )?;
        charge_work(work, &self.policy.limits, budget)
    }

    fn validate_identifiers(
        &self,
        echo: &ContextEcho<'_>,
    ) -> Result<(), PolicyError> {
        for (matches, field) in [
            (echo.version == self.policy.version, ContextField::Version),
            (echo.profile == self.policy.profile, ContextField::Profile),
            (echo.layout_id == 1, ContextField::Layout),
            (echo.basis_id == 1, ContextField::Basis),
        ] {
            same(matches, field)?;
        }
        Ok(())
    }

    fn validate_security(
        &self,
        security: SecurityRequirement,
    ) -> Result<(), PolicyError> {
        let expected = self.policy.security;
        if security.model != expected.model {
            return Err(PolicyError::SecurityModel {
                expected: expected.model,
                actual: security.model,
            });
        }
        if security.minimum_bits < expected.minimum_bits {
            return Err(PolicyError::SecurityDowngrade {
                minimum: expected.minimum_bits,
                actual: security.minimum_bits,
            });
        }
        same(
            security.minimum_bits == expected.minimum_bits,
            ContextField::SecurityMinimum,
        )
    }

    fn validate_shape(
        &self,
        echo: &ContextEcho<'_>,
    ) -> Result<(), PolicyError> {
        for (matches, field) in [
            (
                echo.circuit == self.statement.circuit().digest(),
                ContextField::Circuit,
            ),
            (
                echo.original == *self.statement.shape().original(),
                ContextField::OriginalDimensions,
            ),
            (
                echo.dimensions == self.statement.shape().dimensions(),
                ContextField::PaddedDimensions,
            ),
        ] {
            same(matches, field)?;
        }
        Ok(())
    }
}

fn same(matches: bool, field: ContextField) -> Result<(), PolicyError> {
    if matches {
        Ok(())
    } else {
        Err(PolicyError::Context { field })
    }
}
