use b_spartan_core::CodecBudget;
use b_spartan_pcs::{CandidateGeometry, PcsProfile};

use crate::r1cs::Statement;

use super::resources::{PREFLIGHT_WORK, charge_work};
use super::{
    ConditionalLedger, ContextEcho, ExpectedContext, PolicyError, PolicyLimits,
    PolicyMemory, PolicyResources,
};

/// The selected research protocol identity, without runtime approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolVersion {
    ResearchV1,
}

impl TryFrom<&str> for ProtocolVersion {
    type Error = PolicyError;

    fn try_from(identifier: &str) -> Result<Self, Self::Error> {
        match identifier {
            "binary-spartan/research-v1" => Ok(Self::ResearchV1),
            _ => Err(PolicyError::UnknownProtocol),
        }
    }
}

/// Distinct requested properties; neither has an approved application bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityModel {
    ClassicalRandomOracle,
    InteractiveAlgebraic,
}

/// A caller's requested property and nonzero minimum, never a certified claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityRequirement {
    pub model: SecurityModel,
    pub minimum_bits: u32,
}

/// Explicit caller choices, including detection of missing profile configuration.
#[derive(Clone, Copy)]
pub struct PolicySettings {
    pub version: ProtocolVersion,
    pub profile: Option<PcsProfile>,
    pub security: SecurityRequirement,
}

/// Trusted policy with immutable limits and no approved application path.
pub struct VerifierPolicy {
    pub(super) version: ProtocolVersion,
    pub(super) profile: PcsProfile,
    pub(super) security: SecurityRequirement,
    pub(super) limits: PolicyLimits,
}

impl VerifierPolicy {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Policy contracts are in crates/protocol/README.md."
    )]
    pub fn new(
        settings: PolicySettings,
        limits: PolicyLimits,
    ) -> Result<Self, PolicyError> {
        let profile = settings.profile.ok_or(PolicyError::MissingProfile)?;
        if settings.security.minimum_bits == 0 {
            return Err(PolicyError::EmptySecurityMinimum);
        }
        limits.validate()?;
        Ok(Self {
            version: settings.version,
            profile,
            security: settings.security,
            limits,
        })
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Policy contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn preflight<'a>(
        &'a self,
        statement: &'a Statement<'a>,
        memory: PolicyMemory,
        budget: &mut CodecBudget,
    ) -> Result<ExpectedContext<'a>, PolicyError> {
        charge_work(PREFLIGHT_WORK, &self.limits, budget)?;
        let resources = PolicyResources::new(statement, memory, &self.limits)?;
        let geometry = CandidateGeometry::new(
            statement.shape().dimensions().packed_elements,
            &self.limits.pcs.commitment.geometry,
        )?;
        let ledger = ConditionalLedger::new(statement.shape(), &geometry)?;
        Ok(ExpectedContext {
            policy: self,
            statement,
            geometry,
            ledger,
            resources,
        })
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Policy contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn validate_context<'a>(
        &'a self,
        statement: &'a Statement<'a>,
        echo: &ContextEcho<'_>,
        memory: PolicyMemory,
        budget: &mut CodecBudget,
    ) -> Result<ExpectedContext<'a>, PolicyError> {
        let context = self.preflight(statement, memory, budget)?;
        context.validate_echo(echo, budget)?;
        Ok(context)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Policy contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn admit(
        &self,
        statement: &Statement<'_>,
        echo: &ContextEcho<'_>,
        memory: PolicyMemory,
        budget: &mut CodecBudget,
    ) -> Result<(), PolicyError> {
        self.validate_context(statement, echo, memory, budget)?;
        self.profile.check_admission()?;
        Err(PolicyError::UnapprovedApplication {
            version: self.version,
            profile: self.profile,
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::error::Error;

    use b_spartan_core::{CodecLimits, LayoutLimits};
    use b_spartan_pcs::{
        CallerMemory, CommitmentLimits, GeometryLimits, OpeningLimits,
        TranscriptLimits,
    };

    use crate::r1cs::{
        Circuit, CircuitDimensions, CircuitInput, FrontendLimits,
        StatementInput,
    };

    use super::*;

    pub(in crate::params) fn limits() -> PolicyLimits {
        PolicyLimits {
            frontend: FrontendLimits {
                layout: LayoutLimits {
                    max_batch_size: 1024,
                    max_rows: 1024,
                    max_input_wires: 1024,
                    max_public_bits: 1024,
                    max_private_bits: 1024,
                    max_table_elements: 1_048_576,
                    max_table_bytes: 16_777_216,
                },
                max_raw_entries: 1024,
                max_nonzeros: 1024,
                max_circuit_bytes: 65_536,
                max_batch_identity_bytes: 64,
                max_live_bytes: 1_048_576,
                max_work_units: 1_048_576,
            },
            pcs: OpeningLimits {
                commitment: CommitmentLimits {
                    geometry: GeometryLimits {
                        max_packed_elements: 1024,
                        max_row_width: 256,
                        max_encoded_rows: 4096,
                        max_tree_depth: 12,
                        max_allocation_bytes: 1_048_576,
                        max_work_units: 1_048_576,
                    },
                    max_peak_bytes: 1_048_576,
                    max_retained_bytes: 1_048_576,
                    max_work_units: 1_048_576,
                },
                transcript: TranscriptLimits {
                    max_frame_bytes: 65_536,
                    max_buffer_bytes: 1_048_576,
                    max_draws: 4096,
                },
            },
            max_context_bytes: 65_536,
            max_peak_bytes: 1_048_576,
            max_retained_bytes: 1_048_576,
            max_work_units: 1_048_576,
            max_transcript_bytes: 1_048_576,
        }
    }

    pub(super) fn settings() -> PolicySettings {
        PolicySettings {
            version: ProtocolVersion::ResearchV1,
            profile: Some(PcsProfile::LigeritoNativeGf128ExtensionV2),
            security: SecurityRequirement {
                model: SecurityModel::ClassicalRandomOracle,
                minimum_bits: 100,
            },
        }
    }

    pub(super) fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 1_048_576,
            allocation: 1_048_576,
            work: 1_048_576,
        })
    }

    pub(in crate::params) fn memory() -> PolicyMemory {
        PolicyMemory {
            caller: CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            transcript_bytes: 0,
        }
    }

    pub(in crate::params) fn circuit() -> Result<Circuit, Box<dyn Error>> {
        Ok(Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 1,
                    public_bits: 1,
                    private_bits: 0,
                },
                matrices: [&[&[]], &[&[]], &[&[]]],
            },
            &limits().frontend,
            &mut budget(),
        )?)
    }

    pub(in crate::params) fn statement(
        circuit: &Circuit,
    ) -> Result<Statement<'_>, Box<dyn Error>> {
        Ok(Statement::new(
            circuit,
            StatementInput {
                batch_size: 1,
                public_bits: &[1],
                batch_identity: (&b"batch"[..]).into(),
            },
            &limits().frontend,
            &mut budget(),
        )?)
    }

    #[test]
    fn missing_configuration_and_zero_minimum_reject()
    -> Result<(), Box<dyn Error>> {
        VerifierPolicy::new(settings(), limits())?;
        let mut missing = settings();
        missing.profile = None;
        assert!(matches!(
            VerifierPolicy::new(missing, limits()),
            Err(PolicyError::MissingProfile)
        ));
        let mut empty = settings();
        empty.security.minimum_bits = 0;
        assert!(matches!(
            VerifierPolicy::new(empty, limits()),
            Err(PolicyError::EmptySecurityMinimum)
        ));
        let mut maximum = settings();
        maximum.security.minimum_bits = u32::MAX;
        VerifierPolicy::new(maximum, limits())?;
        Ok(())
    }

    #[test]
    fn protocol_identifiers_are_explicit() -> Result<(), Box<dyn Error>> {
        assert_eq!(
            ProtocolVersion::try_from("binary-spartan/research-v1")?,
            ProtocolVersion::ResearchV1
        );
        assert!(matches!(
            ProtocolVersion::try_from("binary-spartan/research-v0"),
            Err(PolicyError::UnknownProtocol)
        ));
        Ok(())
    }

    #[test]
    fn preflight_only_debits_current_work() -> Result<(), Box<dyn Error>> {
        let circuit = circuit()?;
        let statement = statement(&circuit)?;
        let policy = VerifierPolicy::new(settings(), limits())?;
        let mut exact = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: PREFLIGHT_WORK,
        });
        let context = policy.preflight(&statement, memory(), &mut exact)?;
        assert_eq!(context.resources().work_units, PREFLIGHT_WORK);
        assert_eq!(context.ledger().field_total, 25);
        assert!(matches!(
            policy.preflight(&statement, memory(), &mut exact),
            Err(PolicyError::Codec(
                b_spartan_core::CodecError::ResourceLimit {
                    resource: b_spartan_core::CodecResource::Work,
                    remaining: 0,
                    ..
                }
            ))
        ));
        assert!(matches!(
            policy.preflight(&statement, memory(), &mut exact),
            Err(PolicyError::Codec(b_spartan_core::CodecError::Failed))
        ));
        Ok(())
    }
}
