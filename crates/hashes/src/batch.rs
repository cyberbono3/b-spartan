use std::mem::size_of;

use b_spartan::r1cs::{
    Circuit, FrontendLimits, Statement, StatementInput, WitnessBatch,
};
use b_spartan_core::CodecBudget;

use crate::resource::{Limits, ResourceError, total};

pub(crate) struct RelationRequest<'a> {
    pub(crate) circuit: &'a Circuit,
    pub(crate) statement: StatementInput<'a>,
    pub(crate) private_bytes: &'a [u8],
    pub(crate) retained_bytes: usize,
}

impl RelationRequest<'_> {
    #[tracing::instrument(skip_all)]
    pub(crate) fn check(
        self,
        limits: &Limits,
        budget: &mut CodecBudget,
    ) -> Result<(), ResourceError> {
        let external = total(&[
            limits.external_live_bytes,
            self.retained_bytes,
            size_of::<Self>(),
            size_of::<Statement<'_>>(),
            size_of::<WitnessBatch<'_>>(),
            size_of::<[FrontendLimits; 2]>(),
        ])?;
        let statement_limits =
            limits.frontend(total(&[external, self.private_bytes.len()])?)?;
        let statement = Statement::new(
            self.circuit,
            self.statement,
            &statement_limits,
            budget,
        )?;
        let limits = limits.frontend(external)?;
        let witness =
            WitnessBatch::new(&statement, self.private_bytes, &limits, budget)?;
        Ok(statement.check_relation(&witness, &limits, budget)?)
    }
}
