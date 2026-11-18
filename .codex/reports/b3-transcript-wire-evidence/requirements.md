# B3 requirement ownership at S1

This index records the S1 slice, not completed B3 M0–M8 or C1–C11. The complete adopted
requirements remain authoritative; relevant excerpts and hashes are preserved in the S1
source snapshot. Status values report implementation evidence, not plan adoption.

| Requirement | Owner / stage | Deliverable and oracle | Current status |
| --- | --- | --- | --- |
| Source identities and component scope | Workspace/core / S1 | `sources.json`, `contract-handoff.md`, independent prerequisite review | PASS for S1 scope |
| Public tower/outer/P3 typed representation | Core / S1 | `representations.md`, independent GHASH oracle and frozen basis fixture | Tests executed; final status in S1 acceptance record |
| Native field/layout/commitment representation | PCS / S5 | PCS conversion/layout qualification and native root vectors | NOT_RUN; native extension absent |
| C1 full ordered event registry and driver mapping | Protocol/core/PCS / S3,S5 | `events.json`, native call map, actual full-stage replay | NOT_RUN; future owner work |
| C2 borrowed transcript, full-width mapping and byte distinctions | Core/PCS / S1,S3,S5 | S1 field slice now; seed/challenger/native continuation later | NOT_RUN as a complete B3 criterion |
| C3 qualified native layout/encoder/commitment/tree map | PCS / S5 | Real native layout, original roots and commitment vectors | NOT_RUN |
| C4 bounded unbiased distinct queries | PCS/B3 / S5 | Reviewed sampler, draw/cap/abort vectors | NOT_RUN; candidate cap not frozen |
| C5 canonical grammar and version/profile mapping | PCS/protocol / S5 | Exact reviewed direct/recursive/envelope schemas | NOT_RUN |
| C6 caller-owned context and aggregate limits | Protocol/core/PCS / S2,S4,S5 | Checked shapes, shared budgets and cross-subproof exhaustion | NOT_RUN |
| C7 identical-schema codec utility comparison | Core with PCS/protocol / S5 | `codec-comparison.md`, same corpus/caps and cost evidence | NOT_RUN |
| C8 continuous independent branch traces | Core/PCS/protocol / S5 | Scalar, direct, small recursive and larger recursive vectors | NOT_RUN |
| C9 adversarial mutation and isolated verifier evidence | PCS/testing / S5 | Real positives/negatives, immutable fixtures, bounded malformed cases | NOT_RUN |
| C10 final source/revision reconciliation | All owners / S5 | Exact external pin and replay identities | NOT_RUN |
| C11 reviewed normative dossier and documentation proposal | B3 reviewer / S5 | Closure matrix and final review record | NOT_RUN |

S1 supplies neither native equivalence nor full B3 representation acceptance. All S2–S5
statuses above are future requirements and do not independently block the S1 field handoff.
