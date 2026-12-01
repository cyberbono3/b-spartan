use b_spartan_pcs::{CommitmentError, CommitmentQuantity};

use super::super::{size, with_storage};
use super::{
    CallerMemory, Case, CodecBudget, CodecError, CodecLimits, CodecResource,
    CommitmentScratch, OpeningCodecError, OpeningError, PCS_RETAINED, Proven,
    RingCodecError, RingCosts, RingError, RingLimits, RingQuantity, TestResult,
    budget, caller_memory, limits,
};

const SENTINEL: u8 = 0xa5;
const EXTRA_OUTPUT: usize = 64;

struct EncodingControl {
    case: Case,
    proven: Proven,
    canonical: Vec<u8>,
}

impl EncodingControl {
    fn new(n: usize) -> TestResult<Self> {
        let case = Case::new(n, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        case.verify(&proven)?;
        let canonical =
            case.encode(&proven, &proven.opening, &proven.transcript)?;
        case.decode(&proven, &canonical)?;
        Ok(Self {
            case,
            proven,
            canonical,
        })
    }

    fn output(&self) -> TestResult<Vec<u8>> {
        let length = self
            .canonical
            .len()
            .checked_add(EXTRA_OUTPUT)
            .ok_or(RingError::Overflow)?;
        let mut output = Vec::new();
        output.try_reserve_exact(length)?;
        output.resize(length, SENTINEL);
        Ok(output)
    }

    fn memory(&self, output_capacity: usize) -> TestResult<CallerMemory> {
        let memory = with_storage(caller_memory(), self.canonical.capacity())?;
        Ok(with_storage(memory, output_capacity)?)
    }

    fn encode(
        &self,
        current: &RingLimits,
        output: &mut Vec<u8>,
        shared: &mut CodecBudget,
    ) -> TestResult<Result<(), RingCodecError>> {
        let context = self.case.context()?;
        let mut request = self.proven.request(&context, current)?;
        request.caller_memory = self.memory(output.capacity())?;
        Ok(self.proven.opening.encode_into(
            &request,
            &self.proven.transcript.allocation_snapshot(),
            output,
            shared,
        ))
    }

    fn retained_bound(&self, output_capacity: usize) -> TestResult<usize> {
        let costs = RingCosts::new(
            self.case.n,
            self.proven.opening.ring.sumcheck.num_rounds(),
        )?;
        assert_eq!(self.proven.opening.pcs_ceiling, PCS_RETAINED);
        Ok(size(
            self.memory(output_capacity)?.retained_bytes as u128
                + self.proven.opening.storage(&costs)? as u128
                + self.proven.opening.pcs_ceiling as u128
                + self.proven.transcript.allocation_bound(0)? as u128,
        )?)
    }

    fn reject_retained_backing(&self, output: &mut Vec<u8>) -> TestResult {
        assert!(output.capacity() > output.len());
        let retained = self.retained_bound(output.capacity())?;
        let mut current = limits(self.case.shape.dimensions().packed_elements)?;
        current.max_retained_bytes =
            retained.checked_sub(1).ok_or(RingError::Overflow)?;
        assert!(
            self.retained_bound(output.len())? <= current.max_retained_bytes
        );
        let mut shared = budget()?;
        assert!(matches!(
            self.encode(&current, output, &mut shared)?,
            Err(RingCodecError::Ring(RingError::Limit {
                quantity: RingQuantity::RetainedBytes,
                actual,
                limit,
            })) if actual == retained && limit == current.max_retained_bytes
        ));
        shared.charge(CodecResource::Work, 0)?;
        Ok(())
    }

    fn recover(&self, output: &mut Vec<u8>) -> TestResult {
        let capacity = output.capacity();
        output.truncate(self.canonical.len());
        self.encode(&self.case.limits, output, &mut budget()?)??;
        assert_eq!(output, &self.canonical);
        assert_eq!(output.capacity(), capacity);
        self.case.verify(&self.proven)?;
        self.case.decode(&self.proven, output)?;
        Ok(())
    }
}

#[test]
fn pre_writer_rejection_preserves_sentinel_output() -> TestResult {
    let control = EncodingControl::new(1)?;
    let mut output = control.output()?;
    let context = control.case.context()?;
    let mut request = control.proven.request(&context, &control.case.limits)?;
    request.caller_memory = control.memory(output.capacity())?;
    let mut root: [u8; 32] = request.root.into();
    root[0] ^= 1;
    request.root = root.into();
    let mut shared = budget()?;
    assert!(matches!(
        control.proven.opening.encode_into(
            &request,
            &control.proven.transcript.allocation_snapshot(),
            &mut output,
            &mut shared,
        ),
        Err(RingCodecError::Ring(RingError::Context))
    ));
    assert!(output.iter().all(|&byte| byte == SENTINEL));
    shared.charge(CodecResource::Work, 0)?;
    control.recover(&mut output)?;
    Ok(())
}

#[test]
fn nested_pcs_limit_failure_preserves_prefix_and_accounts_recovery()
-> TestResult {
    let control = EncodingControl::new(9)?;
    let mut output = control.output()?;
    let capacity = output.capacity();
    let prefix = RingCosts::new(9, 9)?.prefix_span();
    let mut current = limits(512)?;
    current.pcs.commitment.max_work_units = 0;
    let mut shared = budget()?;
    assert!(matches!(
        control.encode(&current, &mut output, &mut shared)?,
        Err(RingCodecError::Pcs(OpeningCodecError::Opening(
            OpeningError::Commitment(CommitmentError::LimitExceeded {
                quantity: CommitmentQuantity::WorkUnits,
                actual,
                limit: 0,
            })
        ))) if actual > 0
    ));
    assert_eq!(&output[..prefix], &control.canonical[..prefix]);
    assert!(output[prefix..].iter().all(|&byte| byte == SENTINEL));
    shared.charge(CodecResource::Work, 0)?;
    output.truncate(control.canonical.len());
    assert_eq!(output.capacity(), capacity);
    control.reject_retained_backing(&mut output)?;
    assert_eq!(&output[..prefix], &control.canonical[..prefix]);
    assert!(output[prefix..].iter().all(|&byte| byte == SENTINEL));
    control.recover(&mut output)?;
    shared.charge(CodecResource::Work, 0)?;
    Ok(())
}

#[test]
fn prefix_byte_and_work_exhaustion_latch_then_recover() -> TestResult {
    let control = EncodingControl::new(1)?;
    for (resource, bytes, work) in [
        (CodecResource::Bytes, 4, 1 << 20),
        (CodecResource::Work, 1 << 20, 4),
    ] {
        let mut output = control.output()?;
        let mut shared = CodecBudget::new(CodecLimits {
            bytes,
            allocation: 0,
            work,
        });
        assert!(matches!(
            control.encode(&control.case.limits, &mut output, &mut shared)?,
            Err(RingCodecError::Codec(CodecError::ResourceLimit {
                resource: actual,
                requested: 16,
                remaining: 0,
            })) if actual == resource
        ));
        assert_eq!(&output[..4], &1_u32.to_le_bytes());
        assert!(output[4..].iter().all(|&byte| byte == SENTINEL));
        assert!(matches!(
            shared.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        control.recover(&mut output)?;
        assert!(matches!(
            control.encode(&control.case.limits, &mut output, &mut shared)?,
            Err(RingCodecError::Codec(CodecError::Failed))
        ));
        assert_eq!(output, control.canonical);
    }
    Ok(())
}

#[test]
fn incomplete_output_preserves_suffix_and_full_backing() -> TestResult {
    let control = EncodingControl::new(1)?;
    let mut output = control.output()?;
    let capacity = output.capacity();
    let mut shared = budget()?;
    assert!(matches!(
        control.encode(&control.case.limits, &mut output, &mut shared)?,
        Err(RingCodecError::Codec(CodecError::IncompleteOutput {
            remaining: EXTRA_OUTPUT,
        }))
    ));
    let (encoded, suffix) = output.split_at(control.canonical.len());
    assert_eq!(encoded, control.canonical);
    assert_eq!(suffix, &[SENTINEL; EXTRA_OUTPUT]);
    output.truncate(control.canonical.len());
    assert_eq!(output.capacity(), capacity);
    control.reject_retained_backing(&mut output)?;
    assert_eq!(output, control.canonical);
    control.recover(&mut output)?;
    assert!(matches!(
        control.encode(&control.case.limits, &mut output, &mut shared)?,
        Err(RingCodecError::Codec(CodecError::Failed))
    ));
    assert_eq!(output, control.canonical);
    Ok(())
}
