use b_spartan::component::{EnvelopeRequest, EnvelopeVersion};
use b_spartan::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendLimits,
    SparseEntry, Statement, StatementInput,
};
use b_spartan::ring_switch::RingLimits;
use b_spartan::sumcheck::SpartanLimits;
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, TranscriptFrameLimits,
};
use b_spartan_pcs::{
    CallerMemory, CommitmentLimits, GeometryLimits, OpeningLimits, PcsProfile,
    TranscriptLimits,
};

use super::TestResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Main,
    Circuit,
    Public,
    Identity,
    Order,
}

impl Variant {
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Main => "",
            Self::Circuit => "-circuit",
            Self::Public => "-public",
            Self::Identity => "-identity",
            Self::Order => "-order",
        }
    }
}

pub struct Case {
    pub variables: u32,
    pub circuit: Circuit,
    pub public: Vec<u8>,
    pub identity: Vec<u8>,
    pub spartan: SpartanLimits,
    pub ring: RingLimits,
}

pub fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 256 << 20,
        allocation: 1024 << 20,
        work: 1_000_000_000_000,
    })
}

impl Case {
    pub fn new(variables: u32, variant: Variant) -> TestResult<Self> {
        let elements = 1_usize
            .checked_shl(variables)
            .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let spartan = spartan_limits(elements);
        let circuit = circuit(variant, &spartan.frontend)?;
        let mut public: Vec<u8> = (0..elements)
            .map(|index| u8::from(index % 2 == 1))
            .collect();
        match variant {
            Variant::Public => public.iter_mut().for_each(|bit| *bit ^= 1),
            Variant::Order => public.swap(0, 1),
            Variant::Main | Variant::Circuit | Variant::Identity => {}
        }
        let mut identity =
            format!("pr49-aggregate-portable-v1/n{variables}").into_bytes();
        if variant == Variant::Identity {
            identity.extend_from_slice(b"/identity-alt");
        }
        Ok(Self {
            variables,
            circuit,
            public,
            identity,
            spartan,
            ring: ring_limits(elements),
        })
    }

    pub fn statement(&self) -> TestResult<Statement<'_>> {
        Ok(Statement::new(
            &self.circuit,
            StatementInput {
                batch_size: self.public.len(),
                public_bits: &self.public,
                batch_identity: BatchIdentity::from(self.identity.as_slice()),
            },
            &self.spartan.frontend,
            &mut budget(),
        )?)
    }

    pub fn request<'a>(
        &'a self,
        statement: &'a Statement<'a>,
    ) -> EnvelopeRequest<'a> {
        EnvelopeRequest {
            version: EnvelopeVersion::Pr5ComponentV1,
            statement,
            spartan: &self.spartan,
            ring: &self.ring,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            caller: CallerMemory {
                live_bytes: 16 << 20,
                retained_bytes: 0,
            },
        }
    }
}

fn circuit(variant: Variant, limits: &FrontendLimits) -> TestResult<Circuit> {
    let a = [SparseEntry {
        column: 2,
        coefficient: 1,
    }];
    let b = [SparseEntry {
        column: 0,
        coefficient: 1,
    }];
    let main_c = [SparseEntry {
        column: 1,
        coefficient: 1,
    }];
    let alternative_c = [b[0], main_c[0]];
    let c = if variant == Variant::Circuit {
        alternative_c.as_slice()
    } else {
        main_c.as_slice()
    };
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 1,
                private_bits: 128,
            },
            matrices: [&[&a], &[&b], &[c]],
        },
        limits,
        &mut budget(),
    )?)
}

fn layout(elements: usize) -> LayoutLimits {
    LayoutLimits {
        max_batch_size: elements,
        max_rows: 1,
        max_input_wires: 130,
        max_public_bits: elements,
        max_private_bits: 128 * elements,
        max_table_elements: 256 * elements,
        max_table_bytes: 4096 * elements,
    }
}

fn frames() -> TranscriptFrameLimits {
    TranscriptFrameLimits {
        max_frame_bytes: 1 << 20,
        max_frame_capacity_bytes: 2 << 20,
    }
}

fn spartan_limits(elements: usize) -> SpartanLimits {
    SpartanLimits {
        frontend: FrontendLimits {
            layout: layout(elements),
            max_raw_entries: 4,
            max_nonzeros: 4,
            max_circuit_bytes: 4096,
            max_batch_identity_bytes: 64,
            max_live_bytes: 512 << 20,
            max_work_units: 1_000_000_000_000,
        },
        max_peak_bytes: 512 << 20,
        max_retained_bytes: 256 << 20,
        max_work_units: 1_000_000_000_000,
        max_transcript_bytes: 2 << 20,
        frames: frames(),
    }
}

fn ring_limits(elements: usize) -> RingLimits {
    RingLimits {
        layout: layout(elements),
        pcs: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: elements,
                    max_row_width: 256,
                    max_encoded_rows: 4 * elements,
                    max_tree_depth: 16,
                    max_allocation_bytes: 256 << 20,
                    max_work_units: 1_000_000_000_000,
                },
                max_peak_bytes: 512 << 20,
                max_retained_bytes: 64 << 20,
                max_work_units: 1_000_000_000_000,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: 1 << 20,
                max_buffer_bytes: 2 << 20,
                max_draws: 16384,
            },
        },
        max_peak_bytes: 512 << 20,
        max_retained_bytes: 256 << 20,
        max_work_units: 1_000_000_000_000,
        max_transcript_bytes: 2 << 20,
        frames: frames(),
    }
}
