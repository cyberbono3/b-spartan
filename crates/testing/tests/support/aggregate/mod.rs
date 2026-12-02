mod context;
mod loader;
mod structure;

pub use context::{Case, Variant, budget};
pub use loader::{Fixture, load};
pub use structure::terminal_offset;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub const CASES: [(u32, Variant); 10] = [
    (0, Variant::Main),
    (1, Variant::Main),
    (8, Variant::Main),
    (9, Variant::Main),
    (16, Variant::Main),
    (17, Variant::Main),
    (9, Variant::Circuit),
    (9, Variant::Public),
    (9, Variant::Identity),
    (9, Variant::Order),
];
