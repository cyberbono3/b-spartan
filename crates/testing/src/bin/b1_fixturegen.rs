#[path = "../fixturegen/mod.rs"]
mod fixturegen;

fn main() -> Result<(), fixturegen::GeneratorError> {
    fixturegen::run(std::env::args_os().skip(1))
}
