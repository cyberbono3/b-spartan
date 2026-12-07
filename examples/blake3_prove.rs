use b_spartan_blake3::{Blake3Error, run};

fn main() -> Result<(), Blake3Error> {
    run(std::env::args_os().skip(1), &mut std::io::stdout().lock())
}
