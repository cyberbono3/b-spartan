use std::fs::{File, OpenOptions};
use std::io::Write;

use b_spartan_core::{BinaryField128, TowerBytes};

use super::{Envelope, EnvelopeError, Quantity, bound};

type CaptureResult = Result<(), Box<dyn std::error::Error>>;

pub(super) fn write_if_requested(
    variables: u32,
    bytes: &[u8],
    envelope: &Envelope,
    checkpoints: &[BinaryField128; 4],
) -> CaptureResult {
    let Some(directory) = std::env::var_os("B_SPARTAN_PR5_CAPTURE_DIR") else {
        return Ok(());
    };
    bound(bytes.len(), 1 << 20, Quantity::Capacity)?;
    let stages = envelope
        .claim
        .component_stages()
        .ok_or(EnvelopeError::Claim)?;
    let directory = std::path::Path::new(&directory);
    std::fs::create_dir_all(directory)?;
    let mut proof = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(format!("n{variables:02}.bin")))?;
    proof.write_all(bytes)?;
    let mut row = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(format!("n{variables:02}.tsv")))?;
    write!(row, "case\t{variables}\t{}\t", bytes.len())?;
    hex(&mut row, &<[u8; 32]>::from(envelope.root))?;
    for values in [
        envelope.claim.point(),
        core::slice::from_ref(&envelope.claim.value()),
        stages.outer(),
        stages.inner(),
        envelope.ring.outgoing_point().into_slice(),
        core::slice::from_ref(&envelope.ring.outgoing_value()),
        checkpoints.as_slice(),
    ] {
        row.write_all(b"\t")?;
        fields(&mut row, values)?;
    }
    row.write_all(b"\n")?;
    Ok(())
}

fn fields(output: &mut File, values: &[BinaryField128]) -> std::io::Result<()> {
    if values.is_empty() {
        output.write_all(b"-")?;
    }
    for &value in values {
        hex(output, &<[u8; 16]>::from(TowerBytes::from(value)))?;
    }
    Ok(())
}

fn hex(output: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    for byte in bytes {
        write!(output, "{byte:02x}")?;
    }
    Ok(())
}
