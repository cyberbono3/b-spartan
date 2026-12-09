import argparse
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess


ROTATIONS = (
    (0, 1, 62, 28, 27),
    (36, 44, 6, 55, 20),
    (3, 10, 43, 25, 39),
    (41, 45, 15, 21, 8),
    (18, 2, 61, 56, 14),
)
ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082,
    0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B,
    0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080,
    0x0000000080000001, 0x8000000080008008,
)


def state_column(slot, layer, bit):
    if not (0 <= slot < 3 and 0 <= layer <= 24 and 0 <= bit < 1600):
        raise ValueError((slot, layer, bit))
    if layer == 0:
        return 1 + 3200 * slot + bit
    if layer == 24:
        return 1601 + 3200 * slot + bit
    return 9601 + 36800 * slot + 1600 * (layer - 1) + bit


def affine_round(slot, layer):
    columns = [state_column(slot, layer, bit) for bit in range(1600)]
    parity = [
        [{columns[64 * (x + 5 * y) + bit] for y in range(5)} for bit in range(64)]
        for x in range(5)
    ]
    output = [None] * 1600
    for y in range(5):
        for x in range(5):
            for bit in range(64):
                theta = (
                    {columns[64 * (x + 5 * y) + bit]}
                    ^ parity[(x - 1) % 5][bit]
                    ^ parity[(x + 1) % 5][(bit - 1) % 64]
                )
                destination_lane = y + 5 * ((2 * x + 3 * y) % 5)
                destination_bit = (bit + ROTATIONS[y][x]) % 64
                destination = 64 * destination_lane + destination_bit
                if output[destination] is not None or len(theta) != 11:
                    raise ValueError((slot, layer, destination))
                output[destination] = theta
    return output


def matrix_rows(matrix):
    for slot in range(3):
        for layer, constant in enumerate(ROUND_CONSTANTS):
            affine = affine_round(slot, layer)
            for lane in range(25):
                x, y = lane % 5, lane // 5
                for bit in range(64):
                    position = 64 * lane + bit
                    if matrix == "A":
                        support = affine[64 * ((x + 1) % 5 + 5 * y) + bit] ^ {0}
                    elif matrix == "B":
                        support = affine[64 * ((x + 2) % 5 + 5 * y) + bit]
                    elif matrix == "C":
                        support = affine[position] ^ {state_column(slot, layer + 1, position)}
                        if lane == 0 and ((constant >> bit) & 1):
                            support = support ^ {0}
                    else:
                        raise ValueError(matrix)
                    if not support or min(support) < 0 or max(support) >= 120001:
                        raise ValueError((matrix, slot, layer, position))
                    yield sorted(support)


def qualify(output_path):
    checksum = hashlib.sha256()
    byte_count = 0
    counts = {}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as stream:
        def write(data):
            nonlocal byte_count
            stream.write(data)
            checksum.update(data)
            byte_count += len(data)

        write(struct.pack("<IQQQ", 1, 115200, 9600, 110400))
        for matrix in ("A", "B", "C"):
            rows = 0
            entries = 0
            for support in matrix_rows(matrix):
                write(struct.pack("<Q", len(support)))
                write(struct.pack("<" + "Q" * len(support), *support))
                rows += 1
                entries += len(support)
            counts[matrix] = {"rows": rows, "entries": entries}
        write(struct.pack("<II", 1, 1))
    expected = {"A": 1382400, "B": 1267200, "C": 1382658}
    if any(counts[key] != {"rows": 115200, "entries": value} for key, value in expected.items()):
        raise ValueError(counts)
    if byte_count != 35022900:
        raise ValueError(byte_count)
    return {"encoded_bytes": byte_count, "sha256": checksum.hexdigest(), "matrices": counts}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    arguments = parser.parse_args()
    report = qualify(arguments.output)
    report.update({
        "method": "Independent forward theta/rho/pi support propagation and Boolean chi/iota rows",
        "algorithm_source": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf",
        "schema_source": "crates/protocol/src/r1cs/wire.rs",
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "qualifier_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "python": platform.python_version(),
        "output": str(arguments.output),
        "scope": "Canonical component circuit bytes; no PCS, transcript, runtime-profile or proof qualification",
    })
    arguments.report.parent.mkdir(parents=True, exist_ok=True)
    arguments.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
