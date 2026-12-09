import argparse
import hashlib
import pathlib
import re


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "fixtures/KeccakF-1600-IntermediateValues.txt"
SOURCE_SHA256 = "db0947545a5d91c20b2105aac75fac430deafe0ccaecb660af60044244df30d4"
DESTINATION = ROOT / "fixtures/permutations-v1.tsv"


def source_values():
    raw = SOURCE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SOURCE_SHA256
    text = raw.decode("ascii")
    constants = [int(x, 16) for x in re.findall(r"RC\[\d+\]\[0\]\[0\] = ([0-9A-F]+)", text)]
    offsets = {(int(x), int(y)): int(n) for x, y, n in re.findall(r"RhoOffset\[(\d)\]\[(\d)\] =\s+(\d+)", text)}
    assert len(constants) == 24
    assert len(offsets) == 25
    return text, constants, offsets


def bits(raw):
    return [[[((raw[(x + 5 * y) * 8 + z // 8] >> (z % 8)) & 1) for z in range(64)] for y in range(5)] for x in range(5)]


def encoded(state):
    return bytes(sum(state[x][y][8 * byte + bit] << bit for bit in range(8)) for y in range(5) for x in range(5) for byte in range(8))


def round_steps(state, constant, offsets):
    columns = [[sum(state[x][y][z] for y in range(5)) % 2 for z in range(64)] for x in range(5)]
    theta = [[[state[x][y][z] ^ columns[(x - 1) % 5][z] ^ columns[(x + 1) % 5][(z - 1) % 64] for z in range(64)] for y in range(5)] for x in range(5)]
    rho = [[[theta[x][y][(z - offsets[(x, y)]) % 64] for z in range(64)] for y in range(5)] for x in range(5)]
    pi = [[rho[(x + 3 * y) % 5][x] for y in range(5)] for x in range(5)]
    chi = [[[pi[x][y][z] ^ ((1 ^ pi[(x + 1) % 5][y][z]) & pi[(x + 2) % 5][y][z]) for z in range(64)] for y in range(5)] for x in range(5)]
    iota = [[lane.copy() for lane in column] for column in chi]
    for z in range(64):
        iota[0][0][z] ^= (constant >> z) & 1
    return theta, rho, pi, chi, iota


def permute(raw, constants, offsets):
    state = bits(raw)
    for constant in constants:
        state = round_steps(state, constant, offsets)[-1]
    return encoded(state)


def qualify_official(text, constants, offsets):
    examples = text.split("Input of permutation:\n")[1:]
    assert len(examples) == 2
    for example in examples:
        raw = bytes.fromhex(example.splitlines()[0])
        state = bits(raw)
        stages = re.findall(r"After (theta|rho|pi|chi|iota):\n((?:[0-9A-F]{16}[ \n]){25})", example)
        assert len(stages) == 120
        for round_index, constant in enumerate(constants):
            steps = round_steps(state, constant, offsets)
            for stage_index, stage in enumerate(steps):
                name, words = stages[5 * round_index + stage_index]
                assert name == ("theta", "rho", "pi", "chi", "iota")[stage_index]
                expected = b"".join(int(word, 16).to_bytes(8, "little") for word in words.split())
                assert encoded(stage) == expected
            state = steps[-1]
        assert encoded(state) == bytes.fromhex(example.split("State after permutation:\n")[1].splitlines()[0])


def fixture_inputs():
    cases = [("zero", bytes(200)), ("ascending", bytes(range(200))), ("ff", bytes([255]) * 200), ("alternating", bytes([0x55, 0xAA]) * 100)]
    for bit in [0, 63, 64, 1599]:
        value = bytearray(200)
        value[bit // 8] = 1 << (bit % 8)
        cases.append((f"bit-{bit}", bytes(value)))
    return cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    arguments = parser.parse_args()
    text, constants, offsets = source_values()
    qualify_official(text, constants, offsets)
    content = "".join(f"{name}\t{raw.hex()}\t{permute(raw, constants, offsets).hex()}\n" for name, raw in fixture_inputs())
    if arguments.write:
        DESTINATION.write_text(content, encoding="ascii")
    assert DESTINATION.read_text(encoding="ascii") == content
    print(f"Qualified 240 official stage checkpoints and 8 permutation vectors; SHA-256 {hashlib.sha256(content.encode('ascii')).hexdigest()}")


if __name__ == "__main__":
    main()
