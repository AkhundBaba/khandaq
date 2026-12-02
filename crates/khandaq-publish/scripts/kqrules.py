"""The `kqrules1` encoding for rule text on disk (packaging/UPDATES.md,
"Encoded rules on disk"), the same bytes as `khandaq_av::updater::encode_rules`.

Antivirus products quarantine plain YARA rule text as malware, so the
publishing scripts never write it to disk: they keep the encoded form and
decode it only in memory (to check it, or to upload the plain copy the
update server serves to agents up to 1.0.2).

Layout: b"KQRULES1", the SHA-256 of the plain text (32 bytes), then the text
XORed with an xorshift64* keystream. Not secrecy; trust comes from the
signed hashes. Standard library only.
"""
import hashlib

MAGIC = b"KQRULES1"
ENCODING = "kqrules1"
_MASK = (1 << 64) - 1


def _keystream(n):
    state, out = 0x9E3779B97F4A7C15, bytearray()
    while len(out) < n:
        state ^= state >> 12
        state ^= (state << 25) & _MASK
        state ^= state >> 27
        out += ((state * 0x2545F4914F6CDD1D) & _MASK).to_bytes(8, "little")
    return bytes(out[:n])


def _xor(data):
    if not data:
        return b""
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(_keystream(n), "little")).to_bytes(n, "little")


def encode(plain):
    """Encoded bytes of `plain` (UTF-8 text as bytes)."""
    return MAGIC + hashlib.sha256(plain).digest() + _xor(plain)


def is_encoded(data):
    return data.startswith(MAGIC)


def decode(data):
    """The plain bytes; ValueError when `data` is not a whole, intact encoded file."""
    if not data.startswith(MAGIC):
        raise ValueError("not an Al-Khandaq rules file")
    rest = data[len(MAGIC):]
    if len(rest) < 32:
        raise ValueError("the rules file is truncated")
    plain = _xor(rest[32:])
    if hashlib.sha256(plain).digest() != rest[:32]:
        raise ValueError("the rules file is damaged (SHA-256 mismatch)")
    plain.decode("utf-8")  # the agents require UTF-8 text
    return plain


def known(artifact):
    """The artifact's `encoded` entry when it is one these scripts decode, else None."""
    e = artifact.get("encoded")
    return e if isinstance(e, dict) and e.get("encoding") == ENCODING else None


def check(entry, data, what):
    """Raises ValueError unless `data` matches the size and SHA-256 of `entry`."""
    if len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError(f"{what}: size or SHA-256 differs from the manifest")


def plain_of(artifact, encoded):
    """`encoded` checked against the artifact's `encoded` entry, decoded in
    memory, and the result checked against the artifact's own hash."""
    e = known(artifact)
    check(e, encoded, e["path"])
    plain = decode(encoded)
    check(artifact, plain, f"{artifact['path']} (decoded from {e['path']})")
    return plain
