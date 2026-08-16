"""Keep live malware bytes from ever sitting on the host in a form AV (or a curious human) can trip on.

Tarballs are stored XOR-neutered (single-byte key via bytes.translate, fast) and sandbox results are
zlib-compressed JSON. Both are decoded only in memory.
"""

import json
import zlib

KEY = 0x5A
_TABLE = bytes(b ^ KEY for b in range(256))


def xor(data: bytes) -> bytes:
    return data.translate(_TABLE)


def dump_result(obj: dict) -> bytes:
    return zlib.compress(json.dumps(obj).encode(), 6)


def load_result(data: bytes) -> dict:
    return json.loads(zlib.decompress(data))
