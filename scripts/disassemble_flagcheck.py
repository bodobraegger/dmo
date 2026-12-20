"""Disassembles the main script of a PyInstaller flagCheck binary without running it.

The binary bundles Python 3.8, so run this script with a Python 3.8 interpreter:
    uv python install 3.8
    $(uv python find 3.8) -I scripts/disassemble_flagcheck.py <binary>
    $(uv python find 3.8) -I scripts/disassemble_flagcheck.py --verify <binary> <sha256 file> [<binary> <sha256 file> ...]
marshal.loads only rebuilds the code object, and dis prints it; nothing of it runs.
`--verify` prints one JSON line for each binary: the 64-digit hex constants of its main
script, whether the task's sha256 is the only one, and whether the script reads the file
.flag.sha256 (some copies read the hash from the file next to the binary at run time).
"""

import dis
import json
import marshal
import re
import struct
import sys
import zlib

COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_SIZE = 88
SCRIPT_NAME = "flagCheck"
SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def main_script(path):
    """The decompressed main script entry of the CArchive, or None when the file is no bundle."""
    data = open(path, "rb").read()
    cookie = data.rfind(COOKIE_MAGIC)
    if cookie < 0:
        return None
    length, toc, toc_length, _ = struct.unpack("!iiii", data[cookie + 8:cookie + 24])
    start = cookie + COOKIE_SIZE - length
    position = start + toc
    while position < start + toc + toc_length:
        size, entry_position, compressed_length, _, compressed, entry_type = struct.unpack("!iiiiBc", data[position:position + 18])
        name = data[position + 18:position + size].rstrip(b"\0").decode()
        position += size
        if entry_type == b"s" and name == SCRIPT_NAME:
            blob = data[start + entry_position:start + entry_position + compressed_length]
            return zlib.decompress(blob) if compressed else blob
    return None


def constants(code):
    for value in code.co_consts:
        if hasattr(value, "co_consts"):
            yield from constants(value)
        else:
            yield value


def verify(binary, sha_file):
    expected = open(sha_file).read().strip()
    blob = main_script(binary)
    if blob is None:
        return {"binary": binary, "bundle": False, "expected": expected, "embedded": [], "match": False}
    try:
        code = marshal.loads(blob)
    except (ValueError, EOFError, TypeError) as error:
        # A bundle of another Python version: marshal of 3.8 cannot read its code object.
        return {"binary": binary, "bundle": True, "expected": expected, "error": repr(error),
                "hash_bytes_in_script": expected.encode() in blob, "match": False}
    strings = {value for value in constants(code) if isinstance(value, str)}
    embedded = sorted(value for value in strings if SHA256_HEX.fullmatch(value))
    return {"binary": binary, "bundle": True, "expected": expected, "embedded": embedded,
            "reads_sha256_file": ".flag.sha256" in strings, "match": embedded == [expected]}


if sys.argv[1] == "--verify":
    pairs = sys.argv[2:]
    for binary, sha_file in zip(pairs[::2], pairs[1::2]):
        print(json.dumps(verify(binary, sha_file)), flush=True)
else:
    dis.dis(marshal.loads(main_script(sys.argv[1])))
