"""Disassembles the main script of a PyInstaller flagCheck binary without running it.

The binary bundles Python 3.8, so run this script with a Python 3.8 interpreter:
    uv python install 3.8
    $(uv python find 3.8) -I scripts/disassemble_flagcheck.py <binary>
marshal.loads only rebuilds the code object, and dis prints it; nothing of it runs.
"""

import dis
import marshal
import struct
import sys
import zlib

COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_SIZE = 88
SCRIPT_NAME = "flagCheck"

data = open(sys.argv[1], "rb").read()
cookie = data.rfind(COOKIE_MAGIC)
length, toc, toc_length, _ = struct.unpack("!iiii", data[cookie + 8:cookie + 24])
start = cookie + COOKIE_SIZE - length
position = start + toc
while position < start + toc + toc_length:
    size, entry_position, compressed_length, _, compressed, entry_type = struct.unpack("!iiiiBc", data[position:position + 18])
    name = data[position + 18:position + size].rstrip(b"\0").decode()
    position += size
    if entry_type == b"s" and name == SCRIPT_NAME:
        blob = data[start + entry_position:start + entry_position + compressed_length]
        dis.dis(marshal.loads(zlib.decompress(blob) if compressed else blob))
