"""Prints the printable strings of the script entries of a PyInstaller archive.

It reads the bytes of the file and runs nothing from it. The project uses it to read the
pwn.college flagCheck binary. Usage: python -I scripts/carchive_strings.py <binary>
"""

import re
import struct
import sys
import zlib

COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_SIZE = 88  # magic, length, toc offset, toc length, python version, python library name
ENTRY_HEADER = "!iiiiBc"
SCRIPT_TYPE = b"s"

data = open(sys.argv[1], "rb").read()
cookie = data.rfind(COOKIE_MAGIC)
if cookie < 0:
    sys.exit("no PyInstaller archive found")
length, toc, toc_length, python_version = struct.unpack("!iiii", data[cookie + 8:cookie + 24])
start = cookie + COOKIE_SIZE - length
print("python version", python_version)
position = start + toc
while position < start + toc + toc_length:
    entry_size, entry_position, compressed_length, _, compressed, entry_type = struct.unpack(ENTRY_HEADER, data[position:position + 18])
    name = data[position + 18:position + entry_size].rstrip(b"\0").decode(errors="replace")
    position += entry_size
    if entry_type != SCRIPT_TYPE:
        continue
    blob = data[start + entry_position:start + entry_position + compressed_length]
    if compressed:
        blob = zlib.decompress(blob)
    print("== script", name)
    for text in re.findall(rb"[\x20-\x7e]{4,}", blob):
        print("  ", text.decode())
