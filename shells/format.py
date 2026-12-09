# -*- coding: utf-8 -*-
"""format.py - the file our staged EXE, service EXE and DLL are (shells/shell.c).

    the shell's image as linked | pad | the payload, encoded | pad | 28 bytes

The 28 bytes at the end, little-endian:

    magic    u32   the variant's (shells/manifest.txt)
    version  u16   1
    kind     u16   1 exe, 2 service exe, 3 dll
    length   u32   the payload's bytes
    key      u32   of the codec
    offset   u64   where the encoded payload is in the file
    sum      u32   the encoded payload's bytes, added up (the shell runs
                   nothing that does not add up: 0xE016)

The codec is the seed's (seed & 3): 0 every byte XOR the low byte of the key;
1 every byte XOR the key's byte at its index & 3; 2 every byte plus the low
byte of the key; 3 every byte XOR the key's low byte rotated left by its
index & 7.

The record is written last. The shell looks for it from the end of the file
backwards, 64 KB (BEHIND): a code signature put behind it afterwards - the
team server's signer and signtool append theirs at the end of the file - is
passed over (2026-12-09). The team server writes the file (shells/StagedShell.java);
this writes and reads it, for the self-test and for the vectors the team
server's test is held to.

usage: format.py --vectors     print the vectors (python format.py --vectors)
"""
import struct
import sys

VERSION = 1
KINDS = {"exe": 1, "svc": 2, "dll": 3}
CAP = 0x1000000           # what a payload may be long (SHL_CAP of shell.c)
PAD = 64                  # what a pad may be long, at most: 0..63 bytes
BEHIND = 0x10000          # how far back from the end the record is looked for (SHL_BEHIND of shell.c)
CODECS = ("byte-xor", "dword-xor", "byte-add", "rotate-xor")
RECORD = struct.Struct("<IHHIIQI")     # magic, version, kind, length, key, offset, sum: 28 bytes


def rotl8(k, n):
    n &= 7
    return ((k << n) | (k >> (8 - n))) & 0xFF if n else k & 0xFF


def encode(payload, seed, key):
    """the payload as it lies in the file"""
    codec = seed & 3
    k = key & 0xFF
    if codec == 0:
        return bytes(b ^ k for b in payload)
    if codec == 1:
        kb = bytes((key >> (8 * i)) & 0xFF for i in range(4))
        return bytes(b ^ kb[i & 3] for i, b in enumerate(payload))
    if codec == 2:
        return bytes((b + k) & 0xFF for b in payload)
    return bytes(b ^ rotl8(k, i) for i, b in enumerate(payload))


def decode(data, seed, key):
    """what encode wrote, back"""
    codec = seed & 3
    k = key & 0xFF
    if codec == 2:
        return bytes((b - k) & 0xFF for b in data)
    return encode(data, seed, key)        # the other three are their own inverse


def compose(shell, payload, kind, seed, key, magic, pad1=b"", pad2=b""):
    """the file: the image, the pads, the encoded payload, the record"""
    assert len(pad1) < PAD and len(pad2) < PAD, "a pad is shorter than %d bytes" % PAD
    assert len(payload) <= CAP
    encoded = encode(payload, seed, key)
    record = RECORD.pack(magic & 0xFFFFFFFF, VERSION, KINDS[kind] if not isinstance(kind, int) else kind,
                         len(payload), key & 0xFFFFFFFF, len(shell) + len(pad1), sum(encoded) & 0xFFFFFFFF)
    return shell + pad1 + encoded + pad2 + record


def read(data, magic=None):
    """-> (record dict, the encoded payload) of a file, or raises ValueError.
    The record is looked for from the end backwards, as the shell does (shell.c,
    shl_find): a code signature put behind it afterwards is passed over. A place
    is the record when its version and kind are one's, its length is neither
    nothing nor past the limit, and the payload lies before it; with `magic`,
    only a record of that variant's is. The dict has the record's place in the
    file as "at"."""
    n = len(data)
    last = n - RECORD.size
    for at in range(last, max(-1, last - BEHIND), -1):
        m, version, kind, length, key, offset, _sum = RECORD.unpack_from(data, at)
        if (magic is None or m == magic) and version == VERSION and kind in KINDS.values() \
                and 0 < length <= CAP and offset + length <= at:
            return dict(magic=m, version=version, kind=kind, length=length, key=key, offset=offset, sum=_sum, at=at), \
                   data[offset:offset + length]
    raise ValueError("no record in the last %d bytes" % min(n, BEHIND + RECORD.size))


def payload_of(data, seed):
    """the payload as the shell takes it out of the file"""
    record, encoded = read(data)
    return decode(encoded, seed, record["key"])


def vectors():
    """lines for the team server's test: the codec and the record, on fixed input"""
    out = []
    payload = bytes((i * 37 + 11) & 0xFF for i in range(57))
    for seed in range(4):
        enc = encode(payload, seed, 0x11223344)
        out.append("codec\t%d\t%s\t%s" % (seed, payload.hex(), enc.hex()))
    for kind in ("exe", "svc", "dll"):
        file = compose(b"MZ-image", payload, kind, 1, 0xA5A5A5A5, 0x11223344, b"\x01\x02\x03", b"\x04\x05")
        out.append("file\t%s\t%s" % (kind, file.hex()))
    for n in range(9):
        out.append("rotl8\t%d\t%d" % (n, rotl8(0x81, n)))
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--vectors":
        print("\n".join(vectors()))
        sys.exit(0)
    print(__doc__)
