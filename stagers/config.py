# -*- coding: utf-8 -*-
"""config.py - the configuration block the team server appends to a stager
(stagers/StagerConfig.java there), and the encoding the stage travels in
(encoders/XorEncoder there). Three places make these bytes - the C, the
Java, and here for the self-test - so this file also writes the vectors the
other two are checked against.

The block (stagers/stager.h):

    u32 magic0, u32 magic1     the variant's pair (hashes.py)
    u16 body_len, u16 version  version is 1
    u32 key                    fresh for every export
    u8  body[body_len]         record: u8 tag, u8 reserved (0), u16 length, u8 value[length]
                               body byte i is XORed with key >> ((i & 3) * 8)

    tag  length  meaning
    1    2       port, host byte order (bind tcp: the port the stager listens
                  on; http: the stager host's)
    2    2       skip: the profile's preamble in front of the stage - bytes
                  (.http-stager.server.output prepend) or, for dns, characters
                  (.dns-beacon.dns_stager_prepend)
    3    4       flags: the protocol's own (HttpOpenRequestA flags)
    4    4       mode: 0 decode the stage, 1 call what arrived as it is
    5    4       bind host, as sockaddr_in wants it (network byte order)
    6    4       garbage: bytes in front of the stage (bind tcp)
    7    var     host, NUL-terminated
    8    var     uri (with its query string)
    9    var     user agent
    10   var     the other headers, "Name: value\\r\\n" each
    11   var     extra: the pipe's full name (\\.\pipe\<name>; the stager is its
                  server) or the DNS question's suffix behind the counter
                  (.stage.<id>.<domain>, or <subhost>.<domain>)

A string record is at most 512 bytes, its NUL included (LIMITS below,
stager.h's STG_L_STR). The stager decodes into buffers of that size, not
where the head lies - its own memory may be read-only where it runs.

The stage: u32 key, u32 length ^ key, then the stage as 32-bit words, each
the running key: a word is the key XOR the plain word before it was folded
in, and it is the next key. On the wire every u32 is big-endian (XorEncoder
writes them so); the stager reads them the way the machine does, and what
comes out of the XORs is the plain stage byte for byte - xor_decode below
is that reading, and the vectors prove the Java's bytes against it.

config.py vectors <dir>   - write config_vectors.txt and stage_vectors.txt
config.py selftest <seed> <http-port> - one block, for a look at the bytes
"""
import struct
import sys

TAGS = {"port": 1, "skip": 2, "flags": 3, "mode": 4, "bindhost": 5, "garbage": 6,
        "host": 7, "uri": 8, "ua": 9, "headers": 10, "extra": 11}
SIZES = {1: 2, 2: 2, 3: 4, 4: 4, 5: 4, 6: 4}
# what a string may be long, its NUL included (stager.h, STG_L_STR): the C
# copies each one into a buffer of that size as it decodes it - it cannot
# decode in place, the stager's own memory may be read-only - so a longer one
# is refused here, in the C (0xE001) and in the team server alike
LIMITS = {7: 512, 8: 512, 9: 512, 10: 512, 11: 512}
MODE_DECODE, MODE_RAW = 0, 1
VERSION = 1


def record(tag, value):
    if isinstance(value, str):
        value = value.encode("ascii") + b"\0"
        if tag in LIMITS and len(value) > LIMITS[tag]:
            raise ValueError("record %d is %d bytes; the stager has room for %d" % (tag, len(value), LIMITS[tag]))
    elif isinstance(value, int):
        value = value.to_bytes(SIZES[tag], "little")
    if len(value) > 0xFFFF:
        raise ValueError("record %d is %d bytes" % (tag, len(value)))
    return bytes((tag, 0)) + struct.pack("<H", len(value)) + value


def block(magic0, magic1, fields, key=None):
    """fields: an ordered {name: value}; a value of None leaves the record out"""
    body = b"".join(record(TAGS[k], v) for k, v in fields.items() if v is not None)
    if key is None:
        import random
        key = random.getrandbits(32)
    enc = bytes(b ^ ((key >> ((i & 3) << 3)) & 0xFF) for i, b in enumerate(body))
    return struct.pack("<IIHHI", magic0, magic1, len(body), VERSION, key) + enc


def unblock(data, magic0, magic1):
    """what the C reads back (for tests): the records as {tag: value}"""
    assert struct.unpack_from("<II", data) == (magic0, magic1), "magics"
    n, ver, key = struct.unpack_from("<HHI", data, 8)
    assert ver == VERSION
    body = bytes(b ^ ((key >> ((i & 3) << 3)) & 0xFF) for i, b in enumerate(data[16:16 + n]))
    out, p = {}, 0
    while p + 4 <= len(body):
        tag, _r, ln = struct.unpack_from("<BBH", body, p)
        out[tag] = body[p + 4:p + 4 + ln]
        p += 4 + ln
    return out


def xor_encode(data, key):
    """encoders.XorEncoder.encode with the key given instead of drawn
    (there: CommonUtils.rand(Integer.MAX_VALUE), so the top bit is 0).
    The stage is padded to whole words with zeros (CommonUtils.pad); every
    plain word is read big-endian (DataInputStream.readInt) and every word
    written is big-endian; the length goes through Packer.addIntWithMask
    with the Packer in little-endian order at the time."""
    data = data + b"\0" * (-len(data) % 4)
    out = struct.pack(">I", key)
    swapped = struct.unpack(">I", struct.pack("<I", len(data)))[0]
    out += struct.pack(">I", swapped ^ key)
    for i in range(0, len(data), 4):
        key ^= struct.unpack(">I", data[i:i + 4])[0]
        out += struct.pack(">I", key)
    return out


def xor_decode(wire):
    """what the stager's stg_go makes of it: the plain stage bytes. The words
    are read as the machine reads them (little-endian), so the key the C
    starts with is XorEncoder's key with its bytes reversed - and so is the
    length's mask, which is why the two still cancel. A word becomes the
    plain word first (c ^= key) and THAT is what folds into the key."""
    key = struct.unpack_from("<I", wire)[0]
    length = struct.unpack_from("<I", wire, 4)[0] ^ key
    out = bytearray()
    for i in range(8, 8 + length, 4):
        c = struct.unpack_from("<I", wire, i)[0]
        c ^= key
        key ^= c
        out += struct.pack("<I", c)
    return bytes(out)


def vectors(directory):
    import hashes
    lines_c, lines_s = [], []
    fields = [
        ("http", {"port": 8080, "skip": 0, "flags": 0x84480200, "mode": 0,
                  "host": "192.168.100.196", "uri": "/ab3cd", "ua": "Mozilla/5.0 (vector)",
                  "headers": "Accept: */*\r\n"}),
        ("http-prepend", {"port": 443, "skip": 17, "flags": 0x84C80200, "mode": 0,
                          "host": "stage.example.test", "uri": "/x86?a=b", "ua": "vector/1.0",
                          "headers": ""}),
        ("https-raw", {"port": 8443, "skip": 0, "flags": 0x84D83200, "mode": 1,
                       "host": "127.0.0.1", "uri": "/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ua": "vector",
                       "headers": None}),
        ("bind", {"port": 4445, "skip": 0, "flags": 0, "mode": 0, "bindhost": 0x0100007F, "garbage": 91}),
        ("pipe", {"port": 0, "skip": 0, "flags": 0, "mode": 0, "extra": "\\\\.\\pipe\\vector"}),
        ("long", {"port": 1, "skip": 65535, "flags": 0xFFFFFFFF, "mode": 0, "bindhost": 0x7F000001,
                  "garbage": 1024, "host": "h" * 253, "uri": "/" + "u" * 200, "ua": "a" * 255,
                  "headers": "\r\n" * 100, "extra": "e" * 300}),
    ]
    for seed in hashes.SEEDS:
        p = hashes.params(seed)
        for name, f in fields:
            for key in (0x00000000, 0xFFFFFFFF, 0x12345678, 0x89ABCDEF):
                b = block(p.magic0, p.magic1, f, key)
                back = unblock(b, p.magic0, p.magic1)
                for k, v in f.items():
                    if v is None:
                        continue
                    want = record(TAGS[k], v)[4:]
                    assert back[TAGS[k]] == want, (seed, name, k)
                # the fields as the Java reads them without a parser of its
                # own: an integer record "tag#value", a string record
                # "tag$<hex of the ASCII>", in the order they were set
                spelled = ";".join("%d#%d" % (TAGS[k], v) if isinstance(v, int) else "%d$%s" % (TAGS[k], v.encode("ascii").hex())
                                   for k, v in f.items() if v is not None)
                lines_c.append("seed=%d name=%s key=%08x magic=%08x,%08x fields=%s block=%s"
                               % (seed, name, key, p.magic0, p.magic1, spelled, b.hex()))
    datas = [b"\xc3", b"MZ" + b"\x90" * 61, bytes(range(256)) * 3 + b"\x01\x02\x03",
             bytes((i * 7 + 3) & 0xFF for i in range(1000)), b""]
    for d in datas:
        for key in (0x00000000, 0x00000001, 0xFFFFFFFF, 0x56A2B5F0, 0xDEADBEEF):
            w = xor_encode(d, key)
            assert xor_decode(w) == d + b"\0" * (-len(d) % 4), (d[:8], key)
            lines_s.append("data=%s key=%08x wire=%s" % (d.hex(), key, w.hex()))
    import os
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "config_vectors.txt"), "w", newline="\n") as fh:
        fh.write("# seed=<n> name=<case> key=<hex> magic=<magic0>,<magic1> fields=<tag#int;tag$hex-of-ascii-string;...> block=<hex of the block>\n"
                 "# (stagers/config.py vectors; checked by StagerConfigTest in the team server)\n")
        fh.write("\n".join(lines_c) + "\n")
    with open(os.path.join(directory, "stage_vectors.txt"), "w", newline="\n") as fh:
        fh.write("# data=<hex of the stage> key=<hex> wire=<hex of what XorEncoder.encode sends>\n"
                 "# (stagers/config.py vectors; checked by XorEncoderTest in the team server)\n")
        fh.write("\n".join(lines_s) + "\n")
    print("wrote %d config vectors and %d stage vectors to %s" % (len(lines_c), len(lines_s), directory))


def main():
    args = sys.argv[1:]
    if args[:1] == ["vectors"] and len(args) == 2:
        return vectors(args[1])
    if args[:1] == ["selftest"] and len(args) == 4:
        import hashes
        p = hashes.params(int(args[1]))
        b = block(p.magic0, p.magic1, {"port": int(args[3]), "skip": 0, "flags": 0x84480200, "mode": 0,
                                       "host": "127.0.0.1", "uri": "/s", "ua": "stager-selftest",
                                       "headers": "X-Stager: selftest\r\n"}, key=int("12345678", 16))
        print(len(b), b.hex())
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
