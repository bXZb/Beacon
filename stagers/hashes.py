# -*- coding: utf-8 -*-
"""hashes.py - the per-seed constants and shapes of our stagers, and the
header build.py compiles them with (hashes.h).

A seed decides two kinds of thing, and all of it from here, so that the C
never has a seed number in its logic:

  constants
    INIT, MUL, ROT (the hash), MAGIC0 / MAGIC1 (the configuration head),
    REENTRY (x86's second entry), and the hash of every module and API name

  shapes - which of a few equivalent shapes a piece of code takes. Nothing
  here changes what the stager does. The field order is the one that matters
  most: every instruction that reaches into the struct carries a
  displacement byte, so two seeds with the fields in a different order have
  little in common byte for byte.
    STG_S_MIX     0..3  the hash step
    STG_S_LAYOUT  -     the struct's four field groups, in the seed's order
    STG_S_LOOP    0,1   the decode loop in stg_go: by index, or walking
    STG_S_WALK    0,1   stg_export: through the names from the front or the back
    STG_S_RESERVE 0,1   where the stage buffer is reserved
    STG_S_SCAN    0,1   which magic stg_config compares first
    STG_S_ORDER   0..2  the order in which a protocol resolves its exports
    STG_S_TEXT    0..2  how a protocol file reads its own text and numbers:
                        dns.c the order the base32 ranges are tried in;
                        pipe.c and bind.c the four bytes of a length
    STG_S_DROP     0,1  dns.c: the profile's preamble dropped a character at
                        a time inside the piece loop, or taken off the piece
                        ahead of it

  Each shape goes round in its own cycle over the four seeds (ROUNDS
  below), so that two seeds agree in one of them only by exception.

What the C does (stagers/core.c):

    h = INIT
    for every character c of the name:
        MIX 0:  h = ror((h ^ c) * MUL, ROT)
        MIX 1:  h = (ror(h, ROT) ^ c) * MUL
        MIX 2:  h ^= c; h += h << ROT; h ^= h >> (32 - ROT)
        MIX 3:  h = (h + c) * MUL; h ^= h >> ROT
    (32-bit arithmetic; ror is a rotate right)

stg_hash_a runs it over an API name as it is spelled in the DLL's export
table. stg_hash_w runs it over a module's base name as the loader's list
carries it (kernel32.dll, wininet.dll), each UTF-16 unit first folded with
| 0x20: a lower-case compare, and the same fold is made here.

hashes.py <seed>                - print the constants, the shapes and every hash
hashes.py <seed> --header       - print hashes.h for that seed
hashes.py <seed> --header <file> - write it there
"""
import hashlib
import struct
import sys

MASK = 0xFFFFFFFF

# every API our stagers call, by the module it lives in. build.py writes the
# hash of each of them into hashes.h; a stager uses the ones it needs.
APIS = {
    "kernel32.dll": ["VirtualAlloc", "VirtualFree", "LoadLibraryA", "Sleep",
                     "CreateNamedPipeA", "ConnectNamedPipe", "ReadFile", "CloseHandle"],
    "wininet.dll": ["InternetOpenA", "InternetConnectA", "HttpOpenRequestA",
                    "HttpSendRequestA", "InternetReadFile", "InternetSetOptionA"],
    "ws2_32.dll": ["WSAStartup", "socket", "bind", "listen", "accept", "recv", "closesocket"],
    "dnsapi.dll": ["DnsQuery_A", "DnsFree"],
}

SEEDS = [0, 1, 2, 3]

# the struct's field groups (stagers/stager.h defines the macros) and the
# orders a seed may put them in: C = the configuration, K = kernel32's
# LoadLibraryA, A = the kernel32 functions every stager needs (VirtualAlloc,
# VirtualFree), B = the stage buffer
GROUPS = ["STG_F_CFG", "STG_F_KERN", "STG_F_API", "STG_F_BUF"]
LAYOUTS = [(0, 1, 2, 3), (2, 3, 0, 1), (1, 0, 3, 2), (3, 2, 1, 0), (0, 2, 1, 3), (3, 1, 2, 0),
           (1, 3, 0, 2), (2, 0, 3, 1), (0, 3, 2, 1), (2, 1, 0, 3), (1, 2, 3, 0), (3, 0, 1, 2)]


def _u32(seed, what):
    """a constant of a seed: the first 32 bits of a digest of its name, so
    that nothing here depends on a library's random sequence"""
    return struct.unpack("<I", hashlib.sha256(b"stagers\x00%d\x00%s" % (seed, what.encode())).digest()[:4])[0]


def params(seed):
    class P:
        pass
    p = P()
    p.seed = seed
    p.init = _u32(seed, "init")
    p.mul = _u32(seed, "mul") | 1                 # odd: invertible, every bit counts
    p.rot = 1 + _u32(seed, "rot") % 30            # 1..30: neither 0 nor a no-op swap
    p.magic0 = _u32(seed, "magic0")
    p.magic1 = _u32(seed, "magic1")
    while p.magic1 == p.magic0:
        p.magic1 = (p.magic1 * 1664525 + 1013904223) & MASK
    # the hash step and the field order go round in order, so that the
    # first four seeds have neither in common (twelve orders: seeds 0..11)
    p.mix = seed % 4
    p.layout = LAYOUTS[seed % len(LAYOUTS)]
    p.text = _shape(seed, "text", 3)
    p.drop = _shape(seed, "drop", 2)
    p.loop = _shape(seed, "loop", 2)
    p.walk = _shape(seed, "walk", 2)
    p.reserve = _shape(seed, "reserve", 2)
    p.scan = _shape(seed, "scan", 2)
    p.order = _shape(seed, "order", 3)
    return p


# The shapes of the four seeds, each on its own cycle. They were drawn from
# the seed's digest at first, and the four seeds' draws came to: the export
# order 1 for all of them, and seeds 2 and 3 the same in every drawn shape.
# Two seeds that differ in their hash step and their field order only are
# more alike than the build allows (build.py --max-sim): under MSVC those
# two were 0.74 alike in x86 https (run 47770721099), and the DNS stager's
# four went over it under zig. Each row is seeds 0, 1, 2, 3. The two-valued
# rows split the four seeds every way there is, so that any two seeds
# differ in at least two of them; the three-valued ones differ for every
# pair of seeds but 0 and 3.
ROUNDS = {
    "loop": [0, 1, 0, 1],
    "walk": [0, 0, 1, 1],
    "reserve": [0, 1, 1, 0],
    "scan": [0, 1, 0, 1],
    "order": [0, 1, 2, 0],
    "text": [1, 2, 0, 1],
    # dns.c only: where the profile's preamble comes off. With the rows above
    # the DNS stager's seeds 0 and 2 were still 0.78 alike under MSVC (run
    # 47886179323) - 0.56 under zig: what MSVC makes of its two loops is the
    # same for the two of them
    "drop": [0, 0, 1, 1],
}


def _shape(seed, what, kinds):
    """one seed's shape: its place in the row (ROUNDS), and for a seed
    beyond the rows the seed's digest"""
    row = ROUNDS.get(what)
    if row is not None and seed < len(row):
        return row[seed]
    return _u32(seed, "shape-" + what) % kinds


def _ror(h, n):
    return ((h >> n) | (h << (32 - n))) & MASK


def mix(h, c, p):
    if p.mix == 0:
        return _ror(((h ^ c) * p.mul) & MASK, p.rot)
    if p.mix == 1:
        return ((_ror(h, p.rot) ^ c) * p.mul) & MASK
    if p.mix == 2:
        h = (h ^ c) & MASK
        h = (h + ((h << p.rot) & MASK)) & MASK
        return h ^ (h >> (32 - p.rot))
    t = ((h + c) & MASK) * p.mul & MASK
    return t ^ (t >> p.rot)


def hash_a(name, p):
    h = p.init
    for b in name.encode("ascii"):
        h = mix(h, b, p)
    return h


def hash_w(name, p):
    h = p.init
    for ch in name:
        h = mix(h, ord(ch) | 0x20, p)
    return h


def header(p):
    out = ["/* hashes.h - the constants and shapes of seed %d. Written by stagers/hashes.py; do not edit. */" % p.seed,
           "#ifndef STG_HASHES_H",
           "#define STG_HASHES_H",
           "#define STG_SEED       %d" % p.seed,
           "#define STG_H_INIT     0x%08XUL" % p.init,
           "#define STG_H_MUL      0x%08XUL" % p.mul,
           "#define STG_H_ROT      %d" % p.rot,
           "#define STG_MAGIC0     0x%08XUL" % p.magic0,
           "#define STG_MAGIC1     0x%08XUL" % p.magic1,
           "",
           "/* the shapes of this seed (hashes.py) */",
           "#define STG_S_MIX      %d" % p.mix,
           "#define STG_S_LOOP     %d" % p.loop,
           "#define STG_S_WALK     %d" % p.walk,
           "#define STG_S_RESERVE  %d" % p.reserve,
           "#define STG_S_SCAN     %d" % p.scan,
           "#define STG_S_ORDER    %d" % p.order,
           "#define STG_S_TEXT     %d" % p.text,
           "#define STG_S_DROP     %d" % p.drop,
           "#define STG_BODY       %s" % " ".join(GROUPS[i] for i in p.layout),
           ""]
    for mod, funcs in APIS.items():
        tag = mod.split(".")[0].upper()
        out.append("#define STG_H_%-10s 0x%08XUL   /* %s */" % (tag, hash_w(mod, p), mod))
    out.append("")
    for mod, funcs in APIS.items():
        out.append("/* %s */" % mod)
        for f in funcs:
            out.append("#define STG_H_%-22s 0x%08XUL" % (f, hash_a(f, p)))
        out.append("")
    out.append("#endif")
    return "\n".join(out) + "\n"


def main():
    args = sys.argv[1:]
    if not args or args[0] not in [str(s) for s in SEEDS]:
        print(__doc__)
        return 2
    p = params(int(args[0]))
    if "--header" in args:
        text = header(p)
        i = args.index("--header")
        if i + 1 < len(args):
            open(args[i + 1], "w", newline="\n").write(text)
            print("wrote %s" % args[i + 1])
        else:
            print(text, end="")
        return 0
    print("seed %d: init %#010x mul %#010x rot %d magic %#010x/%#010x"
          % (p.seed, p.init, p.mul, p.rot, p.magic0, p.magic1))
    print("        mix %d, layout %s, loop %d, walk %d, reserve %d, scan %d, order %d, text %d, drop %d"
          % (p.mix, "".join("CKAB"[i] for i in p.layout), p.loop, p.walk, p.reserve, p.scan, p.order, p.text, p.drop))
    for mod, funcs in APIS.items():
        print("  %-12s %08x" % (mod, hash_w(mod, p)))
        for f in funcs:
            print("      %-24s %08x" % (f, hash_a(f, p)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
