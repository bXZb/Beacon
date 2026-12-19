# -*- coding: utf-8 -*-
"""check_object.py - the contract the team server's loader extraction places
on udrl/ReflectiveLoader.<arch>.o, checked on the built object.

What the extraction does (TS: pe/OBJExecutableSimple over pe/OBJParser):
  - it reads the section named ".text", or else the LAST section flagged
    IMAGE_SCN_MEM_EXECUTE, and takes that section's raw bytes as the loader;
  - it fixes only relocations of type REL32 (x64: 4, x86: 20) whose target
    symbol lives in that same section, as sym - (site + 4); any other
    relocation is an error;
  - the code must be 1024..8000 bytes (BeaconRDLL.LOADER_MAX; until raw-first
    step 3 it was 5120, the stock 5K wall - the sleeves' wall is 8K now).

Byte 0 of the taken section is pasted over the ReflectiveLoader export and
is where execution starts, so the export symbol has to sit at offset 0 of
the taken section.

This script fails when any of that does not hold, and also checks what a
compiler could quietly change: that the wide host names built on the stack
are spelled the way the table in ReflectiveLoader.c says, and (x86) that the
re-entry is a call and not a tail jump.

usage: python check_object.py <object file> --arch x64|x86 [--wall 8000]
exit status 0 = the object can be used, 1 = it cannot, 2 = bad arguments."""
import struct
import sys

# wide name, and the SizeOfImage measured for it on Windows 10 19044 - the
# loader's own table (bw_host_size in udrl/ReflectiveLoader.c), smallest
# first. raw-first step 3b: the seed picks among the best fits, so the list
# is the system DLLs that can take the beacon at all (_re/host_candidates.py
# <dir> <min> <max> <x64|x86> [all]): built for that architecture, not
# instrumented for Control Flow Guard, executable, every page of the image
# backed by a section. "Instrumented" is the load config's GuardFlags
# (bw_host_instrumented in the loader reads the same: & 0x500) - not the
# header's Guard CF bit, which is on every one of the 396 instrumented x64
# DLLs of these sizes here and also on Windows Server 2022's copies of the
# candidates, none of which has a load config at all (that bit was the test
# until 2026-12-19, and the x64 beacon did not start on that system). That
# is three on x64 (msvcr100.dll, in the list until then, is not in System32
# here, fhuxpresentation.dll, tried for a day, is a 32-bit file there, and
# AuthFWSnapin.dll, in the x86 list from the start, has a page no section
# backs at +0x1000 - nothing can commit it in a mapping).
HOSTS = {
    "x64": [("UIRibbonRes.dll", 0x0CE000), ("shellstyle.dll", 0x11C000),
            ("spwizimg.dll", 0x598000)],
    "x86": [("msjetoledb40.dll", 0x083000), ("ir50_qcoriginal.dll", 0x08B000),
            ("msrepl40.dll", 0x09E000), ("mswstr10.dll", 0x0A1000),
            ("shellstyle.dll", 0x11C000)],
}
REL32 = {"x64": 4, "x86": 20}
MACHINE = {"x64": 0x8664, "x86": 0x14C}
EXPORT = {"x64": "ReflectiveLoader", "x86": "_ReflectiveLoader@4"}
SCN_EXEC = 0x20000000
DATA_SECTIONS = (".rdata", ".data", ".bss", ".tls", ".CRT")
# BeaconRDLL.LOADER_MAX on the team server, and BW_LOADER_BYTES in
# udrl/ReflectiveLoader.c: the most it pastes, and the bytes from the export
# entry that stay plain under .stage.obfuscate
LOADER_MAX = 8000


def main():
    args = sys.argv[1:]
    if len(args) < 3 or args[1] != "--arch" or args[2] not in MACHINE:
        print(__doc__)
        return 2
    arch = args[2]
    wall = int(args[args.index("--wall") + 1]) if "--wall" in args else LOADER_MAX
    d = open(args[0], "rb").read()
    problems = []

    machine, nsec, _ts, symptr, nsym, optsz, _chars = struct.unpack_from("<HHIIIHH", d, 0)
    if machine != MACHINE[arch]:
        problems.append("machine %#x is not %s" % (machine, arch))
    if optsz != 0:
        problems.append("object has an optional header (%d bytes) - not a plain COFF object" % optsz)

    strtab_off = symptr + nsym * 18
    strsize = struct.unpack_from("<I", d, strtab_off)[0]
    strtab = d[strtab_off:strtab_off + strsize]

    def cstr(buf, off):
        return buf[off:buf.index(b"\0", off)].decode("latin-1")

    sections = []
    for i in range(nsec):
        name, _vs, _va, size, dataptr, relptr, _lp, nrel, _nl, chars = struct.unpack_from(
            "<8sIIIIIIHHI", d, 20 + i * 40)
        raw = name.rstrip(b"\0").decode("latin-1")
        real = cstr(strtab, int(raw[1:])) if raw.startswith("/") else raw
        # OBJParser.parseSection: a repeated name gets "$<index>" appended
        key = raw if not any(s["raw"] == raw for s in sections) else "%s$%d" % (raw, i)
        sections.append(dict(index=i + 1, raw=raw, name=real, key=key, size=size,
                             data=dataptr, relptr=relptr, nrel=nrel, chars=chars))
    by_index = dict((s["index"], s) for s in sections)

    syms = {}
    i = 0
    while i < nsym:
        raw, value, scnum, _type, sclass, naux = struct.unpack_from("<8sIHHBB", d, symptr + i * 18)
        nm = cstr(strtab, struct.unpack_from("<I", raw, 4)[0]) if raw[:4] == b"\0\0\0\0" else raw.rstrip(b"\0").decode("latin-1")
        # keyed by the table index: a relocation names a symbol by that, aux records counted
        syms[i] = dict(name=nm, value=value, scnum=scnum, sclass=sclass)
        i += 1 + naux

    # 1. the section the extraction takes
    exesect = ".text" if any(s["raw"] == ".text" for s in sections) else None
    for s in sections:
        if exesect != ".text" and (s["chars"] & SCN_EXEC):
            exesect = s["key"]
    if exesect is None:
        print("FAIL: no executable section")
        return 1
    ex = by_index[[s["index"] for s in sections if s["key"] == exesect][0]]

    # 2. the export is byte 0 of it
    exports = [s for s in syms.values() if s["name"] == EXPORT[arch] and s["sclass"] == 2]
    if len(exports) != 1:
        problems.append("expected one external symbol %s, found %d" % (EXPORT[arch], len(exports)))
    else:
        e = exports[0]
        if e["scnum"] != ex["index"]:
            where = by_index.get(e["scnum"], {}).get("key", "?")
            problems.append("%s is in section %d (%s); the extraction takes %s (section %d)" % (
                EXPORT[arch], e["scnum"], where, exesect, ex["index"]))
        if e["value"] != 0:
            problems.append("%s is at offset %d of its section, not 0" % (EXPORT[arch], e["value"]))

    # 3. size
    code = d[ex["data"]:ex["data"] + ex["size"]]
    if not 1024 <= ex["size"] <= LOADER_MAX:
        problems.append("code is %d bytes; the extraction requires 1024..%d" % (ex["size"], LOADER_MAX))
    if ex["size"] > wall:
        problems.append("code is %d bytes; this slot's wall is %d" % (ex["size"], wall))

    # 4. relocations, fixed exactly as OBJExecutableSimple.processRelocations does
    fixed = bytearray(code)
    calls_to_entry = jumps_to_entry = 0
    for i in range(ex["nrel"]):
        vaddr, symndx, rtype = struct.unpack_from("<IIH", d, ex["relptr"] + i * 10)
        if symndx not in syms:
            problems.append("relocation %d names symbol %d of %d" % (i, symndx, len(syms)))
            continue
        sym = syms[symndx]
        context = code[max(0, vaddr - 8):vaddr + 8].hex()
        if rtype != REL32[arch]:
            problems.append("reloc @%#x type %d: the extraction only fixes REL32 (type %d for %s); bytes %s" % (
                vaddr, rtype, REL32[arch], arch, context))
            continue
        if sym["scnum"] != ex["index"]:
            problems.append("reloc @%#x type %d targets '%s' in section %d (%s); only targets inside %s are allowed; bytes %s" % (
                vaddr, rtype, sym["name"], sym["scnum"], by_index.get(sym["scnum"], {}).get("key", "?"), exesect, context))
            continue
        if vaddr + 4 > ex["size"]:
            problems.append("reloc @%#x is outside the section" % vaddr)
            continue
        disp = sym["value"] - (vaddr + 4)
        struct.pack_into("<i", fixed, vaddr, disp)
        if sym["value"] == 0 and vaddr >= 1 and vaddr + 4 + disp == 0:
            if fixed[vaddr - 1] == 0xE8:
                calls_to_entry += 1
            elif fixed[vaddr - 1] in (0xE9, 0xEB):
                jumps_to_entry += 1

    # 5. nothing but code travels: a data section or a string literal only
    # matters if the taken section refers to it (step 4 fails on that), so
    # these two are reported, not failed
    for s in sections:
        if s["name"].split("$")[0] in DATA_SECTIONS and s["size"] > 0:
            print("   note: section %s holds %d bytes; it is not carried by the bake" % (s["name"], s["size"]))
    symbol_names = set(s["name"] for s in syms.values())
    off = 4
    while off < len(strtab):
        text = cstr(strtab, off)
        off += len(text) + 1
        if len(text) >= 6 and not text.startswith(".") and text not in symbol_names:
            print("   note: string table carries %r; it is not carried by the bake" % text)

    # 6. the stack-built host names (a typo in a hand-written QWORD is invisible otherwise)
    for name, _soi in HOSTS[arch]:
        wchars = name.encode("utf-16-le") + b"\0\0"
        pieces = [wchars[i:i + 4] for i in range(0, len(wchars) - 3, 4)]
        absent = [p for p in pieces if p not in code]
        if absent:
            problems.append("host name %r is not built on the stack (no immediate %r in the code)" % (name, absent[0]))

    print("object %s: %d sections, %d symbols, %d bytes; arch %s" % (args[0].replace("\\", "/").split("/")[-1], nsec, nsym, len(d), arch))
    for s in sections:
        print("   [%2d] %-16s size=%6d exec=%s relocs=%d%s" % (
            s["index"], s["key"], s["size"], "y" if s["chars"] & SCN_EXEC else "n", s["nrel"],
            "   <- taken as the loader" if s["key"] == exesect else ""))
    print("   export %s at offset %d of it; code %d bytes of the %d-byte wall (%d left)" % (
        EXPORT[arch], exports[0]["value"] if exports else -1, ex["size"], wall, wall - ex["size"]))
    print("   relocations in the taken section: %d, all REL32 inside the section" % ex["nrel"])
    print("   rel32 references to the entry: %d call, %d jmp" % (calls_to_entry, jumps_to_entry))
    if arch == "x86":
        if calls_to_entry < 1:
            problems.append("x86: the re-entry call to offset 0 is missing (it is how the loader takes its own address)")
        if jumps_to_entry:
            problems.append("x86: the re-entry became a tail jump (%d) - it would read the outer return address" % jumps_to_entry)
    for name, soi in HOSTS[arch]:
        print("   host %-16s SizeOfImage %#x on Windows 10 19044, name found in the code" % (name, soi))

    if problems:
        print("\nFAIL - the team server could not use this object:")
        for p in problems:
            print("   - " + p)
        return 1
    print("\nOK - the team server's extraction can take this object as the %s loader" % arch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
