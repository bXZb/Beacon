# -*- coding: utf-8 -*-
"""coff.py - read a COFF object the way the team server reads the loader
(pe/OBJExecutableSimple over pe/OBJParser) and take the code out of it.

  - the section named ".text", else the LAST section flagged executable, is
    the code (OBJExecutableSimple.parse);
  - a relocation in it is fixed only when it is REL32 (x64: 4, x86: 20) and
    its symbol lives in that same section, as symbol - (site + 4)
    (OBJExecutableSimple.processRelocations); anything else is an error
    there, so it is an error here.

extract() returns the section's bytes with those relocations applied and a
list of everything about the object that would make the team server reject
it - or that breaks a rule of ours (a data section, an undefined symbol,
text in the code).

coff.py <object> [x64|x86]     - what is in the object
"""
import struct
import sys

REL32 = {"x64": 4, "x86": 20}
MACHINE = {"x64": 0x8664, "x86": 0x14C}
SCN_EXEC = 0x20000000
# what a compiler makes for a string literal, a static, a vtable, a jump table
DATA_SECTIONS = (".rdata", ".data", ".bss", ".tls", ".CRT", ".gfids", ".rdata$zzz")


def _cstr(buf, off):
    return buf[off:buf.index(b"\0", off)].decode("latin-1")


def parse(d):
    machine, nsec, _ts, symptr, nsym, optsz, _chars = struct.unpack_from("<HHIIIHH", d, 0)
    strtab_off = symptr + nsym * 18
    strsize = struct.unpack_from("<I", d, strtab_off)[0]
    strtab = d[strtab_off:strtab_off + strsize]

    sections = []
    for i in range(nsec):
        name, _vs, _va, size, dataptr, relptr, _lp, nrel, _nl, chars = struct.unpack_from(
            "<8sIIIIIIHHI", d, 20 + i * 40)
        raw = name.rstrip(b"\0").decode("latin-1")
        real = _cstr(strtab, int(raw[1:])) if raw.startswith("/") else raw
        sections.append(dict(index=i + 1, raw=raw, name=real, size=size, data=dataptr,
                             relptr=relptr, nrel=nrel, chars=chars))

    syms = {}
    i = 0
    while i < nsym:
        raw, value, scnum, _type, sclass, naux = struct.unpack_from("<8sIHHBB", d, symptr + i * 18)
        nm = _cstr(strtab, struct.unpack_from("<I", raw, 4)[0]) if raw[:4] == b"\0\0\0\0" else raw.rstrip(b"\0").decode("latin-1")
        # a function's symbol carries an auxiliary record whose second field
        # is its size in bytes (IMAGE_AUX_SYMBOL_SYM: TagIndex, TotalSize)
        size = None
        if naux and (_type & 0x30) == 0x20:
            size = struct.unpack_from("<I", d, symptr + (i + 1) * 18 + 4)[0]
        syms[i] = dict(name=nm, value=value, scnum=scnum, sclass=sclass, size=size)
        i += 1 + naux
    return dict(machine=machine, optsz=optsz, nsym=nsym, sections=sections, syms=syms, strtab=strtab)


def code_section(info):
    """which section the team server's extraction takes"""
    exesect = ".text" if any(s["raw"] == ".text" for s in info["sections"]) else None
    for s in info["sections"]:
        if exesect != ".text" and (s["chars"] & SCN_EXEC):
            exesect = s["raw"]
    if exesect is None:
        return None
    return [s for s in info["sections"] if s["raw"] == exesect][-1]


def relocations(d, sec):
    """[(vaddr, symbol index, type)] of one section"""
    return [struct.unpack_from("<IIH", d, sec["relptr"] + i * 10) for i in range(sec["nrel"])]


def extract(d, arch):
    """{"code": bytes, "problems": [...], "notes": [...], "symbols": {name: offset}, "section": name}"""
    info = parse(d)
    problems, notes = [], []
    if info["machine"] != MACHINE[arch]:
        problems.append("machine is %#x, not %s's %#x" % (info["machine"], arch, MACHINE[arch]))
    if info["optsz"] != 0:
        problems.append("the object has an optional header (%d bytes): not a plain COFF object" % info["optsz"])
    sec = code_section(info)
    if sec is None:
        return dict(code=b"", problems=problems + ["no executable section"], notes=notes, symbols={}, section=None)
    if sum(1 for s in info["sections"] if s["chars"] & SCN_EXEC) != 1:
        notes.append("executable sections: %s (taken: %s)" % (
            ", ".join(s["raw"] for s in info["sections"] if s["chars"] & SCN_EXEC), sec["raw"]))
    code = bytearray(d[sec["data"]:sec["data"] + sec["size"]])
    fixed = 0
    for vaddr, symndx, rtype in relocations(d, sec):
        if symndx not in info["syms"]:
            problems.append("relocation @%#x names symbol %d of %d" % (vaddr, symndx, len(info["syms"])))
            continue
        sym = info["syms"][symndx]
        ctx = bytes(code[max(0, vaddr - 8):vaddr + 8]).hex()
        if rtype != REL32[arch]:
            problems.append("relocation @%#x is type %d; only REL32 (%d) can be fixed; bytes %s"
                            % (vaddr, rtype, REL32[arch], ctx))
            continue
        if sym["scnum"] != sec["index"]:
            where = sym["scnum"] and info["sections"][sym["scnum"] - 1]["raw"] or "nowhere (undefined)"
            problems.append("relocation @%#x targets '%s' in section %s, not the code; bytes %s"
                            % (vaddr, sym["name"], where, ctx))
            continue
        if vaddr + 4 > len(code):
            problems.append("relocation @%#x is outside the section" % vaddr)
            continue
        struct.pack_into("<i", code, vaddr, sym["value"] - (vaddr + 4))
        fixed += 1
    for s in info["sections"]:
        base = s["name"].split("$")[0]
        if base in DATA_SECTIONS and s["size"] > 0 and s["raw"] != sec["raw"]:
            problems.append("section %s holds %d bytes: static data or a string literal" % (s["raw"], s["size"]))
    names = set(s["name"] for s in info["syms"].values())
    off = 4
    st = info["strtab"]
    while off < len(st):
        text = _cstr(st, off)
        off += len(text) + 1
        if len(text) >= 6 and not text.startswith(".") and text not in names:
            notes.append("string table carries %r" % text)
    symbols = {}
    for s in info["syms"].values():
        if s["scnum"] == sec["index"]:
            symbols.setdefault(s["name"], s["value"])
    return dict(code=bytes(code), problems=problems, notes=notes, symbols=symbols,
                section=sec["raw"], relocs=len(relocations(d, sec)), fixed=fixed, info=info)


def unused_functions(d, keep=()):
    """([(name, size)], [names without a size]) - the functions in the code
    section that nothing in it refers to, and the function symbols that carry
    no size and so could not be told. A function nothing calls is the copy of
    an inline function a compiler may leave behind when it inlined every call
    (MSVC /O1 did - 347 bytes of them in the first stager, a fifth of the
    code). What refers to a function from inside the section is a REL32
    relocation naming its symbol. `keep` names the ones reached from outside
    it (the entry, by the prologue)."""
    info = parse(d)
    sec = code_section(info)
    if sec is None:
        return [], []
    reached = set(keep)
    for _vaddr, symndx, _rtype in relocations(d, sec):
        if symndx in info["syms"]:
            reached.add(info["syms"][symndx]["name"])
    out, unknown = [], []
    funcs = sorted((s for s in info["syms"].values() if s["scnum"] == sec["index"] and s["size"] is not None), key=lambda s: s["value"])
    for s in funcs:
        if s["name"] not in reached:
            out.append((s["name"], s["size"]))
    for s in sorted(set(s["name"] for s in info["syms"].values() if s["scnum"] == sec["index"]) - set(s["name"] for s in funcs)):
        if s not in reached and not s.startswith(".") and not s.startswith("$") and s not in keep:
            unknown.append(s)
    return out, unknown


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    d = open(sys.argv[1], "rb").read()
    arch = sys.argv[2] if len(sys.argv) > 2 else ("x64" if struct.unpack_from("<H", d)[0] == 0x8664 else "x86")
    info = parse(d)
    print("%s: machine %#x, %d sections, %d symbols, arch %s" % (sys.argv[1].replace("\\", "/").split("/")[-1], info["machine"], len(info["sections"]), info["nsym"], arch))
    for s in info["sections"]:
        print("   [%2d] %-16s size=%6d exec=%s relocs=%d" % (s["index"], s["raw"], s["size"], "y" if s["chars"] & SCN_EXEC else "n", s["nrel"]))
    r = extract(d, arch)
    print("   taken: %s, %d bytes, %d relocations (%d fixed)" % (r["section"], len(r["code"]), r["relocs"], r["fixed"]))
    for n in r["notes"]:
        print("   note: %s" % n)
    for p in r["problems"]:
        print("   PROBLEM: %s" % p)
    if "--relocs" in sys.argv:
        sec = code_section(info)
        for vaddr, symndx, rtype in relocations(d, sec):
            sym = info["syms"].get(symndx, {})
            stored = struct.unpack_from("<i", r["code"], vaddr)[0] if vaddr + 4 <= len(r["code"]) else None
            ctx = r["code"][max(0, vaddr - 6):vaddr]
            print("   @%#06x type %-2d sym %-28s value %#-6x stored %s   bytes %s" % (
                vaddr, rtype, sym.get("name", symndx), sym.get("value", -1), stored, ctx.hex()))
    for name, off in sorted(r["symbols"].items(), key=lambda kv: kv[1]):
        if not name.startswith("$"):
            print("   %#06x %s" % (off, name))
    dead, unknown = unused_functions(d)
    for name, size in dead:
        print("   unused: %-28s %5d bytes   (nothing in the section calls it; the entry shows here too)")
    for name in unknown:
        print("   no size on the symbol of %s: whether anything calls it is not told from here" % name)
    return 1 if r["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
