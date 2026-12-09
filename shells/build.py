# -*- coding: utf-8 -*-
"""build.py - link our staged EXE, service EXE and DLL, and check them.

For every kind of the architecture and every seed: write shells.h for the
variant (its magic), compile shells/shell.c, link it to a PE (build_one),
check the PE (pe_info and the rules below), and write <kind>.<arch>.s<seed>.bin
plus a line in manifest.txt. The file's format is format.py's.

A build is red when
  - the compiler or the linker fails
  - the PE does not parse, is not of the machine asked for, is not a windowless
    program, is not a DLL when it is the DLL or is one when it is not
  - it imports from anywhere but kernel32 (and advapi32 for the service exe),
    or has delay imports
  - the DLL's exports are not the four names the official one has; the other
    two kinds export anything
  - it is longer than --max-size bytes (8192: a staged file is this and 2 KB)
  - its CheckSum field is not the linked image's own (set_checksum puts it
    there for both toolchains; the team server leaves it as it is)
  - it carries one of the two Metasploit prologues the official stagers are
    known by
  - two builds of one variant do not give the same bytes
  - two seeds of one kind are more alike than --max-sim (Dice over 4-byte
    shingles of the code section)

usage:
  build.py --arch x64|x86 --out DIR [--toolchain msvc|zig] [--kinds exe svc dll]
           [--seeds 0 1 2 3] [--max-size 8192] [--max-sim 0.75] [--zig PATH]

--toolchain msvc is what CI runs (cl /O1 or /O2 by the seed, link /Brepro, the
udrl job's flags). zig is for a machine without MSVC: clang with MinGW
headers, to compile and link every variant and to run the self-test on - the
size, the likeness and the export names are said there and do not fail the
build, and what it gives is not what ships.
exit 0 = every shell written and clean, 1 = not.
"""
import argparse
import hashlib
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import format  # noqa: E402

ZIG_DEFAULT = Path(r"C:\Users\Administrator\Desktop\cobaltstrike\_vendor\ziglang\ziglang\zig.exe")
TARGET = {"x64": "x86_64-windows-gnu", "x86": "x86-windows-gnu"}
KINDS = {1: "exe", 2: "svc", 3: "dll"}
SEEDS = [0, 1, 2, 3]
MAX_SIZE = 8192
MAX_SIM = 0.75
MACHINE = {"x64": 0x8664, "x86": 0x14C}
# The entry the linker is told, as the C name it is in shell.c: on x86 the
# linker puts the underscore in front of what it is given itself (and the
# bytes of the arguments of a __stdcall one are part of the name it wants),
# so shl_entry - not _shl_entry, which is looked for as __shl_entry. The
# first two CI runs lost the x86 EXE and service EXE to that (LNK2001
# __shl_entry, runs 48045501336 and 48235605921), and I had read it as the
# entry thrown away and changed other flags; zig's lld-link does the same
# (--entry=_shl_entry: undefined __shl_entry), and the workstation's
# pre-check had shown it first.
ENTRY = {"x64": "shl_entry", "x86": "shl_entry"}
DLMAIN = {"x64": "shl_dlmain", "x86": "shl_dlmain@12"}
# /O2 for seeds 1 and 2, /O1 for 0 and 3 (the table at the top of shell.c)
OPT = {0: "/O1", 1: "/O2", 2: "/O2", 3: "/O1"}
EXPORTS = ["DllGetClassObject", "DllRegisterServer", "DllUnregisterServer", "StartW"]
IMPORTS = {"exe": ["kernel32.dll"], "svc": ["kernel32.dll", "advapi32.dll"], "dll": ["kernel32.dll"]}
# the CRT is linked (as for udrl/hostexe.c) so that anything of it the compiler
# names is there; nothing of it that needs initializing may be called
LIBS = ["kernel32.lib", "libcmt.lib", "libvcruntime.lib", "libucrt.lib"]
# the Metasploit shellcode the official stagers are made of
MSF = [bytes.fromhex("fc e8 89 00 00 00 60 89 e5 31 d2 64"),
       bytes.fromhex("fc 48 83 e4 f0 e8 c8 00 00 00 41 51")]
# what the compiler and the linker said without failing, by shell (said in the report)
WARNINGS = {}


def magic_of(kind, arch, seed):
    """the variant's magic: out of a digest of what it is, never typed"""
    return struct.unpack("<I", hashlib.sha256(("shells/%s/%s/%d/magic" % (kind, arch, seed)).encode()).digest()[:4])[0] | 1


def build_one(toolchain, zig, arch, kind, seed, work, out):
    """-> None, or why the shell could not be made"""
    (work / "shells.h").write_text("/* written by shells/build.py */\n#define SHL_MAGIC 0x%08X\n" % magic_of(kind, arch, seed),
                                   newline="\n", encoding="utf-8")
    obj = work / "shell.obj"
    defs = ["SHL_KIND=%d" % format.KINDS[kind], "SHL_SEED=%d" % seed]
    dll = kind == "dll"
    opt = OPT[seed % 4].replace("/", "-", 1)
    symbol = DLMAIN[arch] if dll else ENTRY[arch]
    if out.exists():
        out.unlink()
    if toolchain == "msvc":
        cmd = ["cl", "/nologo", "/W3", OPT[seed % 4], "/GS-", "/MT", "/c"] + ["/D" + d for d in defs] \
            + ["/I" + str(work), "/Fo" + str(obj), "/Fa" + str(work / "shell.asm"), str(HERE / "shell.c")]
        r = subprocess.run(cmd, cwd=str(HERE), capture_output=True, text=True, errors="replace")
        if r.returncode != 0 or not obj.exists():
            return "compile failed (msvc):\n%s%s" % (r.stdout[-3000:], r.stderr[-3000:])
        cstdout = r.stdout + r.stderr
        # No /INCLUDE: it was put here for a reading of the first run that was
        # wrong (the entry thrown away), and it wants the symbol as the object
        # spells it (_shl_entry on x86) while /ENTRY: takes the C name - the
        # third run (48237418455) lost the x86 leg to that alone
        cmd = ["link", "/NOLOGO", "/SUBSYSTEM:WINDOWS", "/ENTRY:" + symbol,
               "/MACHINE:" + ("X64" if arch == "x64" else "X86"), "/DYNAMICBASE", "/NXCOMPAT", "/Brepro", "/OUT:" + str(out)] \
            + (["/DLL", "/NOIMPLIB", "/DEF:" + str(HERE / "shell.def")] if dll else []) \
            + [str(obj)] + LIBS + (["advapi32.lib"] if kind == "svc" else [])
    else:
        cmd = [str(zig), "cc", "-target", TARGET[arch], "-c", opt, "-fno-stack-protector",
               "-fno-asynchronous-unwind-tables"] + ["-D" + d for d in defs] + ["-DSHL_ZIG=1", "-Wno-unknown-pragmas"] \
            + ["-I" + str(work), "-o", str(obj), str(HERE / "shell.c")]
        r = subprocess.run(cmd, cwd=str(HERE), capture_output=True, text=True, errors="replace")
        if r.returncode != 0 or not obj.exists():
            return "compile failed (zig):\n%s%s" % (r.stdout[-3000:], r.stderr[-3000:])
        cstdout = r.stdout + r.stderr
        cmd = [str(zig), "cc", "-target", TARGET[arch], "-nostdlib", "-o", str(out), str(obj)] \
            + (["-shared"] if dll else []) \
            + ["-Wl,--entry=" + symbol, "-Wl,--subsystem=windows"] \
            + ["-lkernel32"] + (["-ladvapi32"] if kind == "svc" else [])
    r = subprocess.run(cmd, cwd=str(HERE), capture_output=True, text=True, errors="replace")
    if r.returncode != 0 or not out.exists():
        # under zig the link is the convenience: the compile is what the pre-check is for
        return "link failed (%s)%s:\n%s%s" % (toolchain, "" if toolchain == "msvc" else " (said, not red: zig)",
                                             r.stdout[-3000:], r.stderr[-3000:])
    # what the tools said on the way and did not fail on, once per message
    # (the path in front of a compiler message taken off)
    said = []
    for text in (cstdout, r.stdout, r.stderr):
        for line in text.splitlines():
            if "warning " in line:
                note = re.sub(r"^.*?(shell\.c\(|LINK : |shell\.def : )", r"\1", line.strip())
                if note not in said:
                    said.append(note)
    WARNINGS[out.stem] = said
    set_checksum(out)
    return None


def checksum_at(data):
    """where the optional header's CheckSum is"""
    return struct.unpack_from("<I", data, 0x3C)[0] + 24 + 64


def checksum(data):
    """the PE checksum over the whole of what is given: its 16-bit words with
    the CheckSum field left out, folded, and the length added. Given the image
    as linked - nothing stands behind it yet - it is the image's own number,
    what a linker's /RELEASE writes. (Measured on this workstation,
    2026-12-09: the headers of notepad.exe and rundll32.exe, and of the
    signed kernel32.dll, ntdll.dll and advapi32.dll over their whole files,
    certificates included; over the image alone the signed ones differ, so
    this is a file's checksum, not an image's.)"""
    at = checksum_at(data)
    end = len(data)
    total = 0
    for i in range(0, end, 2):
        if at <= i < at + 4:               # the field itself: four zero bytes to this sum
            continue
        total += data[i] | (data[i + 1] << 8 if i + 1 < end else 0)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + end) & 0xFFFFFFFF


def set_checksum(path):
    """-> what the linker left in the CheckSum field. The field is the linked
    image's own checksum afterwards, for both toolchains: the team server
    does not run its fixChecksum over a file of ours - that sums the whole
    file, the payload and the record behind the image included, and the
    image would differ from the shipped one by what the payload made of four
    bytes"""
    data = bytearray(path.read_bytes())
    at = checksum_at(data)
    left = struct.unpack_from("<I", data, at)[0]
    struct.pack_into("<I", data, at, 0)
    struct.pack_into("<I", data, at, checksum(data))
    path.write_bytes(bytes(data))
    return left


def build_host(toolchain, zig, arch, where):
    """the self-test's loader of the DLL (host.c): shlhost.exe in `where`, or why not"""
    out = where / "shlhost.exe"
    if out.exists():
        out.unlink()
    if toolchain == "msvc":
        cmd = ["cl", "/nologo", "/W3", "/O1", "/MT", "/Fo" + str(where / "_work" / "shlhost.obj"), "/Fe:" + str(out),
               str(HERE / "host.c")]
    else:
        cmd = [str(zig), "cc", "-target", TARGET[arch], "-O1", "-o", str(out), str(HERE / "host.c")]
    r = subprocess.run(cmd, cwd=str(HERE), capture_output=True, text=True, errors="replace")
    if r.returncode != 0 or not out.exists():
        return None, "the self-test's host was not built:\n%s%s" % (r.stdout[-3000:], r.stderr[-3000:])
    return out, None


def cstr(data, at):
    end = data.index(b"\0", at)
    return data[at:end].decode("latin-1")


def pe_info(data):
    """what the PE says about itself: machine, flags, subsystem, sections,
    imports, exports, the code section's bytes"""
    if data[:2] != b"MZ":
        raise ValueError("no DOS header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    machine, nsec, _ts, _symp, _nsym, optsz, chars = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError("optional header magic %#x" % magic)
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    wide = magic == 0x20B
    count = struct.unpack_from("<I", data, opt + (108 if wide else 92))[0]
    dd = opt + (112 if wide else 96)
    dirs = [struct.unpack_from("<II", data, dd + 8 * i) for i in range(min(count, 16))]
    sections = []
    so = opt + optsz
    for i in range(nsec):
        name = data[so + 40 * i:so + 40 * i + 8].rstrip(b"\0").decode("latin-1")
        vsize, va, rsize, raw = struct.unpack_from("<IIII", data, so + 40 * i + 8)
        sections.append((name, va, vsize, raw, rsize))

    def off(rva):
        for _n, va, vsize, raw, rsize in sections:
            if va <= rva < va + max(vsize, rsize):
                return raw + rva - va
        raise ValueError("rva %#x is in no section" % rva)

    imports = []
    if len(dirs) > 1 and dirs[1][0]:
        at = off(dirs[1][0])
        while True:
            ilt, _ts, _fwd, name, iat = struct.unpack_from("<IIIII", data, at)
            if not (ilt or name or iat):
                break
            imports.append(cstr(data, off(name)).lower())
            at += 20
    exports = []
    if dirs and dirs[0][0]:
        base = off(dirs[0][0])
        _nfun, nnames = struct.unpack_from("<II", data, base + 20)
        names = off(struct.unpack_from("<I", data, base + 32)[0])
        exports = [cstr(data, off(struct.unpack_from("<I", data, names + 4 * i)[0])) for i in range(nnames)]
    text = [s for s in sections if s[0] == ".text"]
    code = data[text[0][3]:text[0][3] + text[0][4]] if text else b""
    return dict(machine=machine, dll=bool(chars & 0x2000), subsystem=subsystem, sections=sections, imports=imports,
                exports=exports, code=code, delay=dirs[13][0] if len(dirs) > 13 else 0)


def check(arch, kind, data, info, max_size, strict):
    """-> (problems, notes): what makes the build red, and what is only said"""
    problems, notes = [], []
    if info["machine"] != MACHINE[arch]:
        problems.append("machine %#x, not %s's %#x" % (info["machine"], arch, MACHINE[arch]))
    if info["subsystem"] != 2:
        problems.append("subsystem %d: not a windowless program" % info["subsystem"])
    if info["dll"] != (kind == "dll"):
        problems.append("is %sa DLL and should%s be" % ("" if info["dll"] else "not ", "" if info["dll"] else " not"))
    if sorted(set(info["imports"])) != sorted(IMPORTS[kind]):
        text = "imports from %s (wanted %s)" % (", ".join(info["imports"]) or "nowhere", ", ".join(IMPORTS[kind]))
        (problems if strict else notes).append(text)
    if info["delay"]:
        problems.append("has delay imports")
    if kind == "dll" and sorted(info["exports"]) != sorted(EXPORTS):
        text = "exports %s (wanted %s)" % (", ".join(info["exports"]) or "nothing", ", ".join(sorted(EXPORTS)))
        (problems if strict else notes).append(text)
    if kind != "dll" and info["exports"]:
        text = "exports %s" % ", ".join(info["exports"])
        (problems if strict else notes).append(text)
    if len(data) > max_size:
        text = "%d bytes, more than %d" % (len(data), max_size)
        (problems if strict else notes).append(text)
    for m in MSF:
        if m in data:
            problems.append("carries a Metasploit prologue (%s)" % m.hex(" "))
    if b"A" * 1024 in data:
        problems.append("carries the official templates' 1024 A's")
    if struct.unpack_from("<I", data, checksum_at(data))[0] != checksum(data):
        problems.append("the CheckSum field is not the image's own")
    return problems, notes


def shingles(b, n=4):
    return set(b[i:i + n] for i in range(len(b) - n + 1))


def dice(a, b):
    sa, sb = shingles(a), shingles(b)
    return 2.0 * len(sa & sb) / (len(sa) + len(sb)) if sa and sb else 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", required=True, choices=["x64", "x86"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--toolchain", default="msvc", choices=["msvc", "zig"])
    ap.add_argument("--kinds", nargs="*", default=list(KINDS.values()))
    ap.add_argument("--seeds", nargs="*", type=int, default=SEEDS)
    ap.add_argument("--max-size", type=int, default=MAX_SIZE)
    ap.add_argument("--max-sim", type=float, default=MAX_SIM)
    ap.add_argument("--zig", default=str(ZIG_DEFAULT))
    a = ap.parse_args()
    # absolute: the compiler runs with shells/ as its working directory, and
    # its include and output paths are handed over as they are written here
    here = Path(a.out).resolve()
    work = here / "_work"
    work.mkdir(parents=True, exist_ok=True)
    strict = a.toolchain == "msvc"

    shells, bad, report = {}, 0, []
    for kind in KINDS.values():
        if kind not in a.kinds:
            continue
        made = {}
        for seed in a.seeds:
            name = "%s.%s.s%d" % (kind, a.arch, seed)
            outs = []
            for attempt in (1, 2):
                w = work / (name if attempt == 1 else name + ".again")
                if w.exists():
                    shutil.rmtree(str(w))
                w.mkdir(parents=True)
                built = w / (name + (".dll" if kind == "dll" else ".exe"))
                err = build_one(a.toolchain, a.zig, a.arch, kind, seed, w, built)
                if err:
                    report.append("%s: %s" % (name, err))
                    if not err.startswith("link failed (zig)"):
                        bad += 1
                    break
                outs.append((built.read_bytes(), built, w))
            if len(outs) != 2:
                continue
            data, built, w = outs[0]
            if outs[0][0] != outs[1][0] and strict:
                report.append("%s: two builds differ (%d and %d bytes) - the build is not reproducible"
                              % (name, len(outs[0][0]), len(outs[1][0])))
                bad += 1
                continue
            if outs[0][0] != outs[1][0]:
                report.append("%s: two builds differ under zig (said, not red: it is not what ships)" % name)
            shutil.rmtree(str(outs[1][2]))
            try:
                info = pe_info(data)
            except (ValueError, struct.error) as ex:
                report.append("%s: the PE does not parse: %s" % (name, ex))
                bad += 1
                continue
            problems, notes = check(a.arch, kind, data, info, a.max_size, strict)
            notes.extend(w for w in WARNINGS.get(name, []) if w not in notes)
            if problems:
                report.append("%s: cannot ship:\n   %s" % (name, "\n   ".join(problems)))
                bad += 1
                continue
            made[seed] = info["code"]
            shells[name] = dict(data=data, kind=kind, seed=seed, sha=hashlib.sha256(data).hexdigest())
            parts = " + ".join("%s %d" % (s[0], s[4]) for s in info["sections"])
            report.append("%-13s %5d bytes (code %d: %s; from %s)%s"
                          % (name, len(data), len(info["code"]), parts, ", ".join(i[:-4] for i in info["imports"]),
                             ("   note: " + "; ".join(notes)) if notes else ""))
        # how much two seeds of one kind have in common
        worst = 0.0
        seeds = sorted(made)
        for i, s1 in enumerate(seeds):
            for s2 in seeds[i + 1:]:
                d = dice(made[s1], made[s2])
                worst = max(worst, d)
                report.append("   %s: seed %d against seed %d alike %.2f" % (kind, s1, s2, d))
        if len(seeds) >= 2 and worst > a.max_sim:
            report.append("%s.%s: two seeds are alike %.2f, more than %.2f%s"
                          % (kind, a.arch, worst, a.max_sim, "" if strict else " (said, not red: zig)"))
            if strict:
                bad += 1

    if bad:
        print("\n".join(report))
        print("\nFAIL - %d problem(s); nothing written to %s" % (bad, here))
        return 1
    # file, kind, arch, seed, the variant's magic, its codec, how it reads the file, how the payload
    # starts, the APIs it goes by, the file's length, its sha256
    lines = ["# file\tkind\tarch\tseed\tmagic\tcodec\treads\tstarts\tapis\tbytes\tsha256\t(shells/build.py, %s)" % a.toolchain]
    for name in sorted(shells):
        s = shells[name]
        seed = s["seed"]
        (here / (name + ".bin")).write_bytes(s["data"])
        lines.append("%s.bin\t%s\t%s\t%d\t%08x\t%s\t%s\t%s\t%s\t%d\t%s"
                     % (name, s["kind"], a.arch, seed, magic_of(s["kind"], a.arch, seed), format.CODECS[seed & 3],
                        "map" if seed > 1 else "read", "thread" if s["kind"] == "dll" or seed in (1, 2) else "call",
                        "W" if seed & 1 else "A", len(s["data"]), s["sha"]))
    (here / "manifest.txt").write_text("\n".join(lines) + "\n", newline="\n", encoding="utf-8")
    print("\n".join(report))
    host, err = build_host(a.toolchain, a.zig, a.arch, here)
    if err:
        print(err)
        return 1
    print("\nOK - %d shells written to %s (%s), and shlhost.exe (%d bytes: the self-test's loader of the DLL, not shipped):"
          % (len(shells), here, a.toolchain, host.stat().st_size))
    for name in sorted(shells):
        print("   %-16s %5d bytes" % (name + ".bin", len(shells[name]["data"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
