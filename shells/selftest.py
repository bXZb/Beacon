# -*- coding: utf-8 -*-
"""selftest.py - run the shells for real.

What a shell does is all this checks: open its own file, read the record,
take the payload out, decode it, make it executable, call its first byte, and
end with what it returned. The payload is the stagers' self-test stage (a few
dozen bytes of machine code that add up their own words and return the sum),
composed behind the shell the way the team server composes a file (format.py)
- so the process's exit code says every byte of the payload came through the
codec.

  exe, svc   each seed: the stage of 40 bytes, of 4 KB and of 300 KB, run as
             the program it is (the service exe run by hand is the exe)
  dll        each seed through shlhost.exe (host.c: LoadLibrary, the entry
             called, the process ended with what it returned) with StartW, and
             once each with DllRegisterServer, DllUnregisterServer and
             DllGetClassObject - each with the prototype its caller gives it.
             rundll32.exe is what an operator runs the DLL with, but it ends
             with 0 whatever the entry returned (Windows 10 19044, measured
             2026-12-08), so it cannot say here what came back
  changed    the same stage with one byte different: the exit code is the
             other sum - it is the payload's number, not something fixed
  behind    the file with bytes behind its record, which is what a code
             signature is (the team server's signer and signtool put theirs at
             the end of the file): jsign's 7,296 bytes, 40 KB of anything, and
             a decoy that is not this shell's record - the record is looked
             for from the end backwards, so each still gives the stage's sum
  the negative ones (exe seed 0, svc seed 1, dll seed 1), each ending with
             the shell's own code and not with a sum: another magic (0xE011),
             another kind (0xE011), a length the file does not carry (0xE012),
             the payload cut short (0xE012), a byte changed behind the record
             (0xE016), no record behind the image (0xE011: an image alone is
             looked through and has none), a decoy behind the record that is
             this shell's kind of record and holds nothing (0xE012: the first
             of its kind from the end is the one taken), 70 KB behind the
             record (0xE011: 64 KB are looked)

The service exe started by the service manager is not run here: that needs a
service installed, and is a case of the lab workstation's live test.

usage: selftest.py --arch x64|x86 --dir DIR [--host shlhost.exe] [--kinds exe svc dll] [--seeds 0 ..]
       (shlhost.exe is looked for in DIR; --host names it elsewhere - a build of
        another toolchain's does, it only loads and calls)
exit 0 = every case came out as expected, 1 = one did not.
"""
import argparse
import importlib.util
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import format  # noqa: E402

RUNDLL = {"x64": r"C:\Windows\System32\rundll32.exe", "x86": r"C:\Windows\SysWOW64\rundll32.exe"}   # what the live test runs the DLL with
# how the stagers' self-test stage is made (stagers/selftest.py: make_stage, stage_sum)
_spec = importlib.util.spec_from_file_location("stager_selftest", str(HERE.parent / "stagers" / "selftest.py"))
st = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(st)


def manifest(dirpath):
    """-> [(file, kind, seed, magic)] of the shells a build left in `dirpath`"""
    out = []
    for line in (dirpath / "manifest.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        out.append((parts[0], parts[1], int(parts[3]), int(parts[4], 16)))
    return out


def file_of(shell, stage, kind, seed, magic, rnd, fix=None):
    """the file as the team server writes it; `fix(record dict)` changes the record"""
    pad1 = bytes(rnd.randrange(256) for _ in range(rnd.randrange(format.PAD)))
    pad2 = bytes(rnd.randrange(256) for _ in range(rnd.randrange(format.PAD)))
    data = bytearray(format.compose(shell, stage, kind, seed, rnd.randrange(1 << 32), magic, pad1, pad2))
    if fix:
        record = list(format.RECORD.unpack_from(data, len(data) - format.RECORD.size))
        record = fix(record)
        format.RECORD.pack_into(data, len(data) - format.RECORD.size, *record)
    return bytes(data)


def put(path, data):
    """write the next file over the one a shell has just run from: the image
    can still be held for a moment after its process is gone (seen once on
    the workstation, 2026-12-09: PermissionError on the 36th case)"""
    for attempt in range(40):
        try:
            if path.exists():
                path.unlink()
            path.write_bytes(data)
            return True
        except PermissionError:
            time.sleep(0.5)
    return False


def run(arch, kind, data, where, host=None, entry=None, timeout=60):
    """-> (exit code or None, why it is None)"""
    path = where / ("shell" + (".dll" if kind == "dll" else ".exe"))
    if not put(path, data):
        return None, "the file could not be written in 20 s"
    cmd = [str(host), str(path), entry or "StartW"] if kind == "dll" else [str(path)]
    try:
        r = subprocess.run(cmd, cwd=str(where), timeout=timeout)
        return r.returncode, ""
    except subprocess.TimeoutExpired:
        return None, "did not end in %d s" % timeout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", required=True, choices=["x64", "x86"])
    ap.add_argument("--dir", required=True)
    ap.add_argument("--kinds", nargs="*", default=["exe", "svc", "dll"])
    ap.add_argument("--seeds", nargs="*", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--host", default="", help="shlhost.exe of this architecture, when it is not in DIR")
    a = ap.parse_args()
    dirpath = Path(a.dir).resolve()
    host = Path(a.host) if a.host else dirpath / "shlhost.exe"
    rnd = random.Random(20261208)
    where = Path(tempfile.mkdtemp(prefix="shl_selftest_"))
    good = bad = 0
    try:
        rows = [(f, kind, seed, magic) for f, kind, seed, magic in manifest(dirpath) if kind in a.kinds and seed in a.seeds]
        if any(kind == "dll" for _f, kind, _s, _m in rows) and not host.exists():
            print("the DLL is called through shlhost.exe: none at %s (build.py makes one; --host names another)" % host)
            return 1
        for name, kind, seed, magic in rows:
            shell = (dirpath / name).read_bytes()
            if not shell:
                continue
            for filler in (0, 4000, 300000):
                stage = st.make_stage(a.arch, filler)
                want = st.stage_sum(a.arch, stage)
                data = file_of(shell, stage, kind, seed, magic, rnd)
                code, why = run(a.arch, kind, data, where, host)
                ok = code == want
                good += ok
                bad += not ok
                print("%-4s %s: stage of %5d in %6d bytes -> %s (wanted %d)%s" % (
                    "ok" if ok else "FAIL", name, len(stage), len(data), "0x%08X" % code if code is not None else "nothing",
                    want, (" - " + why) if why else ""))
            # a payload that is not the one the sum was made of: the number changes with it
            # (the first byte of the last word: one the stage adds up, not one it runs; the
            # last byte of a word would not show - the sum is cut to 32 bits)
            step = 8 if a.arch == "x64" else 4
            stage = st.make_stage(a.arch, 60)
            changed = stage[:-step] + bytes([stage[-step] ^ 0x5A]) + stage[-step + 1:]
            other = st.stage_sum(a.arch, changed)
            code, why = run(a.arch, kind, file_of(shell, changed, kind, seed, magic, rnd), where, host)
            ok = code == other and other != st.stage_sum(a.arch, stage)
            good += ok
            bad += not ok
            print("%-4s %s: a stage with one byte different -> %s (the other sum, %d)%s" % (
                "ok" if ok else "FAIL", name, "0x%08X" % code if code is not None else "nothing", other,
                (" - " + why) if why else ""))
            if kind == "dll":
                # each with the prototype its caller gives it (host.c): on x86 the callee
                # removes its own arguments, and one entry's are not another's
                for entry in ("DllRegisterServer", "DllUnregisterServer", "DllGetClassObject"):
                    stage = st.make_stage(a.arch, 0)
                    want = st.stage_sum(a.arch, stage)
                    code, why = run(a.arch, kind, file_of(shell, stage, kind, seed, magic, rnd), where, host, entry)
                    ok = code == want
                    good += ok
                    bad += not ok
                    print("%-4s %s: %s -> %s (wanted %d)%s" % ("ok" if ok else "FAIL", name, entry,
                                                               "0x%08X" % code if code is not None else "nothing", want,
                                                               (" - " + why) if why else ""))
            # what is put behind the record afterwards is a code signature (the team server's signer
            # and signtool append theirs at the end of the file): the record is looked for from the
            # end backwards, so the file still runs - with jsign's size behind it (7,296 bytes with
            # one certificate, measured 2026-12-09), with a decoy that is not this shell's record
            # passed over, and up to 40 KB of anything
            stage = st.make_stage(a.arch, 0)
            want = st.stage_sum(a.arch, stage)
            not_ours = format.RECORD.pack(magic ^ 1, format.VERSION, format.KINDS[kind], 16, 0, 0, 0)
            for what, behind in (("7,296 bytes behind the record (a signature)", bytes(rnd.randrange(256) for _ in range(7296))),
                                 ("a record of another variant's behind it, passed over", not_ours + bytes(rnd.randrange(256) for _ in range(100))),
                                 ("40 KB behind the record", bytes(rnd.randrange(256) for _ in range(40000)))):
                code, why = run(a.arch, kind, file_of(shell, stage, kind, seed, magic, rnd) + behind, where, host)
                ok = code == want
                good += ok
                bad += not ok
                print("%-4s %s: %s -> %s (wanted %d)%s" % ("ok" if ok else "FAIL", name, what,
                                                           "0x%08X" % code if code is not None else "nothing", want,
                                                           (" - " + why) if why else ""))

        # the negative ones: what the shell ends with when there is no payload to run
        stage = st.make_stage(a.arch, 0)
        negatives = [
            ("another magic", 0xE011, lambda r: [r[0] ^ 0xFFFFFFFF] + r[1:]),
            ("another kind", 0xE011, lambda r: r[:2] + [r[2] % 3 + 1] + r[3:]),
            ("a length the file does not carry", 0xE012, lambda r: r[:3] + [r[3] + 1000] + r[4:]),
            ("no record behind the image", 0xE011, "bare"),
            ("the image alone", 0xE011, "image"),
            ("the payload cut short", 0xE012, "cut"),
            ("a byte changed behind the record", 0xE016, "changed"),
        ]
        for kind, seed in (("exe", 0), ("svc", 1), ("dll", 1)):
            if kind not in a.kinds or seed not in a.seeds:
                continue
            row = [r for r in rows if r[1] == kind and r[2] == seed]
            if not row:
                continue
            name, _k, _s, magic = row[0]
            shell = (dirpath / name).read_bytes()
            # the first record of this shell's from the end is the one it takes: a decoy with its
            # magic, version and kind is not passed over, and what it says of the payload is refused
            decoy = format.RECORD.pack(magic, format.VERSION, format.KINDS[kind], 0, 0, 0, 0)
            too_far = bytes(rnd.randrange(256) for _ in range(70000))
            own = negatives + [
                ("a record of this kind's behind it that holds nothing", 0xE012, decoy),
                ("70 KB behind the record (past the 64 KB looked)", 0xE011, too_far),
            ]
            for what, want, how in own:
                if how == "bare":
                    data = shell + bytes(10)
                elif how == "image":
                    data = shell
                elif how == "cut":
                    # the pad behind the payload and five bytes of the payload's own taken off:
                    # the record then says more than the file carries behind its offset
                    data = file_of(shell, stage, kind, seed, magic, rnd)
                    offset = format.RECORD.unpack_from(data, len(data) - format.RECORD.size)[5]
                    end = offset + len(stage)
                    data = data[:end - 5] + data[len(data) - format.RECORD.size:]
                elif how == "changed":
                    # one byte of the encoded payload flipped: it does not add up to the record any more
                    data = bytearray(file_of(shell, stage, kind, seed, magic, rnd))
                    offset = format.RECORD.unpack_from(data, len(data) - format.RECORD.size)[5]
                    data[offset] ^= 0x40
                    data = bytes(data)
                elif isinstance(how, bytes):
                    # the file as it should be, with this behind its record
                    data = file_of(shell, stage, kind, seed, magic, rnd) + how
                else:
                    data = file_of(shell, stage, kind, seed, magic, rnd, how)
                code, why = run(a.arch, kind, data, where, host)
                ok = code == want
                good += ok
                bad += not ok
                print("%-4s %s, %s -> %s (wanted 0x%08X)%s" % ("ok" if ok else "FAIL", name, what,
                                                             "0x%08X" % code if code is not None else "nothing", want,
                                                             (" - " + why) if why else ""))
    finally:
        for _ in range(20):
            try:
                shutil.rmtree(str(where))
                break
            except OSError:
                time.sleep(0.5)
    print("\n%s - %d cases as expected, %d not (%s)" % ("OK" if not bad else "FAIL", good, bad, a.arch))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
