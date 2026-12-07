# -*- coding: utf-8 -*-
"""selftest.py - run the stagers for real, against a server of our own.

What a stager does between the launcher and the stage is all this checks:
find the configuration behind it, resolve the APIs, fetch, decode, and call
the first byte of what it decoded. No team server, no beacon: a mock on
127.0.0.1 answers, and the stage it serves is a few dozen bytes of machine
code of our own that add up their own words and return - so the thread the
stager runs on ends with a number that says every byte of the stage came
through the fetch and the decode as it was sent (stg_go passes the low byte
of what the stage returned along in its exit code).

  http   plain (a 40 / 32-byte stage), preamble (23 bytes in front of it,
         skip 23), large (600 KB: more chunks than one commit), raw (the
         stage as it is, mode raw), noconfig (the blob alone), short (less
         came than the skip asks for), badstage (a length the bytes do not
         carry), string of 511 (the buffers' whole 512 bytes, read whole),
         string of 600, string of 512, number of 3 bytes, record past the
         body (the last four: no configuration) - and the request the mock
         saw: the URI, the user agent, the other header
  https  plain, preamble, large, against the self-signed certificate in
         testdata/, which the stager has to accept
  pipe, bind, dns come with those stagers (raw-first 4b)

Each blob = the file as built (the prologue, the code, zeros to a multiple
of four) + the configuration block (stagers/config.py), written into a
notepad of the stager's bitness, made PAGE_EXECUTE_READ, and started with
CreateRemoteThread at byte 0: read-only executable memory is the strictest
a launcher gives a stager (the Windows Executable stubs do), so it is what
every blob is proven on. The notepads are this script's own: it holds their
handles and ends them itself.

usage: selftest.py --arch x64|x86 --dir DIR [--seeds 0 ..] [--protos http https]
                   [--quick] [--disasm]
exit 0 = every case came out as expected, 1 = one did not.
"""
import argparse
import ctypes
import http.server
import random
import ssl
import struct
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import config  # noqa: E402
import hashes  # noqa: E402

HOST = {"x64": r"C:\Windows\System32\notepad.exe", "x86": r"C:\Windows\SysWOW64\notepad.exe"}
# the test stage: call $+5 / pop reg gives it its own address; it adds up
# its own words and returns the sum. x86: 30 bytes (padded to 36, 9 dwords),
# the dword count right behind `mov ecx,` at offset 12; x64: 36 bytes
# (padded to 40, 5 qwords), the qword count at offset 14. It comes back, so
# it keeps to the contract a returning callee has: only the volatile
# registers are touched (the pointer rides in edx / r8) - a first version
# used esi / rsi, which the stager still held its own state in.
STAGE = {
    "x86": bytes.fromhex("e800000000" "58" "83c0fb" "89c2" "b908000000" "31c0" "0302" "83c204" "ffc9" "75f7" "9090" "c3") + b"\x90" * 6,
    "x64": bytes.fromhex("e800000000" "58" "4883c0fb" "4989c0" "b905000000" "4831d2" "490310" "4983c008" "ffc9" "75f5" "4889d0" "c3") + b"\x90" * 4,
}
COUNT_AT = {"x86": 12, "x64": 14}
E_RETURN = 0xE051
URI = "/stager-selftest"
UA = "stager-selftest/1.0"
HDR = "X-Stager: selftest\r\n"
BASE_FLAGS = 0x80000000 | 0x04000000 | 0x00400000 | 0x00080000 | 0x00000200   # RELOAD NO_CACHE_WRITE KEEP_CONNECTION NO_COOKIES NO_UI
SSL_FLAGS = 0x00800000 | 0x00001000 | 0x00002000                                 # SECURE IGNORE_CERT_CN_INVALID IGNORE_CERT_DATE_INVALID

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAllocEx.restype = ctypes.c_void_p
k32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.VirtualProtectEx.restype = wintypes.BOOL
k32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.CreateRemoteThread.restype = wintypes.HANDLE
k32.CreateRemoteThread.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
                                   wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
k32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


def make_stage(arch, filler=0):
    """the test stage with `filler` more bytes behind it (every byte of
    them in the sum); the count the loop uses is patched in"""
    b = bytearray(STAGE[arch])
    step = 4 if arch == "x86" else 8
    n = (-len(b) + filler) % step
    b += bytes((i * 131 + 17) & 0xFF for i in range(filler + n))
    struct.pack_into("<I", b, COUNT_AT[arch], len(b) // step)
    return bytes(b)


def stage_sum(arch, stage):
    fmt, step = ("<I", 4) if arch == "x86" else ("<Q", 8)
    return sum(struct.unpack_from(fmt, stage, i)[0] for i in range(0, len(stage), step)) & 0xFFFFFFFF


PAGE_EXECUTE_READ = 0x20


def run(arch, blob, timeout=40, protect=PAGE_EXECUTE_READ):
    """blob into a notepad of the stager's bitness, CreateRemoteThread at
    byte 0; what the thread ended with (None: it did not end in time).
    The memory is made `protect` before the thread starts, and that is
    PAGE_EXECUTE_READ by default: the strictest a launcher goes to. The
    Windows Executable stubs run the payload that way, and a stager that
    wrote into its own blob (the configuration was decoded in place until
    2026-12-07) worked from every RWX launcher and died there."""
    p = subprocess.Popen([HOST[arch]])
    try:
        time.sleep(0.4)
        h = p._handle
        mem = k32.VirtualAllocEx(h, None, len(blob), 0x3000, 0x40)
        if not mem or not k32.WriteProcessMemory(h, mem, blob, len(blob), None):
            raise OSError("VirtualAllocEx/WriteProcessMemory failed: %d" % ctypes.get_last_error())
        old = wintypes.DWORD()
        if protect != 0x40 and not k32.VirtualProtectEx(h, mem, len(blob), protect, ctypes.byref(old)):
            raise OSError("VirtualProtectEx failed: %d" % ctypes.get_last_error())
        tid = wintypes.DWORD()
        ht = k32.CreateRemoteThread(h, None, 0, mem, None, 0, ctypes.byref(tid))
        if not ht:
            raise OSError("CreateRemoteThread failed: %d" % ctypes.get_last_error())
        code = wintypes.DWORD()
        wait = k32.WaitForSingleObject(ht, timeout * 1000)
        if wait == 0:
            k32.GetExitCodeThread(ht, ctypes.byref(code))
        k32.CloseHandle(ht)
        return code.value if wait == 0 else None
    finally:
        k32.TerminateProcess(p._handle, 1)
        p.wait()


class Mock(http.server.BaseHTTPRequestHandler):
    body = b""
    seen = []

    def do_GET(self):
        Mock.seen.append((self.path, dict((k.lower(), v) for k, v in self.headers.items())))
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(Mock.body)))
        self.end_headers()
        self.wfile.write(Mock.body)

    def log_message(self, *a):
        pass


def server(secure):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    if secure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(HERE / "testdata" / "selfsign.pem"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def rnd(n, seed):
    return bytes(random.Random(seed).getrandbits(8) for _ in range(n))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", required=True, choices=["x64", "x86"])
    ap.add_argument("--dir", required=True)
    ap.add_argument("--seeds", nargs="*", type=int, default=None)
    ap.add_argument("--protos", nargs="*", default=None)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--disasm", action="store_true", help="only print the test stage disassembled (needs capstone)")
    a = ap.parse_args()

    if a.disasm:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if a.arch == "x64" else capstone.CS_MODE_32)
        st = make_stage(a.arch, 16)
        print(st.hex(" "))
        for ins in md.disasm(st[:32 if a.arch == "x86" else 36], 0):
            print("%04x  %-20s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        print("sum %#x -> %#x" % (stage_sum(a.arch, st), E_RETURN + (stage_sum(a.arch, st) & 0xFF)))
        return 0

    d = Path(a.dir)
    manifest = {}
    for line in (d / "manifest.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        f, proto, arch, seed, m0, m1, code, sha = line.split("\t")
        if arch == a.arch:
            manifest[(proto, int(seed))] = f
    protos = a.protos or sorted(set(p for p, _s in manifest))
    seeds = a.seeds if a.seeds is not None else sorted(set(s for _p, s in manifest))

    results = []

    def case(label, blob, want, check=None):
        got = run(a.arch, blob)
        ok = got == want and (check is None or check())
        note = "" if ok else ("   (wanted %#x)" % want if check is None or got != want else "   (the request was not what the stager was told)")
        if got is not None and got >= 0xC0000000:
            note += "   crash"
        results.append(ok)
        print("   %-24s %s  thread ended with %#x%s" % (label, "ok    " if ok else "FAILED", got if got is not None else -1, note), flush=True)
        Mock.seen = []

    small = make_stage(a.arch)
    for proto in protos:
        for seed in seeds:
            f = manifest.get((proto, seed))
            if f is None:
                continue
            code = (d / f).read_bytes()
            p = hashes.params(seed)
            secure = proto == "https"
            srv = server(secure)
            flags = BASE_FLAGS | (SSL_FLAGS if secure else 0)
            n = 0

            def conf(skip, mode, key=None, **over):
                nonlocal n
                n += 1
                fields = {"port": srv.server_address[1], "skip": skip, "flags": flags, "mode": mode, "host": "127.0.0.1",
                          "uri": URI, "ua": UA, "headers": HDR}
                fields.update(over)
                return config.block(p.magic0, p.magic1, fields, key=0x5A170000 + seed * 64 + n)

            def request_ok():
                if not Mock.seen:
                    return False
                path, h = Mock.seen[-1]
                return path == URI and h.get("user-agent") == UA and h.get("x-stager") == "selftest"

            print("%s.%s.s%d (%d bytes of code)" % (proto, a.arch, seed, len(code)), flush=True)
            want = E_RETURN + (stage_sum(a.arch, small) & 0xFF)
            Mock.body = config.xor_encode(small, 0x10203040)
            case("plain", code + conf(0, config.MODE_DECODE), want, request_ok)
            pre = rnd(23, seed * 7 + 1)
            Mock.body = pre + config.xor_encode(small, 0x50607080)
            case("preamble (skip 23)", code + conf(len(pre), config.MODE_DECODE), want, request_ok)
            if not a.quick or seed == seeds[0]:
                big = make_stage(a.arch, 600_000)
                Mock.body = config.xor_encode(big, 0xCAFEBABE)
                case("large (600 KB)", code + conf(0, config.MODE_DECODE),
                     E_RETURN + (stage_sum(a.arch, big) & 0xFF), request_ok)
            if not secure:
                Mock.body = small
                case("raw (mode raw)", code + conf(0, config.MODE_RAW), want, request_ok)
                Mock.body = rnd(10, seed * 7 + 2)
                case("noconfig", code, 0xE001, None)
                case("short", code + conf(64, config.MODE_DECODE), 0xE040, None)
                Mock.body = struct.pack("<II", 0x11223344, 0x11223344 ^ 0x1000) + rnd(8, seed * 7 + 3)
                case("badstage", code + conf(0, config.MODE_DECODE), 0xE041, None)
                # what a head may not be: a string past the stager's buffers
                # (STG_L_STR, 512 a NUL included), a number of a length there
                # is none of, a record that says more than the body holds. None
                # of them is a configuration (0xE001) - the team server refuses
                # the first before it is ever sent (config.record's LIMITS)
                def raw_block(body, key=0x5A170009):
                    return struct.pack("<IIHHI", p.magic0, p.magic1, len(body), config.VERSION, key) \
                        + bytes(b ^ ((key >> ((i & 3) << 3)) & 0xFF) for i, b in enumerate(body))

                head = config.record(config.TAGS["port"], 1)
                case("string of 600", code + raw_block(head + bytes((config.TAGS["host"], 0)) + struct.pack("<H", 600) + b"x" * 599 + b"\0"), 0xE001, None)
                # the bound itself: the longest string there is room for is the buffer's whole 512 bytes (511
                # characters and the NUL), and it is read whole; one byte more is none
                full = "u" * 511
                Mock.body = config.xor_encode(small, 0x10203040)
                case("string of 511", code + conf(0, config.MODE_DECODE, ua=full), want,
                     lambda: bool(Mock.seen) and Mock.seen[-1][1].get("user-agent") == full)
                case("string of 512", code + raw_block(head + bytes((config.TAGS["host"], 0)) + struct.pack("<H", 513) + b"x" * 512 + b"\0"), 0xE001, None)
                case("number of 3 bytes", code + raw_block(head + bytes((config.TAGS["flags"], 0)) + struct.pack("<H", 3) + b"\x01\x02\x03"), 0xE001, None)
                good = conf(0, config.MODE_DECODE)
                case("record past the body", code + good[:8] + struct.pack("<H", len(good) - 16 - 5) + good[10:], 0xE001, None)
            srv.shutdown()
            srv.server_close()

    good = sum(results)
    print("\n%s: %d of %d cases as expected" % ("OK" if good == len(results) else "FAILED", good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
