# stagers

Our own stagers for `windows/beacon_http` and `windows/beacon_https` (x86
and x64), built here and run through `stagers/SelfTest` on the CI runner.
They replace the four official ones - Metasploit `block_api` shellcode with
the host, the URI and the headers patched into fixed offsets as plain text.

## What a stager is here

A blob is a plain piece of position-independent code with a configuration
head appended by the team server:

```
prologue (15 bytes x64, 8 bytes x86) | code (<= 2048 bytes) | pad to 4 | configuration block
```

The launcher calls byte 0 the way a thread is called (`CreateThread`,
`CreateRemoteThread`, a delegate). The prologue calls `stg_entry`; when
`stg_entry` returns a number instead of fetching a stage, the prologue
returns to the launcher as a thread's entry would.

`stager.h` has the contract with the stage (one allocation, a call to its
first byte, nothing passed in), the configuration block's layout, the
record tags, the exit codes and the per-seed macros.

## Files

| file | what |
|---|---|
| `stager.h` | contract, layouts, record tags, exit codes |
| `core.c` | the entry, the configuration, the API lookup, the stage buffer, the hand-over; includes the protocol file at the end |
| `http.c` | the HTTP and HTTPS stagers (`STG_PROTO_HTTP` / `STG_PROTO_HTTPS`, the latter with `STG_SSL`) |
| `hashes.py` | per-seed constants and shapes; writes `hashes.h`; `hashes.py <seed>` prints them |
| `config.py` | the configuration block and the stage's wire encoding, and the vectors Java is checked against |
| `coff.py` | reads the COFF object and takes the code out the way the team server does (`pe/OBJExecutableSimple`) |
| `build.py` | compiles per protocol, architecture and seed, checks, writes the blobs and `manifest.txt` |
| `selftest.py` | runs every blob for real against a mock on 127.0.0.1 |
| `testdata/` | the self-signed certificate the HTTPS cases are served with (a throwaway key made for this test and good for nothing else), and the vectors |

## Build

```
python stagers/build.py --arch x64 --out udrl\_build\stagers --toolchain msvc
python stagers/build.py --arch x86 --out udrl\_build\stagers --toolchain msvc
```

`--toolchain zig` (with `--zig <path to zig.exe>`) builds with zig's clang
for a look before a push; what ships is the MSVC build. `manifest.txt` is
tab-separated: `file, proto, arch, seed, magic0, magic1, code, sha256`.

## Self-test

```
python stagers/selftest.py --arch x64 --dir udrl\_build\stagers
python stagers/selftest.py --arch x86 --dir udrl\_build\stagers
```

Each blob with a configuration block goes into a notepad of its bitness
(the script's own: it holds the handles and ends them) with
`CreateRemoteThread` at byte 0. The stage the mock serves is a few dozen
bytes of ours that add up their own words and return, so the thread's exit
code (`0xE051 + sum & 0xFF`) says every byte came through the fetch and
the decode as it was sent.

  http   plain, preamble (23 bytes in front of the stage, skipped), large
         (600 KB: more than one commit), raw (the stage as it is - a foreign
         listener's), noconfig, short, badstage
  https  plain, preamble, large, against the self-signed certificate

## What build.py refuses

  - code over 2048 bytes (the wall; `--wall`)
  - anything but a REL32 relocation inside the one code section; any data
    section; any undefined symbol
  - a Metasploit prologue (`fc e8 89 00 00 00 60 ..` / `fc 48 83 e4 f0 ..`)
    at the start or anywhere in a blob
  - an API or module name spelled anywhere in the blob
  - two builds of one seed that differ (the build has to be reproducible)
  - two seeds more alike than `--max-sim` (4-byte shingles, Dice)

## Variants

A seed picks the hash's initial value, multiplier and rotation (one of four
families), the configuration's two magics, the re-entry value, every API
hash, the order of the `struct stg` field groups, and a few equivalent
shapes of the same code (`STG_S_*`: the hash step, the decode loop, the
walk direction over the exports, the order of the lookups, whether the
buffer is reserved before or after `InternetOpenA`). No shape changes what
the stager does; the self-test runs every seed.

## Rules of the code

The same as `udrl/ReflectiveLoader.c`: no string literals, no static data,
no CRT, no `switch`, no 64-bit arithmetic on x86, no direct Win32 call, and
nothing spelled by hand where a macro can spell it (`STG_W4` for the four
characters of a name).

## Exit codes

A thread that ends with anything but 0 is a stager that did not get to its
stage; the number says where (`stager.h`, `STG_E_*`): no configuration
`0xE001`, kernel32 `0xE002`, a kernel32 function `0xE003+n`, the protocol's
module `0xE010`, one of its functions `0xE011`, the buffer `0xE020`, an
I/O step `0xE030+n`, less than the preamble `0xE040`, a stage header that
does not describe what arrived `0xE041`, a stage that returned `0xE051+n`.

## Found by the self-test (kept here because each is easy to repeat)

  - the export directory's fields read four bytes off (`+0x14` taken for
    NumberOfNames): every lookup came back empty while a hash probe over a
    parsed table said all was well. `_re/zigprobe/export_walk.py` reads the
    table the way the C does;
  - the x64 prologue calling with `rsp % 16 == 8`, so the entry ran with
    `rsp % 16 == 0` and the first aligned SSE load of the stack inside
    `LoadLibraryA` faulted;
  - `0x6E696E77` written for "wini", which is "wnin" in memory: "wninnet"
    was asked for;
  - the call into the stage going to `stage + 8` in raw mode too, eight
    bytes into the first instruction;
  - the test stage itself using `esi` / `rsi`, which the stager still held
    its own state in.
