# stagers

Our own stagers for `windows/beacon_http` and `windows/beacon_https` (x86
and x64), built here and run through `stagers/SelfTest` on the CI runner.
They replace the four official ones - Metasploit `block_api` shellcode with
the host, the URI and the headers patched into fixed offsets as plain text.

## What a stager is here

A blob is a plain piece of position-independent code with a configuration
head appended by the team server:

```
prologue (31 bytes x64, 21 bytes x86) | code (<= the wall) | zeros to a multiple of four | configuration block
```

The launcher calls byte 0 the way a thread is called (`CreateThread`,
`CreateRemoteThread`, a delegate). The prologue hands `stg_entry` the one
thing it cannot work out for itself on every compiler - where the code
begins - and calls it; what `stg_entry` returns is what the thread ends
with, so a stager that did not get its stage ends with a number that says
where (`0xE001` no configuration, ...).

The team server appends the block to the file as it is: build.py has the
code end on a four-byte boundary counted from the code's first byte, and
the entry scans from that byte in steps of four - wherever in memory the
blob is put.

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
tab-separated: `file, proto, arch, seed, magic0, magic1, blob (the file's
length), sha256`.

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

## Vectors

`config.py vectors <dir>` writes `testdata/config_vectors.txt` and
`testdata/stage_vectors.txt`: the configuration block and the stage's wire
encoding made here, each line with what went in and the bytes that came
out. The team server's `StagerConfigTest` and `XorEncoderTest` (and the
`deploy_stagers.py` that copies the files there) read them as they are -
`key=value` words, no JSON, because the team server has no parser for it:

```
# config: four seeds against four keys (0, 12345678, 89abcdef, ffffffff),
#         each with http, http-prepend, https-raw, bind, pipe and long (96 lines)
seed=<n> name=<case> key=<hex> magic=<magic0>,<magic1> fields=<tag#int;tag$hex-of-ascii-string;...> block=<hex of the block>
# stage: 0, 1, 63, 771 and 1000 bytes against five keys, 0, 1 and ffffffff among them (25 lines)
data=<hex of the stage> key=<hex> wire=<hex of what XorEncoder.encode sends>
```

One format, three implementations (this file, the C, the Java), one file of
answers. `config.py` checks each vector against its own parser before it
writes it.

## What build.py refuses

  - code over the wall (`--wall`; `stager.h`'s `STG_SCAN` has to reach past
    it - build.py checks that too)
  - anything but a REL32 relocation inside the one code section; any data
    section; any undefined symbol
  - a function in the code that nothing in it calls: the outlined copy of
    an inline function, left in the object after every call was inlined.
    MSVC /O1 kept six of them, 347 bytes - a fifth of the first x64
    stager. The helpers are plain `static` now: the compiler inlines them
    or calls them, and drops what it does not need
  - a Metasploit prologue (`fc e8 89 00 00 00 60 ..` / `fc 48 83 e4 f0 ..`)
    at the start or anywhere in a blob
  - an API or module name spelled anywhere in the blob
  - two builds of one seed that differ (the build has to be reproducible)
  - two seeds more alike than `--max-sim` (4-byte shingles, Dice)

## Variants

A seed picks the hash's initial value, multiplier and rotation (one of four
families), the configuration's two magics, every API hash, the order of the
`struct stg` field groups, and a few equivalent shapes of the same code
(`STG_S_*`: the hash step, the decode loop, the walk direction over the
exports, the order of the lookups, whether the buffer is reserved before or
after `InternetOpenA`). No shape changes what the stager does; the self-test
runs every seed.

## Rules of the code

The same as `udrl/ReflectiveLoader.c`: no string literals, no static data,
no CRT, no `switch`, no 64-bit arithmetic on x86, no direct Win32 call, and
nothing spelled by hand where a macro can spell it (`STG_W4` for the four
characters of a name).

## Exit codes

A thread that ends with anything but 0 is a stager that did not get to its
stage; the number says where (`stager.h`, `STG_E_*`): no configuration
`0xE001`, kernel32 `0xE002`, a kernel32 function `0xE003`, the protocol's
module `0xE010`, one of its functions `0xE011`, the buffer `0xE020`, an
I/O step `0xE030+n`, less than the preamble `0xE040`, a stage header that
does not describe what arrived `0xE041`, a stage that returned `0xE051+n`.
The number is `stg_entry`'s return value; nothing calls `ExitThread` (it is
a forwarder in kernel32, and the reflective loader returns too).

## Found by the self-test and the first CI rounds (kept here because each is easy to repeat)

  - the export directory's fields read four bytes off (`+0x14` taken for
    NumberOfNames): every lookup came back empty while a hash probe over a
    parsed table said all was well. `udrl/ReflectiveLoader.c` had the right
    table all along. `_re/zigprobe/export_walk.py` reads the table the way
    the C does;
  - the x64 prologue calling with the wrong stack alignment (the first
    aligned SSE load inside `LoadLibraryA` faulted);
  - `0x6E696E77` written for "wini", which is "wnin" in memory: "wninnet"
    was asked for;
  - the call into the stage going to `stage + 8` in raw mode too, eight
    bytes into the first instruction;
  - the test stage itself using `esi` / `rsi`, which the stager still held
    its own state in;
  - the configuration scan starting inside `stg_entry` with a fixed bound:
    MSVC puts `stg_entry` at the very start of the code, so on x64 the head
    lay beyond the bound (zig's clang had it in the middle, where the bound
    did reach). The prologue hands over where the code begins now;
  - the x86 re-entry trick (the entry calling itself to read a return
    address) not surviving MSVC /O1: the way back to the launcher after a
    "no configuration" faulted. It is gone with the scan change - the
    prologue passes the address;
  - the x64 prologue keeping the launcher's return address as a second push,
    which is inside the 32 bytes the Win64 callee may write over: MSVC
    stores its register arguments there, the copy was gone when the entry
    returned, and every x64 stager died at once (run 47737404524). The
    address sits above those 32 bytes now;
  - `build.py` handing the compiler a relative `/I` while running it in
    `stagers/`: "Cannot open include file: 'hashes.h'".
