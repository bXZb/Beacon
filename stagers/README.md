# stagers

Our own stagers for `windows/beacon_http` and `windows/beacon_https` (x86
and x64), `windows/beacon_bind_tcp` (x86 and x64), `windows/beacon_bind_pipe`
(x86) and `windows/beacon_dns/reverse_dns_txt` (x86), built here and run
through `stagers/selftest.py` on the CI runner (the DNS one on the lab
workstation: it needs the system resolver pointed at a server of the test's).
They replace the eight official ones - Metasploit `block_api` shellcode with
the host, the URI, the pipe name or the query name patched into fixed
offsets as plain text - and the three decoder stubs that went in front of
the stage for bind and the pipe (`xor.bin`, `xor64.bin`) and the NetBIOS
encoding the DNS one wanted (`netbios.bin`).

Not a stager, but built here the same way: `xor.c`, the decoder that
`&encode(data, "xor", arch)` puts in front of a payload on the team server
(`xor.x86.s0.bin`, `xor.x64.s0.bin`). It took the place of `xor.bin` (840
variants of one Metasploit decoder, 47 KB; counted on 2026-12-13 the way
the official code reads the file: 720 stubs of 52 bytes and 120 of 56 bytes) and
`xor64.bin`.

| listener | stager | file | arch | what fetches the stage |
|---|---|---|---|---|
| beacon_http / beacon_https | `http.*.s?.bin`, `https.*.s?.bin` | `http.c` | x64, x86 | WinINet, one GET |
| beacon_bind_tcp | `bind.*.s?.bin` | `bind.c` | x64, x86 | the stager listens on 127.0.0.1 and takes one connection |
| beacon_bind_pipe | `pipe.x86.s?.bin` | `pipe.c` | x86 | the stager is the server of the pipe and takes one connection |
| beacon_dns/reverse_dns_txt | `dns.x86.s?.bin` | `dns.c` | x86 | one TXT question at a time through the system's resolver |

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
| `bind.c` | the bind TCP stager (`STG_PROTO_BIND`): listens, takes one connection, reads `[length][length][bytes]` |
| `pipe.c` | the SMB pipe stager (`STG_PROTO_PIPE`): the server of the pipe, reads `[length][bytes]` |
| `dns.c` | the DNS stager (`STG_PROTO_DNS`, x86): TXT questions, base32 |
| `xor.c` | the decoder of `&encode("xor")` (`xor.*.s0.bin`, x64 and x86): no part of `core.c` and compiled on its own - the blob, and at a fixed byte of it the stage's wire format, decoded where it lies and called |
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
python stagers/selftest.py --arch x86 --dir <build> --protos dns --dns-suffix doh1.boom.local
```

Each blob with a configuration block goes into a notepad of its bitness
(the script's own: it holds the handles and ends them) with
`CreateRemoteThread` at byte 0. The stage the mock serves is a few dozen
bytes of ours that add up their own words and return, so the thread's exit
code (`0xE051 + sum & 0xFF`) says every byte came through the fetch and
the decode as it was sent.

The memory the blob lies in is made `PAGE_EXECUTE_READ` before the thread
starts: the strictest a launcher goes to. The Windows Executable stubs run
the payload that way (they decode it into a buffer of their own, set that
`PAGE_EXECUTE_READ`, and start the thread on it), so that is what every
blob is proven on - a stager that wrote into its own blob passed from every
RWX launcher and died in a staged EXE.

  http   plain, preamble (23 bytes in front of the stage, skipped), large
         (600 KB: more than one commit), raw (the stage as it is - a foreign
         listener's), noconfig, short, badstage; and the head's bounds:
         string of 511 (a buffer's whole 512 bytes, read whole), string of
         600, string of 512, number of 3 bytes, record past the body (one
         byte of its last record short: no configuration)
  https  plain, preamble, large, against the self-signed certificate
  pipe   plain, large, raw, noconfig, short (a length of 0), badstage,
         truncated (the head says more than comes and the other end goes
         away), oversized (a length the buffer has no room for) - a thread
         of the test opens the stager's pipe the way a beacon told to stage
         it does: the length as four bytes, the bytes 8192 at a time
  bind   the same, and garbage (37 bytes in front of the stage), all
         garbage, a host nobody can listen on - a thread of the test
         connects the way a beacon told to stage it does: the length twice,
         then the bytes
  dns    plain, preamble (23 characters, skipped), large (600 KB in 3,765
         questions), raw, noconfig, badstage, a last piece full to its
         255th character (what follows it is an empty piece), lower case,
         padding, a preamble inside the first piece, refused once (the
         first question gets no answer: the stager waits a second and asks
         the same one again), a character that is not base32 - a DNS server
         of the test on 127.0.0.1:53 answers the way the team server does,
         in pieces of 255 characters, and the counters it was asked for
         are checked. It takes `--dns-suffix`: the system's resolver has to
         hand questions for that domain to this machine (on the lab
         workstation an NRPT rule does), and nothing here sets that up; on
         the CI runner the cases are skipped.
  xor    not a stager: the decoder of `&encode("xor")`. The blob as build.py
         made it (padded with zeros to the byte its words begin at: 0x100
         behind the code's first byte), the words behind it; they are decoded
         where they lie - the one blob here run from `PAGE_EXECUTE_READWRITE`
         - and called: plain, large (600 KB), nothing behind it (zeros: no
         length), a length that is not a whole number of words, one past the
         limit

## What goes over the wire, and who is which end

| listener | the stager | the party that stages | the package |
|---|---|---|---|
| http, https | client | the team server | GET on the stager URI; the profile's `prepend` (skipped by the skip record), then the stage |
| bind tcp | **server**, listening on 127.0.0.1 | a beacon told to stage it (`TaskBeacon.StageTCP`; `commands.cpp`, `command_stage_payload`) | `u32 length, u32 length` (the same number twice), `.bind_tcp_garbage` bytes, the stage |
| bind pipe | **server** of `\\.\pipe\<name>` | a beacon told to stage it (`TaskBeacon.StagePipe`; `command_stage_payload_smb`) | `u32 length`, the stage |
| dns | client (the system's resolver) | the team server (`beacon/BeaconDNS`) | TXT pieces of 255 characters, one per question `<counter>.<suffix>`; a shorter piece is the last |

"the stage" everywhere is `u32 key, u32 length ^ key, words` (above) - for
dns, those bytes spelled in base32. The team server sent `XorEncode` (the
decoder stub in front) to the bind and pipe stagers and NetBIOS to the DNS
one before these existed.

The official pipe stager was the server too, but a message pipe read until
the client went away: a client that lingered held it there. Ours is told by
the length when it is done and closes the handle. The official bind stagers
read eight bytes and believed the first four; so does this. The official DNS
stager asked the same questions (`<counter>.stage.<id>.<domain>`, TXT, the
same "255 means another" rule) and had NetBIOS at four bits a character;
base32 is five.

## The configuration head

The head is read where it lies and nothing in the blob is ever written to.
A string record comes out into a buffer of its own in `struct stg` (512
bytes a NUL included, `STG_L_STR`; the team server refuses a longer one with
the reason, `StagerConfig.set`), a number's record is one load and one XOR.
The bound is the same in the three of them - a record of 512 bytes is
taken, 513 is not - and the self-test says so on both sides of it.
A head that does not hold together - a record longer than the body, a
number that is not two or four bytes - is no configuration (`0xE001`): the
stager does not run on half of one. (A few bytes too short even for the
next record's head are no record, and are passed over.)

Which records a protocol reads (`stager.h` has the table): http and https
the port, skip, flags, mode, host, URI, user agent and headers; bind tcp the
port, the mode, the bind host and the garbage; the pipe the mode and the
pipe's full name (extra); dns the skip, the mode and the query suffix
(extra) - `.stage.<id>.<domain>` with its leading dot, or
`<subhost>.<domain>` without one, which is where the team server looks for
its label.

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
  - a decoder (`STANDALONE`, xor.c) whose code reaches the byte its words
    begin at (`STG_X_WIRE`: its wall, and every decoder blob is padded with
    zeros to exactly that long behind the code)

## Variants

A seed picks the hash's initial value, multiplier and rotation (one of four
families), the configuration's two magics, every API hash, the order of the
`struct stg` field groups, and a few equivalent shapes of the same code
(`STG_S_*`: the hash step, the decode loop, the walk direction over the
exports, the order of the lookups, whether the buffer is reserved before or
after the protocol's first call, how dns.c tries the base32 ranges and
pipe.c / bind.c read the four bytes of a length). No shape changes what the
stager does; the self-test runs every seed.

Every shape goes round in its own cycle over the four seeds (`hashes.py`,
`ROUNDS`), so that two seeds agree in one only by exception. They were drawn
from the seed's digest first, and the first four seeds' draws came to: the
export order the same for all of them, and seeds 2 and 3 the same in every
drawn shape - under MSVC those two were 0.74 alike in x86 https, against the
build's 0.75, and the DNS stager's four went over it.

## Rules of the code

The same as `udrl/ReflectiveLoader.c`: no string literals, no static data,
no CRT, no `switch`, no 64-bit arithmetic on x86, no direct Win32 call, and
nothing spelled by hand where a macro can spell it (`STG_W4` for the four
characters of a name). And one of the stager's own: **it never writes to
its own image** - not the code, not the configuration head behind it. It may
run from `PAGE_EXECUTE_READ` memory (the Windows Executable stubs), and the
self-test runs every blob from exactly that. What comes out of the head goes
into `struct stg`, on the stack.

## Exit codes

A thread that ends with anything but 0 is a stager that did not get to its
stage; the number says where (`stager.h`, `STG_E_*`): no configuration
`0xE001`, kernel32 `0xE002`, a kernel32 function `0xE003`, the protocol's
module `0xE010`, one of its functions `0xE011`, the buffer `0xE020`, an
I/O step `0xE030+n`, less than the preamble `0xE040`, a stage header that
does not describe what arrived `0xE041`, a stage that returned `0xE051+n`.
The number is `stg_entry`'s return value; nothing calls `ExitThread` (it is
a forwarder in kernel32, and the reflective loader returns too).

The decoder (`xor.c`) ends with `0xE041` for a head that does not hold
together - no length, not a whole number of words, more than 256 MB - which
is also what a blob with nothing behind it reads (zeros), and with
`0xE051+n` when what it decoded comes back.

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
    `stagers/`: "Cannot open include file: 'hashes.h'";
  - the configuration decoded in place, in the blob: right from every
    launcher that gives RWX, a staged EXE of ours dying (`0xC0000005`) in
    the decode loop - the Windows Executable stubs make the payload
    `PAGE_EXECUTE_READ` before its thread starts, and the head is part of
    the payload. It is decoded into the struct now, and the self-test runs
    from RX;
  - with the in-place decode gone, the records' heads read as they lie: a
    tag and a length are body bytes too and are XORed like the rest. Read in
    the clear, the first record was tag 0, length 0x5A15; the loop passed
    it over and every blob ran with an empty host (`0xE032`) - from writable
    memory as well, which is what said it was not the read-only page;
  - the string bound one byte short in the C (`len >= cap`, so 512 bytes
    were refused) while the Python and the Java took them: the team server's
    `StagerConfigTest` caught it with the record of 511 characters. A full
    buffer is taken now, the NUL going on the last byte's place, and the
    self-test has the bound on both sides ("string of 511", "string of 512");
  - a plain XOR copy loop, which clang vectorises into shuffle masks in
    `.rdata`, and a chain five ways over the record tag, which became a jump
    table in `.rdata` (x86, three seeds of four): static data, not REL32 -
    `build.py` refused every blob. The stores go one byte at a time through
    a volatile pointer, and the five string buffers are equal and in a row
    so that one call site reaches all of them;
  - (the three new protocols, 2026-12-08) the first drafts of `bind.c` and
    `pipe.c` committing chunks of a buffer that was never reserved - `http.c`
    reserves the whole 16 MB before the first `stg_commit`, and they did
    not. Found by reading them against `http.c`, before anything ran;
  - `WaitNamedPipeW` does not wait for a pipe that is not there yet: with no
    instance of the name in the system it comes back at once with
    `ERROR_FILE_NOT_FOUND`. The test's client trusted it to wait, never
    reached a stager, and every pipe case ran into its time limit - which
    looked exactly like a stager hanging in `ConnectNamedPipe`;
  - `ReadFile` declared with four arguments. The fifth is the `OVERLAPPED`
    pointer; the callee took what lay behind the fourth argument on the
    stack for it - an address inside kernel32, left there by an earlier
    call - and faulted writing into it, the moment the client connected;
  - in a 32-bit `DNS_RECORD`, `pStringArray` is an array IN the record: the
    first string's pointer is what lies at `+0x1C`. Declared `char **`, it
    was read twice, and the string's first four bytes ("CAD") went round as
    an address;
  - the DNS stager's "questions in a row that came back with nothing"
    counted the loop's turns: the hundredth piece ended it (`0xE031`, the
    600 KB case), and a stage that ended on an empty piece freed the
    record twice (the heap said so: `0xC0000374`);
  - a self-test's `record past the body` cutting five bytes off the body:
    with the mode record last (eight bytes) that left three bytes, not a
    record's head, and the stager passed them over - rightly. One byte now;
  - a test's client noting "the other side was asked" after its flush and
    close, which the stager may be through and gone before: noted as soon as
    the last byte is in.

The `ReadFile` one and the `DNS_RECORD` one were read off a debugger of our
own on the lab workstation (`_re/zigprobe/stg_dbg.py`: the Windows debug API
driven from Python - the exception's address, the registers, the stack with
every value named `stager+offset` and the call that put it there); a cdb
session lost its output too often.
