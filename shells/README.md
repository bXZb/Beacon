# shells

> **Status since 2026-12-12 (noted 2026-12-13)**: these shells do not ship any more. The jar carries no shell at all - the team server's `shells/` package (`StagedShell` / `ShellBlob`) and `resources/shells/` are gone (TS `ead2e3d`) - and every EXE, service EXE and DLL export goes through the official Arsenal Kit (`arsenal_kit.cna`, the `EXECUTABLE_ARTIFACT_GENERATOR` hook). The source stays in this directory and the CI (build.yml, "Build shells") still builds and self-tests it, but nothing from here goes into the jar. The rest of this file is the spec of that source, and the measurements of the batch that shipped on 2026-12-09.

Our own staged EXE, service EXE and DLL: what the official small templates
(`artifact32.exe`, `artifact64.exe`, `artifact32svc.exe`, `artifact64svc.exe`,
`artifact32.dll`, `artifact64.x64.dll`) were for - a file that carries a
stager and starts it. They were the last official bytes on the staged EXE/DLL
road, and they did not fit what they had to carry: their payload room is
1,036 bytes, the stagers of ours are 1.5-2 KB, so since raw-first step 4
every staged file of ours went into one of the 310 KB templates behind the
team server's back (`BaseArtifactUtils._patchArtifact`, the `bigSibling`
fall-through). A staged file was 4-8 KB while these shells shipped (2026-12-09 to 12-11); since 2026-12-12 the staged exports are the Arsenal Kit's templates, 19-25 KB on x64 and 51-55 KB on x86.

| kind | file | what starts the payload |
|---|---|---|
| EXE | `exe.<arch>.s?.bin` | the program ends with what the payload returned |
| service EXE | `svc.<arch>.s?.bin` | started by the service manager: handed to a rundll32.exe; any other way: as the EXE |
| DLL | `dll.<arch>.s?.bin` | `StartW`, `DllRegisterServer`, `DllUnregisterServer`, `DllGetClassObject` (the official one's four), and `DllMain` on process attach |

One source (`shell.c`) per kind, architecture (`x64`, `x86`) and seed
(`s0`..`s3`): 24 PEs, built by `build.py` on the CI runner (MSVC, `link
/Brepro`) and run there by `selftest.py`. The team server shipped them as
`resources/shells/` and wrote each file at the export (`shells/StagedShell.java`) until 2026-12-12.

## The file

```
the image as linked | pad (0..63) | the payload, encoded | pad (0..63) | 28 bytes
```

Nothing in the image is touched - no splice, and no checksum to fix:
the header's CheckSum is the linked image's own (build.py sets it for both
toolchains; it is the file's checksum over the image as linked), and the
team server does not run its `fixChecksum` over a file of ours - that one
sums the whole file, the payload and the record behind the image included.
The 28
bytes, little-endian (`format.py` is the reference and writes the
vectors the team server's test is held to):

| field | size | |
|---|---|---|
| magic | 4 | the variant's (`manifest.txt`) |
| version | 2 | 1 |
| kind | 2 | 1 exe, 2 service exe, 3 dll |
| length | 4 | the payload's bytes (at most 16 MB, `SHL_CAP`: a limit for sanity, nothing a stager comes near) |
| key | 4 | of the codec, drawn per export |
| offset | 8 | where the encoded payload is in the file |
| sum | 4 | the encoded payload's bytes, added up |

The record is written last, and the shell looks for it from the end of the
file backwards, 64 KB (`SHL_BEHIND`): the last place whose magic, version and
kind are its own is the record, and what lies behind it is not looked at. It
opens its own file, finds the record, checks it, takes the payload out,
checks the sum, decodes it, makes it executable and calls its first byte
- the way every launcher of ours starts a stager. What the payload returns is
the exit code; a stager does not return.

**Signing.** What goes behind the record is a code signature: the Windows
Stager Payload dialog has a Sign option (the team server signs with jsign),
and signtool writes its signature at the end of the file too. Measured
2026-12-09 (`_re/shl_signcheck.py`, a self-signed certificate, four shells):
the first build read the last 28 bytes and nothing else, and a file signed as
it is ended with 0xE011 - the signature was 7,296 bytes behind the record.
Signing the image on its own and putting the payload behind the signature
made the file run and Windows say it was not signed: the end is the only
place a signature is taken. So the shell looks for its record, and a signed
file is what it was. A signature of more than 64 KB is not looked behind.

The codec is the seed's: 0 every byte XOR the key's low byte, 1 every byte
XOR the key's byte at its index & 3, 2 every byte plus the key's low byte,
3 every byte XOR the key's low byte rotated left by its index & 7.

## What a shell is here

A normal PE with a real IAT (kernel32; advapi32 for the service), as
`udrl/hostexe.c` is, and no CRT run: the entry is ours, so nothing in it may
need a CRT that is initialized.

**EXE.** Windowless. The payload runs on a thread that is waited for, or on
the entry's own thread (`shl_go` ends that thread with what the payload
returned; on the only thread of a process that ends the process with the
same code).

**Service EXE.** `StartServiceCtrlDispatcherA` first: when it does not come
back the process was started by the service manager - `ServiceMain` reports
START_PENDING, hands the payload to a `rundll32.exe` of the shell's own
bitness (created suspended and left so; `VirtualAllocEx`,
`WriteProcessMemory`, `CreateRemoteThread`), reports STOPPED and ends. The
session's image is `rundll32.exe`, as with the official one. Run any other
way it is the EXE. One thing measured on the way (2026-12-08, Windows 10
19044): asked outside a service, `StartServiceCtrlDispatcherA` raises one
first-chance exception inside RPCRT4 (code 5), which the runtime handles
itself before the call returns FALSE - under a debugger it is the first
thing seen, and it is not a fault of the shell. Another (2026-12-09): the
name in the dispatcher's table is empty, and that is enough - each of the
four x64 shells, installed as a service of another name and started by
`sc`, reported START_PENDING and then STOPPED with exit code 0, and left a
suspended rundll32.exe whose parent was the service's own process.) What
ends that rundll32 is the beacon: `safe_exit` goes by the profile's
`exit_func`, which is ExitProcess when the profile says nothing, so the
session's `exit` takes the host with it (measured 2026-12-09 in the live
test: gone a few seconds after `exit`). With a payload that only returns -
the self-test's stage - the rundll32 stays, its primary thread suspended
for good.

**DLL.** The four exports all wait for the payload's thread and return its
exit code. `DllMain` starts that thread on process attach and does not wait
(the loader lock is held there), so a process that only loads the file runs
the payload as well; a flag sees to it that it is started once. rundll32.exe
ends with 0 whatever `StartW` returned (Windows 10 19044) - an operator
loses nothing by it (the payload does not return), and the self-test calls
the entries through `host.c`'s `shlhost.exe`, which ends with the return value.
regsvr32 is not one that tells either: it takes what the entry gives back for
an HRESULT and ends with 0 when the severity bit is clear - as the shells'
own codes are (2026-12-09, `_re/shl_hostcheck.py`).

Each entry is for the program that calls it that way. rundll32 calls an
entry with `StartW`'s four arguments, and on x86 a `__stdcall` callee removes
its own: the other three names can be given to rundll32 on x64 (the
arguments travel in registers), and on x86 only `StartW` should - there
`DllRegisterServer` and `DllUnregisterServer` are regsvr32's (`/s`, `/s /u`)
and `DllGetClassObject` is COM's.

### The seeds

They are four programs rather than one with other constants. A first version
hung the differences off one bit of the seed, and two seeds came out 0.96
alike; the structural differences are spread so that any two seeds differ in
two of them at least, and each has a codec of its own:

| seed | codec | the file | the payload is | APIs | its page | the thread | build |
|---|---|---|---|---|---|---|---|
| 0 | byte XOR | ReadFile | called here | A | RX + WriteProcessMemory | CreateRemoteThread (DLL only) | /O1 |
| 1 | dword XOR | ReadFile | a thread | W | RW -> RX | CreateThread | /O2 |
| 2 | byte add | a mapping | a thread | A | RW -> RX | CreateThread | /O2 |
| 3 | rotate XOR | a mapping | called here | W | RX + WriteProcessMemory | CreateRemoteThread (DLL only) | /O1 |

A variant has only its own way compiled in.

### What the shell ends with when there is no payload to run

| code | |
|---|---|
| 0xE011 | no record of this variant's in the last 64 KB of the file: another kind, another magic, an image with nothing behind it, a signature of more than 64 KB |
| 0xE012 | the record points outside the file, past the limit or behind itself; or the first record of this kind's from the end says there is no payload (a decoy) |
| 0xE013 | no memory, no protection, no thread |
| 0xE014 | the file could not be opened or read, or is shorter than a record |
| 0xE015 | the handoff to rundll32.exe failed |
| 0xE016 | what lies where the record points does not add up to what was written |

### Why `shl_run` ends its thread and does not return

The payload is called the way a thread is called, with one argument of the
callee's to remove - and a callee that returns may leave it there: the x86
stagers of ours end with `ret 4`, the self-test's stage with `ret`. Behind a
callee like that the stack pointer is four bytes from where the compiler
thinks it is. The first zig build returned from the function anyway: the
service EXE of x86 returned through the slot a saved register had been in -
to the address 4 on one seed, to the payload page's address on another -
with the payload's own number in `eax`, having run whole. (The EXE of x86
came through whole on the same code: what it returned through happened to
hold the way back. That is luck, not a difference between the two.) Nothing
after the call may depend on the stack pointer's being where the compiler
left it: not a `return`, but a call that goes through `ExitThread` and never
comes back.

## Build and check

    python shells/build.py --arch x64 --out DIR [--toolchain msvc|zig] [--kinds exe svc dll] [--seeds 0 ..]
    python shells/selftest.py --arch x64 --dir DIR [--host shlhost.exe] [--kinds ..] [--seeds ..]

`build.py` is red on a compile or link failure, a PE that does not parse or
is not of the machine, subsystem or kind asked for, an import from anywhere
but kernel32 (advapi32 for the service), delay imports, exports that are not
the four names (DLL) or any at all (the others), more than 8,192 bytes, a
Metasploit prologue or the official templates' 1024 `A`s, two builds of one
variant that differ, and two seeds of one kind more alike than 0.75 (Dice
over 4-byte shingles of the code section).

`selftest.py` composes each shell the way the team server will with the
stagers' self-test stage (40 bytes, 4 KB, 300 KB) and runs it: the exit code
must be the stage's sum; once with one byte of the stage different (the
number has to move with it); the DLL through the four names; once each with
7,296 bytes, with 40 KB and with another variant's record-shaped bytes behind
the record (a signature is what goes there, and the record is looked for from
the end); and the negative ones, each with the shell's own code.

zig is for a machine without MSVC (`--toolchain zig`): every variant
compiles and links but the x86 DLL (zig's MinGW mode wants the exports under
another name), the size and the likeness are said there and do not fail the
build, and the self-test runs on what it gives - it is what found the codec
that added twice, the service EXE's return into a register's slot, the
payload page that was run when it did not add up, and the two seeds that
were one program. What ships is MSVC's.

## What the first four CI runs found

The zig pre-check on the workstation had 20 of the 24 running; the first
run on MSVC (48045501336, 2026-12-08) wrote nothing.

- **The DLL, both architectures: `C2375 DllGetClassObject: redefinition;
  different linkage`.** MSVC refuses a definition with
  `__declspec(dllexport)` beside the SDK's declaration of it; MinGW's
  headers (zig) do not. The four are exported by `shell.def` at the link
  now, which also gives the names undecorated on x86 whatever the compiler
  makes of a `__stdcall` one.
- **x86, EXE and service EXE: `LNK2001 __shl_entry`.** I read it as the
  entry's COMDAT thrown away by `/OPT:REF` and changed flags for that; the
  second run (48235605921) said the same. The cause was the name: the linker
  puts the underscore in front of what `/ENTRY:` is given on x86, so
  `_shl_entry` was looked for as `__shl_entry`. zig's lld-link had said so
  on the workstation first (`--entry=_shl_entry`: undefined `__shl_entry`)
  and I had put it down to the toolchain. The entry is given as the C name
  now, on both (`shl_entry`; `shl_dlmain@12` for the DLL).
- **x86 again (48237418455): `/INCLUDE:`.** The `/INCLUDE` I had added for
  the first reading was the one symbol the linker could not find: it wants
  the name as the object spells it (`_shl_entry`), where `/ENTRY:` takes
  the C name. It is gone - the entry point is a root of its own.

The second run: the x64 leg built all twelve and lost them at the upload -
an artifact is immutable in a job, and a second upload of its name is a 409.
The shells are in the first upload's path list now. The third run: the x64
leg green whole (twelve built, 77 of 77 in the self-test on MSVC), the x86
leg stopped at the `/INCLUDE`.
- **x86, the self-test (48238309182): `DllRegisterServer` and
  `DllUnregisterServer` ended with 0xC0000005 on all four seeds** - while
  `StartW` on the same DLLs gave the stage's sum, and the x86 EXE and
  service EXE gave theirs. The fault was in the self-test's own loader:
  host.c called every entry with `StartW`'s four arguments, and on x86 a
  `__stdcall` callee removes its own - sixteen bytes the caller never got
  back. (x64 passes its arguments in registers and never saw it; zig does
  not link the x86 DLL, so the workstation's pre-check had not either.) Each
  entry is called with the prototype its caller gives it now, and
  `DllGetClassObject` is a case as well.

The fifth run (48239428392, 2026-12-09, 68c33f7) was green whole: eleven of
eleven jobs, twelve shells built on each leg, 81 of 81 in the self-test on
each. It is what shipped first.

**After it, from the workstation: a signed file did not run.** The shell
read the last 28 bytes of its file and nothing else, and the Windows Stager
Payload dialog has a Sign option - the team server's signer (jsign) puts the
signature at the end of the file. Four shells, a self-signed certificate:
0xE011 on each (The file, Signing). The record is looked for from the end
backwards now, and the self-test has the cases (three for each shell, two
negatives for three). The sixth run (48247401697, 6b0586d) is green whole
with them: eleven of eleven, 123 of 123 on each leg.

## Measured

What shipped then - the sixth CI run (48247401697, 2026-12-09, 6b0586d: the shells
that look for their record from the end), MSVC 14.44 on GitHub's runner. The
twenty-four are 108,544 bytes together, 3.5-6 KB a file, where the large
template each of them takes the place of is 310 KB:

| | s0 | s1 | s2 | s3 | most alike |
|---|---|---|---|---|---|
| exe.x64 | 4,096 | 4,608 | 4,608 | 3,584 | 0.39 |
| svc.x64 | 5,120 | 6,144 | 5,632 | 5,120 | 0.47 |
| dll.x64 | 4,608 | 5,120 | 4,608 | 4,608 | 0.41 |
| exe.x86 | 3,584 | 4,096 | 4,096 | 3,584 | 0.49 |
| svc.x86 | 4,096 | 5,120 | 5,120 | 4,608 | 0.57 |
| dll.x86 | 4,096 | 4,096 | 4,096 | 4,096 | 0.56 |

Self-test on the same: x64 123 of 123, x86 123 of 123. A file with a stager of
ours (1.5-2.1 KB) behind it is 5.3-8 KB; signed, 7 KB more.

The same build under zig on the workstation (the pre-check; the x86 DLL is
not linked under zig) gave exe.x64 4,608 / 5,120 / 4,608 / 4,608 (most alike
0.32), svc.x64 5,632 / 6,656 / 6,144 / 5,632 (0.57), dll.x64 5,120 x 4
(0.47), exe.x86 4,608 / 5,120 / 5,120 / 4,096 (0.47), svc.x86 6,144 / 6,656 /
6,144 / 5,632 (0.53).

Before that change - the fifth CI run (48239428392, 2026-12-09, 68c33f7), the
record in the last 28 bytes. The twenty-four are 103,936 bytes together,
3.5-5 KB a file:

| | s0 | s1 | s2 | s3 | most alike |
|---|---|---|---|---|---|
| exe.x64 | 3,584 | 4,608 | 4,096 | 3,584 | 0.38 |
| svc.x64 | 5,120 | 5,120 | 5,120 | 5,120 | 0.47 |
| dll.x64 | 4,608 | 4,608 | 4,608 | 4,608 | 0.43 |
| exe.x86 | 3,584 | 4,096 | 3,584 | 3,584 | 0.47 |
| svc.x86 | 4,096 | 5,120 | 5,120 | 4,608 | 0.57 |
| dll.x86 | 3,584 | 4,096 | 4,096 | 3,584 | 0.55 |

Self-test on the same: x64 81 of 81, x86 81 of 81. A file with a stager of
ours (1.5-2.1 KB) behind it is 5.1-7.4 KB.

link.exe says `LNK4104: export of symbol '...' should be PRIVATE` for the
three names that are not StartW, on both architectures. The export directory
carries the four names (`build.py` reads it, and the build is red on any
other set) and the self-test calls each; the warning is in the manifest's
note column, and why StartW is the one it does not name was not run down.
