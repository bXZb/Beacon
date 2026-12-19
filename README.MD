# CobaltStrike Beacon Source Code / CobaltStrike Beacon 源代码

[English](#english) | [中文](#chinese)

## English

This repository contains the source code of CobaltStrike's Beacon, which is ready to use out of the box. I purchased this from China's Xianyu trading platform.

> **The repository today (2026-12-19).** The passages "Why Share This?", "Purpose" and the disclaimer at the end are the statement from when the repository was created, kept unchanged. Since then the tree has been reworked into a research line of its own that follows what the official 4.10 to 4.13 releases do; what is in it, how it is built and where its builds go is under "The repository today" below.

### Why Share This?

I've decided to make this public because I'm tired of seeing people profiting from selling Beacon source code in various forms. While this repository might face DMCA takedown in the future, I believe that when a whale falls, it creates life - everyone should have the opportunity to learn.

I despise the behavior of certain individuals who have been shamelessly profiting from this for years. It's time to end this cycle.

### The repository today

- **What it is.** A C++ Beacon that started from the 4.9.1 source tree and has since been reworked into a line of its own, kept aligned with what the official 4.10 to 4.13 releases do. The item-by-item status is kept in the team server repository (`docs/ALIGN-4.13-PLAN.md` and `docs/OFFICIAL-COMPAT-LEDGER.md` over there).
- **Branches.** `main` is the only line of development and every push goes to it. `cmake` is the LLVM / obfuscation line. The local working copy is `cobaltstrike-ours\beacon` (it sat in a directory called `feat-post-4.9.1` until 2026-12-13; the folder above it was called `cobaltstrike` until 2026-12-15).
- **What is in the tree.**

  | Path | What is in it |
  |---|---|
  | `src/` | the beacon itself, `src/interpreter/` included |
  | `tests/` | host-side unit tests, run by `tests/run_tests.ps1` |
  | `udrl/` | the reflective loader of ours, the own-exe template, and `check_object.py` |
  | `stagers/` | the stagers of ours (`stagers/README.md`) |
  | `tools/` | live-test and forensic scripts of the individual campaigns |
  | `evasion-lab/` | scanner harnesses, reference sources, and the Phase 0 baseline record |
  | `docs/` | the documents; start at `docs/README.md` |
  | `lib/`, `tomcrypt-headers/` | the prebuilt libraries (x64 and x86) and the upstream headers |
  | `_re/` | one-off scripts left behind by earlier sessions (the scripts of the current test bench are outside the repository) |

- **Builds.** C++ is built with MSVC (v143) in two places: on GitHub Actions (`windows-2022`; `.github/workflows/build.yml` has five jobs - `dll`, `udrl`, `dll-x86`, `dll-x86-rest`, `tests`) and, since 2026-12-19, on the machine this repository is worked from, which now has the same generation of Build Tools (VS 2022, 14.44.35207). Either way what ships is a directory of builds with a manifest: the commit, the compiler, the sha256 of every file. The two differ in the SDK the DLLs link against (`docs\BUILD.md`).
- **Where the builds go.** The builds of a run (or of a local build) are written into the 17 sleeve slots of the team server's jar and checked back against the manifest. A sleeve only works together with the team server it was baked with. The procedure is section 0 of `docs/LIVE-OPS.md`.

### Dependencies

Prebuilt dependency libraries are **vendored in this repository** — no manual
preparation is needed:

1. `lib\tomcrypt.x64.lib` / `lib\tommath.x64.lib` - our own trimmed rebuild (LibTomCrypt 1.18.2 +
   LibTomMath 1.3.0, built with `ARGTYPE=4`); versions and acceptance in `lib\VERSIONS.md`.
   The headers in `tomcrypt-headers\` are the **upstream LibTomCrypt 1.18.2** ones and belong
   to that lib: replace them together. `lib\tomcrypt.x86.lib` / `lib\tommath.x86.lib` are the
   same rebuild for Win32 (from CI run 49454272592, 2026-12-15). The rebuild recipe lives
   outside this repository (on the workstation: `_components\thirdparty\`).
2. Build: VS2022 Build Tools (v143 toolset - the default of `toolset.props`, and what CI has
   always passed; v142 stays a fallback, see `docs\BUILD.md`)
3. `.\build.ps1` — builds all four variants (beacon / dnsb / extc2 / pivot) as
   x64 Release DLLs, with size + MAP report
4. `.\tests\run_tests.ps1` — host-side unit tests; `tests\test_crypto.cpp`
   is the executable spec of the C2 crypto wire format
   (`docs\WIRE-PROTOCOL.md`)

Builds come from GitHub Actions (`windows-2022`) or from the machine this repository is worked from (MSVC since 2026-12-19), see "The repository today".

Docs: start at `docs\README.md`. The short list: `docs\BUILD.md` (build and toolchain), `docs\WIRE-PROTOCOL.md` (crypto wire spec), `docs\CONCURRENCY.md` (threading model audit), `docs\LIVE-OPS.md` (live-test procedure), `docs\EVASION-ROADMAP.md` (the evasion work).

### Purpose

I hope this can:
1. Provide reference for more open-source C2 projects
2. Promote the maturity of more open-source projects
3. Help improve AV/EDR detection capabilities
4. Contribute to overall cybersecurity

This is dedicated to both red and blue teams.

---

## Chinese

这个仓库包含了开箱即用的CobaltStrike Beacon源代码，购买自中国闲鱼交易平台。

> **仓库现状（2026-12-19）。** 下面“为什么要分享？”“目的”和文末的免责声明是建仓时的话，没有改动。此后这棵源码树被改成了自主的研究线，跟着官方 4.10 到 4.13 的行为走；它现在有什么、怎么编、编出来的东西去哪，见下面的“仓库现状”。

### 为什么要分享？

我决定公开这份源码，因为我看不惯一些人通过各种方式变相售卖Beacon源码来牟利。虽然这个仓库未来可能会面临DMCA下架，但我相信一鲸落万物生 - 每个人都应该有学习的机会。

我很鄙夷某些人这些年来恬不知耻、反反复复的圈钱行为。是时候结束这个循环了。

### 仓库现状

- **它是什么。** 一个 C++ Beacon：从 4.9.1 的源码树起步，此后改成了自主的一条线，持续对齐官方 4.10 到 4.13 的行为。逐项的状态记在团队服务器那个仓里（那边的 `docs/ALIGN-4.13-PLAN.md` 和 `docs/OFFICIAL-COMPAT-LEDGER.md`）。
- **分支。** `main` 是唯一的开发线，推送一律推它。`cmake` 是 LLVM / 混淆那条研制线。本地的工作副本在 `cobaltstrike-ours\beacon`（2026-12-13 之前在名叫 `feat-post-4.9.1` 的目录里；它的上一级目录在 2026-12-15 之前叫 `cobaltstrike`）。
- **目录里有什么。**

  | 路径 | 内容 |
  |---|---|
  | `src/` | beacon 本体，含 `src/interpreter/` |
  | `tests/` | 宿主机侧的单测，由 `tests/run_tests.ps1` 跑 |
  | `udrl/` | 自研的反射加载器、own-exe 模板和 `check_object.py` |
  | `stagers/` | 自研的 stager（`stagers/README.md`） |
  | `tools/` | 各场战役留下的活测和取证脚本 |
  | `evasion-lab/` | 扫描器的测试脚本、参考源码、Phase 0 的基线记录 |
  | `docs/` | 文档，从 `docs/README.md` 看起 |
  | `lib/`、`tomcrypt-headers/` | 预编译库（x64 与 x86）、上游头文件 |
  | `_re/` | 早期会话留下的一次性脚本（现行测试台的脚本在仓库之外） |

- **构建。** C++ 用 MSVC（v143）编，两个地方：GitHub Actions（`windows-2022`；`.github/workflows/build.yml` 有 5 个 job：`dll`、`udrl`、`dll-x86`、`dll-x86-rest`、`tests`），以及 2026-12-19 起干活的这台机器——它现在装了同一代的 Build Tools（VS 2022，14.44.35207）。两边出货的都是一个带清单的构建目录：提交、编译器、每个文件的 sha256。两边的差别在 DLL 链的 SDK（`docs\BUILD.md`）。
- **构建出来去哪。** 一次 run 的产物（或者一次本机构建的产物）写进团队服务器 jar 的 17 个 sleeve 槽，再对着清单核对回去。sleeve 只能和它烘焙时配套的那个团队服务器一起用。规程在 `docs/LIVE-OPS.md` 的第 0 节。

### 依赖项

预编译依赖库已随仓库提供，无需手工准备：

1. `lib\tomcrypt.x64.lib` / `lib\tommath.x64.lib` —— 我方自己精简重编的库（LibTomCrypt 1.18.2 +
   LibTomMath 1.3.0，带 `/DARGTYPE=4`）；版本与验收见 `lib\VERSIONS.md`。
   `tomcrypt-headers\` 是 **上游 LibTomCrypt 1.18.2** 的头文件，和 lib 配对，
   要一起换。`lib\tomcrypt.x86.lib` / `lib\tommath.x86.lib` 是同一套精简重编的 Win32 版
   （来自 2026-12-15 的 CI run 49454272592）。重编配方 2026-12-16 移出本仓
   （本机在 `_components\thirdparty\`）。
2. 构建：VS2022 Build Tools（v143 工具集——`toolset.props` 的默认值，也是 CI 一直
   显式传的；v142 留作备选，见 `docs\BUILD.md`）
3. `.\build.ps1` —— 一键构建四个变体（beacon / dnsb / extc2 / pivot）的
   x64 Release DLL，输出体积与 MAP
4. `.\tests\run_tests.ps1` —— 宿主机侧测试；`tests\test_crypto.cpp` 即
   C2 加密线缆协议的可执行规格（`docs\WIRE-PROTOCOL.md`）

构建来自 GitHub Actions（`windows-2022`），或者来自干活的这台机器（2026-12-19 起有 MSVC），见上面的“仓库现状”。

文档：从 `docs\README.md` 看起。简表：`docs\BUILD.md`（构建与工具链）、`docs\WIRE-PROTOCOL.md`（加密协议规格）、`docs\CONCURRENCY.md`（并发模型审计）、`docs\LIVE-OPS.md`（活测规程）、`docs\EVASION-ROADMAP.md`（规避研究）。

### 目的

希望这份代码能够：
1. 为更多的开源C2项目提供参考建议
2. 促进更多开源项目的成熟
3. 帮助提升AV/EDR的检测能力
4. 为网络安全做出贡献

献给各位红蓝队。

---

## Disclaimer / 免责声明

This code is for educational and research purposes only. The author assumes no responsibility for any misuse.

本代码仅用于教育和研究目的。作者对任何滥用行为不承担责任。
