# CobaltStrike Beacon Source Code / CobaltStrike Beacon 源代码

[English](#english) | [中文](#chinese)

## English

This repository contains the source code of CobaltStrike's Beacon, which is ready to use out of the box. I purchased this from China's Xianyu trading platform.

> **The repository today (2026-12-13).** The passages "Why Share This?", "Purpose" and the disclaimer at the end are the statement from when the repository was created, kept unchanged. Since then the tree has been reworked into a research line of its own that follows what the official 4.10 to 4.13 releases do; what is in it, how it is built and where its builds go is under "The repository today" below.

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
  | `shells/` | the staged EXE / service EXE / DLL shells of ours: source only, not shipped since 2026-12-12 (`shells/README.md`) |
  | `tools/` | live-test and forensic scripts of the individual campaigns |
  | `covertvpn-v2/` | Covert VPN v2 and its NDIS protocol driver (`covertvpn-v2/ndisprot/`) |
  | `evasion-lab/` | scanner harnesses, reference sources, and the Phase 0 baseline record |
  | `docs/` | the documents; start at `docs/README.md` |
  | `lib/`, `thirdparty/`, `tomcrypt-headers/` | the prebuilt libraries, the recipe that rebuilds them, the upstream headers |
  | `_re/` | one-off scripts left behind by earlier sessions (the scripts of the current test bench are outside the repository) |

- **Builds.** Nothing is compiled on the machine this repository is worked from: every C++ build comes from GitHub Actions (`windows-2022`, MSVC). `.github/workflows/build.yml` has seven jobs - `dll`, `udrl`, `covertvpn-v2`, `ndisprot-driver`, `dll-x86`, `dll-x86-rest`, `tests` - and `trimlib.yml` is started by hand to rebuild the libraries.
- **Where the builds go.** The artifacts of a run are fetched, written into the 17 sleeve slots of the team server's jar and checked back against the run's manifest. A sleeve only works together with the team server it was baked with. The procedure is section 0 of `docs/LIVE-OPS.md`.

### Dependencies

Prebuilt dependency libraries are **vendored in this repository** — no manual
preparation is needed:

1. `lib\tomcrypt.x64.lib` / `lib\tommath.x64.lib` - our own trimmed rebuild (LibTomCrypt 1.18.2 +
   LibTomMath 1.3.0, built with `ARGTYPE=4`); versions and acceptance in `lib\VERSIONS.md`.
   The headers in `tomcrypt-headers\` are the **upstream LibTomCrypt 1.18.2** ones and belong
   to that lib: replace them together. The x86 libraries are not committed - the CI builds
   them with `thirdparty/build_trimmed.ps1 -Arch x86` every time.
2. Build: VS2019/2022 (v143 toolset verified in CI; v142 is the original
   author's fallback, see `common.props` / `docs\BUILD.md`)
3. `.\build.ps1` — builds all four variants (beacon / dnsb / extc2 / pivot) as
   x64 Release DLLs, with size + MAP report
4. `.\tests\run_tests.ps1` — host-side unit tests; `tests\test_crypto.cpp`
   is the executable spec of the C2 crypto wire format
   (`docs\WIRE-PROTOCOL.md`)

The machine this repository is worked from has no MSVC: builds come from GitHub Actions (`windows-2022`), see "The repository today".

Docs: start at `docs\README.md`. The short list: `docs\BUILD.md` (build and toolchain), `docs\WIRE-PROTOCOL.md` (crypto wire spec), `docs\CONCURRENCY.md` (threading model audit), `docs\LIVE-OPS.md` (live-test procedure), `docs\EVASION-ROADMAP.md` (the evasion work), `thirdparty\README.md` (trimmed LibTomCrypt rebuild recipe).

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

> **仓库现状（2026-12-13）。** 下面“为什么要分享？”“目的”和文末的免责声明是建仓时的话，没有改动。此后这棵源码树被改成了自主的研究线，跟着官方 4.10 到 4.13 的行为走；它现在有什么、怎么编、编出来的东西去哪，见下面的“仓库现状”。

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
  | `shells/` | 自研的 staged EXE / 服务 EXE / DLL 小壳：只留源码，2026-12-12 起不再出货（`shells/README.md`） |
  | `tools/` | 各场战役留下的活测和取证脚本 |
  | `covertvpn-v2/` | Covert VPN v2 和它的 NDIS 协议驱动（`covertvpn-v2/ndisprot/`） |
  | `evasion-lab/` | 扫描器的测试脚本、参考源码、Phase 0 的基线记录 |
  | `docs/` | 文档，从 `docs/README.md` 看起 |
  | `lib/`、`thirdparty/`、`tomcrypt-headers/` | 预编译库、重编它们的配方、上游头文件 |
  | `_re/` | 早期会话留下的一次性脚本（现行测试台的脚本在仓库之外） |

- **构建。** 干活的这台机器上不编任何东西：C++ 的构建一律来自 GitHub Actions（`windows-2022`，MSVC）。`.github/workflows/build.yml` 有 7 个 job：`dll`、`udrl`、`covertvpn-v2`、`ndisprot-driver`、`dll-x86`、`dll-x86-rest`、`tests`；重编依赖库用的 `trimlib.yml` 是手动触发的。
- **构建出来去哪。** 一次 run 的产物被取回、写进团队服务器 jar 的 17 个 sleeve 槽，再对着这次 run 的清单核对回去。sleeve 只能和它烘焙时配套的那个团队服务器一起用。规程在 `docs/LIVE-OPS.md` 的第 0 节。

### 依赖项

预编译依赖库已随仓库提供，无需手工准备：

1. `lib\tomcrypt.x64.lib` / `lib\tommath.x64.lib` —— 我方自己精简重编的库（LibTomCrypt 1.18.2 +
   LibTomMath 1.3.0，带 `/DARGTYPE=4`）；版本与验收见 `lib\VERSIONS.md`。
   `tomcrypt-headers\` 是 **上游 LibTomCrypt 1.18.2** 的头文件，和 lib 配对，
   要一起换。x86 的库不入库：CI 每次用 `thirdparty/build_trimmed.ps1 -Arch x86` 现编。
2. 构建：VS2019/2022（CI 已实证 v143 可编；v142 为原作者环境备选，
   见 `common.props` 注释与 `docs\BUILD.md`）
3. `.\build.ps1` —— 一键构建四个变体（beacon / dnsb / extc2 / pivot）的
   x64 Release DLL，输出体积与 MAP
4. `.\tests\run_tests.ps1` —— 宿主机侧测试；`tests\test_crypto.cpp` 即
   C2 加密线缆协议的可执行规格（`docs\WIRE-PROTOCOL.md`）

干活的这台机器上没有 MSVC：构建来自 GitHub Actions（`windows-2022`），见上面的“仓库现状”。

文档：从 `docs\README.md` 看起。简表：`docs\BUILD.md`（构建与工具链）、`docs\WIRE-PROTOCOL.md`（加密协议规格）、`docs\CONCURRENCY.md`（并发模型审计）、`docs\LIVE-OPS.md`（活测规程）、`docs\EVASION-ROADMAP.md`（规避研究）、`thirdparty\README.md`（精简重编 LTC 的配方）。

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
