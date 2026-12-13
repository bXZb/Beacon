# docs/ 索引

过时的内容不删，原地加带日期的补注；下面“状态”一栏说的是 2026-12-13 复核的结果。全仓的入口在根目录的 `README.MD`。

| 文件 | 它是什么 | 状态 |
|---|---|---|
| `BUILD.md` | 构建与工具链：`build.ps1` 的用法、工具集和 SDK、工程布局、测试 | 现行。交付和 CI 的描述已更正；“体积硬约束”一节是官方容器时代的历史 |
| `LIVE-OPS.md` | 活测规程。§0 是现行做法：硬约束、交付链、测试台、睡眠、停链的顺序 | 现行在前，历史在后（§1 起是 2026-09 旧台子的规程） |
| `WIRE-PROTOCOL.md` | C2 线缆协议（加密层）和配置块的字节级规格，与 `tests/test_crypto.cpp`、`tests/test_settings.cpp` 互为权威 | 现行 |
| `CONCURRENCY.md` | 并发模型和共享状态的审计（2026-08-29），加 2026-09 之后加入的并发面 | 现行 |
| `EVASION-ROADMAP.md` | 规避研究的战史：基线、Gen3 睡眠、gate、bofwin、落地链、x86 的睡眠掩码、raw-first | 现行。文首有现状速览和目录 |
| `INJECTION-412.md` | 4.12 注入三式的契约：TpDirect、TpStartRoutineStub、EarlyCascade | 现行，三式都已落地 |
| `MATRIX.md` | 2026-09-11 到 10-02 对官方 4.9.1 团队服务器的活测矩阵 | 历史。判定冻结在 2026-10-02 |
| `LIVE-HTTP-X64.md` | 2026-09-02 到 09-06，x64 WinINet 首轮活测的原始记录；分轮备忘在 `history/` | 历史 |
| `SLEEP-MASK-FEEDBACK.md` | 2026-09 那一轮 x64 sleep_mask BOF 的写回 | 历史，两处结论有更正 |
| `history/` | 2026-09 的会话交接与写回文档（8 份），加首轮活测的 3 份分轮备忘；索引在 `history/README.md` | 归档，原样保存 |

## docs/ 之外

| 文件 | 它是什么 |
|---|---|
| `../README.MD` | 入口：仓库现状、分支、目录、构建、交付链、依赖 |
| `../stagers/README.md` | 自研 stager 的规格和实测 |
| `../shells/README.md` | 自研 staged 小壳的规格和实测。2026-12-12 起只留源码，不再出货 |
| `../lib/VERSIONS.md` | 预编译依赖库的版本和验收记录 |
| `../thirdparty/README.md` | 精简重编 LibTomCrypt / LibTomMath 的配方 |
| `../evasion-lab/EVASION-BASELINE.md` | 规避研究 Phase 0 的基线扫描记录（2026-10） |

## 改文档之前

- **路径被引用的文档只能改内容，不能改名或搬动。** 源码里引用它的注释可以改，前提是只动注释、行数不变——这样编出来的代码不变，sleeve 不用重刷。

  CI 的 DLL 每一轮哈希都不同（构建时间戳，加上由构建戳派生的字符串混淆密钥，见 `src/lit.h` 和 `src/bofpe_names.h`），所以不能拿“哈希和上一轮一样不一样”判断代码有没有变。要比就看差异落在哪些字节上（工作区的 `_re/docedit/bin_diff.py`）：链接器的 `.map` 只差时间戳那一行、`.text` 只差 8 字节的密钥立即数、`.rdata` 只差混淆后的字面量表，就是没变。2026-12-13 的 `329d0c8`（只改文档和注释）就是这样验的，没有重刷。

  | 文档 | 谁引用它 |
  |---|---|
  | `BUILD.md` | `.github/workflows/build.yml`、`build.ps1`、`lib/VERSIONS.md` |
  | `LIVE-OPS.md` | TS 仓的 `src/main/java/c2profile/Lint.java` |
  | `WIRE-PROTOCOL.md` | `src/crypto.h` |
  | `MATRIX.md` | `src/client_smb_extc2.cpp`。它引的是 §6.3，所以节号也不能重排 |
  | `EVASION-ROADMAP.md` | `src/syscalls.cpp`、`src/syscalls.h`、`src/sleepmask_bofwin.cpp`、`udrl/ReflectiveLoader.c`、`tests/test_syscalls.cpp`、`tests/test_bofwin.cpp`。它们引的是 §13.2、§13.6、§13.11、§14 这些节号 |
  | `INJECTION-412.md` | `src/earlycascade.cpp`、`src/inject.h`、`src/inject_tier2.cpp` |
  | `SLEEP-MASK-FEEDBACK.md` | `src/boff.cpp`、`src/gargleint.cpp` |
  | `../stagers/README.md`、`../shells/README.md` | `.github/workflows/build.yml` |
  | `../lib/VERSIONS.md` | `common.props`、`tests/test_keygen.cpp`、`thirdparty/` |

- **挪一份文档之前，在两个仓库里按文件名搜一遍。** beacon 的源码和文档也引用 TS 仓的文档（`TIER2-BATTLE.md`、`TIER3-BATTLE.md`、`OFFICIAL-COMPAT-LEDGER.md`）。
- 交付链变了，改 `LIVE-OPS.md` 的 §0；战役的结论照旧往 `EVASION-ROADMAP.md` 后面追加节，不改前面的节。
