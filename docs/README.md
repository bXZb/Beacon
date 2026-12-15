# docs/ 索引

2026-12-16 做过一轮提炼：现行文档保留当前状态、契约与规则，长历史战报归档到 `docs/history/`；全文备份在 `_archive/docs-backup-2026-12-16/`。全仓入口在根目录 `README.MD`。

| 文件 | 它是什么 | 状态 |
|---|---|---|
| `BUILD.md` | 构建/工具链/工程布局/测试 | 现行（已同步 lib/四库、build.yml 5 job） |
| `LIVE-OPS.md` | 活测规程；§0 现行（硬约束/交付链/测试台/睡眠/停链顺序） | 现行；2026-09 旧台子归档 `history/LIVE-OPS-old-2026-09.md` |
| `WIRE-PROTOCOL.md` | C2 线缆协议与配置块字节级规格（与 `tests/test_crypto.cpp`、`test_settings.cpp` 互为权威） | 现行 |
| `CONCURRENCY.md` | 并发模型与共享状态审计 | 现行 |
| `EVASION-ROADMAP.md` | 规避研究：现行结论 + 关键节号（§13.2/§13.6/§13.11/§14 被源码引用） | 现行摘要；完整战史 `history/EVASION-ROADMAP-full.md` |
| `INJECTION-412.md` | 4.12 注入三式契约（TpDirect/TpStartRoutineStub/EarlyCascade） | 现行，三式已落地 |
| `MATRIX.md` | 2026-09-11 到 10-02 对官方 4.9.1 TS 的活测矩阵 | 历史（冻结 2026-10-02）；完整原文 `history/MATRIX-2026-10.md`；§6.3 被 `client_smb_extc2.cpp` 引用 |
| `LIVE-HTTP-X64.md` | 2026-09 x64 WinINet 首轮活测摘要 | 历史摘要 |
| `SLEEP-MASK-FEEDBACK.md` | 2026-09 x64 sleep_mask BOF 写回 | 历史（两处更正） |
| `history/` | 2026-09 会话交接/写回 + 首轮分轮备忘 + 归档的完整路线/矩阵/旧活测规程；索引 `history/README.md` | 归档，原样保存 |

## docs/ 之外

| 文件 | 它是什么 |
|---|---|
| `../README.MD` | 入口：仓库现状、分支、目录、构建、交付链、依赖 |
| `../stagers/README.md` | 自研 stager 规格和实测 |
| `../lib/VERSIONS.md` | 预编译依赖库版本和验收记录 |
| `../evasion-lab/EVASION-BASELINE.md` | 规避研究 Phase 0 基线扫描记录 |

## 改文档之前

- **路径被引用的文档只能改内容，不能改名或搬动**（源码注释只动注释、行数不变，类文件逐字节不变）：

| 文档 | 谁引用它 |
|---|---|
| `BUILD.md` | `.github/workflows/build.yml`、`build.ps1`、`lib/VERSIONS.md` |
| `LIVE-OPS.md` | TS 仓 `src/main/java/c2profile/Lint.java` |
| `WIRE-PROTOCOL.md` | `src/crypto.h` |
| `MATRIX.md` | `src/client_smb_extc2.cpp`（引 §6.3，节号不能重排） |
| `EVASION-ROADMAP.md` | `src/syscalls.cpp`、`src/syscalls.h`、`src/sleepmask_bofwin.cpp`、`udrl/ReflectiveLoader.c`、`tests/test_syscalls.cpp`、`tests/test_bofwin.cpp`（§13.2/§13.6/§13.11/§14） |
| `INJECTION-412.md` | `src/earlycascade.cpp`、`src/inject.h`、`src/inject_tier2.cpp` |
| `SLEEP-MASK-FEEDBACK.md` | `src/boff.cpp`、`src/gargleint.cpp` |
| `../stagers/README.md` | `.github/workflows/build.yml` |
| `../lib/VERSIONS.md` | `common.props`、`tests/test_keygen.cpp` |

- 跨仓引用：beacon 的源码/文档引用 TS 仓的 `TIER2-BATTLE.md`、`TIER3-BATTLE.md`、`OFFICIAL-COMPAT-LEDGER.md`；改路径前在两个仓按文件名搜。
- 交付链变了改 `LIVE-OPS.md` §0；新结论按日期追加到 `EVASION-ROADMAP.md` 末尾（或 history 摘要），不改旧节号。
