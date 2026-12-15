# docs/history：2026-09 的会话交接与写回

这里的 8 份文档是 2026-09 那几轮会话之间传的交接单和写回。2026-12-13 从 `docs/` 搬到这里，内容原样保留；只有三处小改：两个指向同目录文档的路径跟着搬动改了，`NEXT-FEEDBACK.md` 里一个空的代码块去掉了。

它们描述的台子——官方 4.9.1 的团队服务器（`.98`）、CrackSleeve、client jar overlay——已经被自编译的 TS 取代，那些机器和目录也不在了。现行的做法在 `../LIVE-OPS.md` 的 §0。

| 文件 | 它是什么 | 别处没有的内容 |
|---|---|---|
| `CMD117-X86-HANDOFF.md` | x86 cmd 117 排查的交接单（已结案） | §3“官方语义”的核对表 |
| `CMD117-X86-FEEDBACK.md` | 上一份的写回：对照实验、探针的结论、改了哪些行 | — |
| `CMD117-X86-DELIVERY.md` | x86 套筒交付的核对：spawn 出来的 x86 进程为什么跑的是官方的 DLL | — |
| `CMD117-X86-DELIVERY-HANDOFF.md` | 交付问题的交接单（已结案） | — |
| `CMD117-X86-DELIVERY-FEEDBACK.md` | 交付问题的写回：jar overlay 的做法 | — |
| `NEXT-HANDOFF.md` | cmd 117 结案之后，给下一轮会话的交接单 | — |
| `NEXT-FEEDBACK.md` | 上一份的写回：WinHTTP 的缺口、四项复测 | — |
| `SLEEP-MASK-HANDOFF.md` | x64 sleep_mask BOF 卡死的交接单 | §2“对象”一节：官方 4.9.1 sleepmask 对象的入口契约 |

同一轮的写回 `../SLEEP-MASK-FEEDBACK.md` 留在原来的路径，因为 `src/boff.cpp` 和 `src/gargleint.cpp` 的注释引用它。这些文档的结论汇总在 `../MATRIX.md`。

## 另外三份：首轮活测的分轮备忘

`r1_report.md`、`r2_report.md`、`r3_report.md` 是 2026-09-02 那一轮 x64 活测（`../LIVE-HTTP-X64.md`）的分轮备忘，原先只在工作区的 `tools/cs-agscript-mcp/scripts/` 下。2026-12-13 原样收进来，文件名没改——`LIVE-HTTP-X64.md` 正文按这个名字引用它们。同一目录的原始日志 `r1.log` 没有收进来，还在原来的地方。

| 文件 | 它是什么 |
|---|---|
| `r1_report.md` | 第 1 轮：命令逐条对照和 SOCKS 的实测报告 |
| `r2_report.md` | 第 2 轮：Headless 误停后恢复的续测 |
| `r3_report.md` | 第 3 轮：Host Profiles、生成期 syscall、sleep_mask 打开 |

## 2026-12-16 归档

- `EVASION-ROADMAP-full.md` — 原 `../EVASION-ROADMAP.md` 完整原文（按时间追加的战史；现行摘要版在上一级）。
- `MATRIX-2026-10.md` — 原 `../MATRIX.md` 完整原文。
- `LIVE-OPS-old-2026-09.md` — 原 `../LIVE-OPS.md` 的 2026-09 旧台子部分。
