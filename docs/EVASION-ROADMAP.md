# 前沿规避研究路线（已并入 main）

> 2026-12-16 提炼为现行结论版；按时间追加的完整战史（§8–§14 的逐轮日志）归档在 `history/EVASION-ROADMAP-full.md`。**源码注释引用的节号（§13.2、§13.6、§13.11、§14）保留，不要重排。**
> 现状速览：P0 基线与矩阵完成（`evasion-lab/EVASION-BASELINE.md`）；P1 Gen3 睡眠 x64 过线（1a RC4 旋转 + 1b 调用栈伪装，1c 免翻转判死）；P2 gate 25 SSN（method 0=API/1=direct/2=indirect，DR0–7 清零）；P3 bofwin 过线（jar rl0k 槽）；P4 image-backed UDRL / 私有堆 / own-exe 壳 / inject BOF / mutator 完成；Phase 5 未开工；x86 自 2026-12-06 起有 gen3-1a 睡眠掩码（无调用栈伪装/无 BeaconGate）；4.10+ BeaconGate/bMask/用户 sleepmask 对象已实现（见 TS 仓 `docs/ALIGN-4.13-PLAN.md`、`docs/OFFICIAL-COMPAT-LEDGER.md`）。
> raw-first（自研 stager、脚本外壳、staged 小壳）：自研 stager 与脚本外壳在用；staged EXE/服务 EXE/DLL 小壳自 2026-12-12 不再出货（导出走官方 Arsenal Kit），壳源码已随 `shells/` 移到仓外 `_components/shells/`。
> 仍未关闭：Phase 5；ETWti 采样；真机 EDR 实验室；HTA-exe 二进制安全落盘；`netbios.bin`、`reverse*.bin`；MemNT 式 PTE 直改；x86 调用栈伪装与 BeaconGate。
> 目录：§0 总原则 · §1 六层现状 · §2 Phase 0 · §3–§5 Phase 定义 · §6 借码清单 · §7 诚实边界 · §8–§12 Phase 1 战史 · §13 Phase 2/3 · §14 Phase 4 · Phase 5 · §15 x86 睡眠掩码 · §16 头页实测 · §17–17.2 自研 stager · §18 脚本外壳 · §19 小壳

## 0. 总原则

beacon 核心自研 + 外围接 Crystal Palace / TCG；社区借码不借约；每个阶段先有基线矩阵再改；验收看扫描器矩阵与六通道回归；不靠第三方 gate/掩码替代自有栈。

## 1. 六层现状（2026-10-03 基线自评，后续更新见上）

1. 加载/映射：自研反射加载器 + own-exe，后期 image-backed UDRL（§14）。2. 睡眠：Gen3 睡眠混淆（x64 1a+1b；x86 1a）。3. 执行：统一 gate 25 SSN + direct/indirect syscall。4. BOF/窗口：bofwin 掩蔽 + BeaconGate/bMask（4.10+）。5. 行为：Phase 5 未开工。6. 交付：raw-first 自研 stager / 脚本外壳；staged 导出交官方 Arsenal Kit。

## 2. Phase 0 —— 基线与度量

扫描器矩阵：Moneta、PE-sieve aggressive、Hunt-Sleeping-Beacons、BeaconEye、MalMemDetect、EtwTI-FluctuationMonitor、CFG-FindHiddenShellcode；工具在工作区 `tools/evasion-lab/`，基线记录 `evasion-lab/EVASION-BASELINE.md`。

## 3. Phase 1 —— Gen3 睡眠链（x64）

1a：RC4 旋转睡眠（.text/.rdata 加密 + 密钥流，~40 窗口，ev28 过线）；1b：调用栈伪装（ROP/栈链，ev29 过线）；1c MemoryBouncing 判死。

## 4. Phase 2 —— gate 扩容 + 反遥测

25 条 SSN；syscall method 0=API、1=direct、2=indirect（≤4 参走 v2 RA 链，更多走 v3 合成帧）；DR0–7 清零。详见 §13.2/§13.5/§14/§13.10。

## 5. Phase 3/4/5 —— BOF 掩蔽、加载器、行为

Phase 3 = bofwin（§13.11）；Phase 4 = loader 链（§14）；Phase 5 行为降敏（设计留档，未开工）。

## 6. 借码清单（收割顺序）

按需借官方/开源构件，不整体照搬（详见原文备份）：Sleep mask/栈伪装思路（CallStackMasker/Ekko 等）、gate/syscall（SysWhispers/Tartarus 思路）、UDRL 契约、Crystal Palace/TCG 生态。

## 7. 诚实边界

自研栈与官方实现不等价：不逐字节复刻、不保证所有官方 EDR 对抗面；扫描器矩阵是自有验收尺；EDR 实验未做。

## 8–12. Phase 1 战史（压缩）

- §8–§10：施工/二分/破案——1a 在 ev28（sleep 5，~40 窗口）过线（e6c6c2f/eb7fafa）；细节见 history。
- §11：1b ROP 调用栈伪装过线（ev29，96+ 窗口）；六通道首扫三雷修复（e9bdf45/c38ad2f/bacec11）。
- §12：Round 17 CFG 会战收官（626dd01→1d9d397）；Phase 1 最终收口 2026-10-04。

## 13. Phase 2 开工（2026-10-04）

### 13.1 wait-window 变体

首项落地（§12 入口①）。

### 13.2 gate 架构（设计定稿——2026-09-13 决策延续）

统一执行 gate（`src/syscalls.cpp/.h`，spec 在 `tests/test_syscalls.cpp`）：25 SSN；syscall method 0=API、1=direct、2=indirect（≤4 参 v2 RA 链，更多 v3 合成帧）；DR0–7 清零。

### 13.3 CFG 隐蔽原语

研究中；GFIDS/XFG 专轮否定结果关闭（§14）。

### 13.4 wait-window 验收

round 18（e1b3151→f52d46b）。

### 13.5 gate 扩容落地与间接编码会战

round 19（8128ee2→74786d0）：25 SSN 落地。

### 13.6 Round 22：x86 解崩 + gate 扩文件/令牌族 + B 通道

x86 睡眠掩码前身与 gate 扩容（07aa4b0）；x86 容量墙与后续 gen3-1a（§15）。

### 13.7–13.10 Round 23–26 摘要

link-spawn 定谳（后由 13.9 推翻：根因是驱动误用 link-only 调用）；D 通道补测（F 通道过线）；v3 合成帧 stub 注入族全参 RA 欺骗落地（943616f）。

### 13.11 Phase 3：BOF 期掩蔽（bofwin 引擎）

bofwin（`src/sleepmask_bofwin.cpp`，spec `tests/test_bofwin.cpp`）：BOF 执行窗口的掩蔽引擎；三重等价证明、槽容量墙；走 jar 的 rl0k 槽（§14.1–14.2）。

## 14. Phase 4 开工：loader 链（UDRL）

自研反射加载器契约 RE 完成（`udrl/ReflectiveLoader.c`、`docs/INJECTION-412.md`）；image-backed UDRL / 私有堆 / own-exe 壳 / inject BOF / mutator 完成。

### 14.1 默认墙不能砍；BOFWIN 改走 jar rl0k

2026-10-11（b1640ed）。

### 14.2 BOFWIN 收口

2026-10-11 晚（44f5471→8529030）。

### 14.3 P4 遗留战役

2026-10-11/12（e23932d→4f9da6f）。

### 14.4 P3 收官：真 BOF 准入矩阵 + watchdog 实路径

2026-10-13（4053d49→624d00b）。

## Phase 5 行为降敏（2026-11-09 设计定稿）

未开工；免翻转候选机制评估存档于 `history/EVASION-ROADMAP-full.md`。

## 15. x86 睡眠掩码：gen3-1a 落地（2026-12-06）

x86 gen3-1a 睡眠加密（RC4 覆盖 .data/私有堆，主线程 Sleep，无调用栈伪装；x86 映像 0x7e000→0x7f000）；A/B 活测旧构建 7/7 明文、新构建 10/10 恢复。无 BeaconGate/用户掩码对象路径。

## 16. 映射后的头页：擦还是换——检测器实测（2026-12-06，raw-first 3c）

头页实测结论与 3c 决策（不做 wipe；需要时按 host 做）见备份；用户 2026-12-07 定 3c 暂不动。

## 17. 自研 stager：HTTP / HTTPS × x86 / x64（2026-12-07，raw-first 4a）

`stagers/`（core/http/https/dns/pipe/bind/xor）；16 blob（HTTP/HTTPS × x64/x86 × 4 种子，~1.5–2 KB）；CI `udrl` job 编译+自测。

### 17.1 bind TCP、bind pipe、DNS（2026-12-08，raw-first 4b）

bind（x86/x64，服务端 listen/accept）、pipe（x86，CreateNamedPipeA）、dns（x86，DnsQuery_A TXT）；自测在 `stagers/selftest.py`。

### 17.2 `&encode(data, "xor", arch)` 的解码器（2026-12-08，raw-first 4c）

`stagers/xor.c`，参数序 data, encoder, arch；blob 零补到“序言+0x100”。

## 18. 脚本外壳：按种子生成，11 个官方模板删掉（2026-12-08，raw-first 第 5 步）

脚本外壳按种子生成、官方 artifact 小模板从 jar 删除；宏按行长折（TS 产品宏；行长 1023/续行 24）。

## 19. 自研 staged EXE / 服务 EXE / DLL 小壳（2026-12-08–09）

24 个小壳（EXE/服务/DLL × x86/x64 × 4 种子）曾验证通过；**2026-12-12 起不再出货**（导出改走官方 Arsenal Kit，jar 里 0 壳），壳源码已移到 `_components/shells/`，CI 不再构建/自测。详见 `history/EVASION-ROADMAP-full.md` §19。
