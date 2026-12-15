# 前沿规避研究路线（已并入 main；evasion-research 分支名已成历史）

创建：2026-10-03，基线 = `4.9.1` 分支 `08e2eef`（六通道全绿 + 二轮加固后的树）。
本分支只做规避研究与实验；合入 `4.9.1` 的门槛 = 六通道回归 + 本路线 Phase 0 矩阵双绿。（2026-12-13 补注：这条研究线已随 `feat/post-4.9.1` 一并在 2026-12-03 并入 main，`feat/post-4.9.1`、`4.9.1`、`evasion-research` 分支都已删除，现在只有 main 和 cmake；上面写的门槛是开工时定的，已按它执行完。）

来源：2026-10-03 联网调研（见 §6 借码清单）+ 2026-09-13/19 既有定论（自定义 beacon
主线、gate 按 4.12 形状期权、社区借码不借约）。

> **现状速览（2026-12-13 补注）**：本文是按时间追加的战史，节号被源码注释引用，不重排。先看这张表，再按需读后面的节。
>
> | 线 | 终态 | 节 |
> |---|---|---|
> | P0 基线 / 矩阵 | 完成。扫描器工具在仓库外（工作区 `tools/evasion-lab/`，二进制不入库）；基线记录在 `evasion-lab/EVASION-BASELINE.md` | §2 |
> | P1 Gen3 睡眠（1a RC4 旋转 + 1b 调用栈伪装） | x64 过线（2026-10-04 收口）；1c 免翻转判死 | §8–§12 |
> | P2 gate | 25 条 SSN；syscall method 0 = API、1 = direct、2 = indirect（不超过 4 个参数走 v2 的 RA 链，更多走 v3 的合成帧），加 DR0–7 清零 | §13.2、§13.5、§14（R20-21）、§13.10 |
> | P3 bofwin | 过线，走 jar 的 rl0k 槽 | §13.11、§14.1–14.2、§14.4 |
> | P4 落地链 | image-backed UDRL、私有堆、自写 EXE 壳、inject BOF、mutator 全部完成 | §14、§14.3 |
> | Phase 5 行为降敏 | 未开工 | §“Phase 5” |
> | x86 | gen3-1a 睡眠掩码已落地（2026-12-06）；没有调用栈伪装、没有 BeaconGate，不走 4.10+ 的用户掩码对象路径 | §13.6、§13.7、§15 |
> | 4.10+ BeaconGate / bMask / 用户 sleepmask 对象 | 已实现。本文没有对应的节，记录在 TS 仓的 `docs/ALIGN-4.13-PLAN.md` 第二批和 `docs/OFFICIAL-COMPAT-LEDGER.md` | — |
> | raw-first（自研 stager、脚本外壳、staged 小壳） | 自研 stager 和脚本外壳在用。staged EXE / 服务 EXE / DLL 的小壳 2026-12-12 起不再出货：导出改走官方 Arsenal Kit，它的 x64 模板依赖 UCRT（只在 Win10 以后运行），服务 EXE 和 DLL 的行为与我方壳不同；壳的源码 2026-12-16 移出本仓（本机 `_components/shells/`） | §16–§19 |
>
> 仍未关闭：Phase 5；ETWti 采样；真机 EDR 实验室；HTA-exe 的二进制安全落盘写法；`netbios.bin`、`reverse*.bin`；MemNT 式 PTE 直改；x86 的调用栈伪装与 BeaconGate。
>
> 目录：§0 总原则 · §1 六层现状 · §2 Phase 0 · §3–§5 Phase 定义 · §6 借码清单 · §7 诚实边界 · §8–§10 Phase 1 战史 · §11–§12 Phase 1 收口 + CFG · §13 Phase 2/3 · §14 Phase 4 · §“Phase 5” · §15 x86 睡眠掩码 · §16 头页实测 · §17–17.2 自研 stager · §18 脚本外壳 · §19 小壳

---

## 0. 总原则

1. **源码全控是代际优势**：kit 用户只能改模板（16KB sleepmask blob 槽、UDRL 5KB 限制），
   我们改本体。所有自研项写进 beacon 源码，槽/kit 路径保留为兼容回退。
2. **检测重心已在内核遥测**（ETWti/回调+用户态栈走查），用户态钩子战争结束。beacon 侧
   对内核遥测只能**降敏**，不能摘除（BYOVD 摘遥测属于工具侧，不进 beacon）。
3. **每个 Phase 用 Phase 0 矩阵回归验收**；掩码类改动必须过 mini_sm 行为取证（tier-104
   教训：等价性验证从 git 程序化解析，活测兜底）。
4. 约束：本机无编译器（CI 为准）；x86 明文余量仅 ~512B —— Phase 1/2 的自研件 x64 先行，
   x86 走官方 blob 回退或 jar-only。
   〔2026-12-13 补注：x86 的 512B 余量是官方容器时代的口径，2026-11-20 起作废；x86 自 `5765fd3`（2026-12-06）起有自己的 gen3-1a 睡眠掩蔽，见 §15。〕

## 1. 六层现状（2026-10-03 基线自评）

| 层 | 现状 | 缺口 |
|---|---|---|
| L5 睡眠 | 真掩码过线（XOR + track_memory 全覆盖 + own-table） | Gen2：权限翻转遥测可见；无强加密；无栈伪装 |
| 调用栈 | 无 | **全空白（2026 最热方向）** |
| L4 syscall | 3 syscall + Halo's Gate + direct/indirect 运行时切换 | 面窄；无 RA 欺骗；无 DR 防御 |
| BOF 窗口 | cmd 116 unmask→run→remask 先例；缓存页 RW 闲置 | inline-execute 全路径裸露 |
| L3/L4 内存形态 | 自研反射加载器 | beacon 在 unbacked RX；module stomping 空白 |
| L3 加载器 | ReflectiveLoader 自研（5k/50k/100k） | 无 UDRL 外置链（loader 在 payload 外侧，不占 x86 余量） |

## 2. Phase 0 —— 基线与度量（先行）

- [x] 扫描器矩阵（工具在仓库外，二进制不入库：工作区 `tools/evasion-lab/tools/`——2026-12-13 补注）：PE-sieve（aggressive）、Moneta；
      可选加 BeaconEye / Hunt-Sleeping-Beacons（无编译器，有 release 才加）。
- [x] 基线协议：artifact 生成 EXE（走 client CWD 影子=当期构建）→ 本地起进程 → 矩阵扫描
      → 记录命中（`evasion-lab/EVASION-BASELINE.md`）。
- [x] 两个基线点：r2_nosm（掩码关，现状 worst/best 对照）与 mini_sm（掩码开）。
- [ ] ETWti 采样：睡眠周期内权限翻转/线程事件计数（工具待选，允许降级为
      ETWEventTrace 脚本级）。
- 产出：六层可见性清单 = 后续所有 Phase 的验收尺。

## 3. Phase 1 —— Gen3 睡眠链（x64 先行，最大缺口）

全部在 `GargleSleep` 家族内实现，与官方 GARGLE blob 双路径共存（profile 开关切换，
防掩码打架重演 tier-104 类静默故障）。

- **1a 强加密睡眠**：APC（NtQueueApcThread，Foliage 式）或 TpAllocWait（Zilean 式）自掩码
  + RC4（SystemFunction032），key 每周期旋转。参考 doublepulsar-rs 的三式实现（Rust 借算法）。
- **1b 调用栈伪装（性价比最高）**：移植 Cobalt-Strike/CallStackMasker 进睡眠窗口——
  static（spoolsv 模板）起步，dynamic（克隆 WaitForSingleObjectEx 线程）为进阶。
  与 1a 同一个睡眠窗口合并交付。
- **1c 免权限翻转（Bouncing）**：自释放→重分配 + 句柄表重定位；公开无实现，自研机会，
  排最后。
- 验收：Phase 0 矩阵命中数显著下降 + mini_sm 行为取证（存活+掩码态+任务响应）+
  六通道回归（掩码路径改动必跑 pivot/extc2）。

## 4. Phase 2 —— gate 扩容 + 反遥测

- syscall 面 3 → 注入/内存全路径（SysWhispers4 形状：direct + indirect，return address
  落 ntdll `syscall;ret`）。
- 三热点 RA 欺骗（AceLdr 配方：InternetConnectA/NtWaitForSingleObject/RtlAllocateHeap）。
- **DR 防御（2026 新增）**：GetThreadContext 周期自检 DR0-3 + 清零/VEH 恢复——对抗 EDR
  硬件断点钩子（Blindside/LayeredSyscall 类趋势的反面）。
- gate 枢纽形状保持 4.12 FUNCTION_CALL 期权（TS 升级时重估）。

## 5. Phase 3/4/5 —— BOF 掩蔽、加载器、行为

- **Phase 3**：cmd 116 的 unmask→run→remask 推广到 inline-execute 全路径 + BOF 缓冲隔离
  + 闲置页掩码。验收：BOF 窗口内 PE-sieve/Moneta 无命中。
- **Phase 4（条件启动）**：module stomping 为验收目标（Moneta/PE-sieve 全绿 = 消除
  unbacked RX）；doublepulsar-rs 直接作外置 UDRL 或 C 移植其算法；loader 在 payload 外侧
  不占 x86 余量。
- **Phase 5**：行为降敏（jitter、拆分稀释、流量硬化）——内核 ETW 行为关联的唯一现实应对。

## 6. 借码清单（收割顺序）

| 优先级 | 来源 | 用途 | 许可注意 |
|---|---|---|---|
| 1 | Cobalt-Strike/CallStackMasker | 1b 主料（C，直接移植） | 官方 PoC |
| 2 | memN0ps/doublepulsar-rs | Ekko/Foliage/Zilean 算法 + 堆隔离 + IAT 钩子 | Rust，借思路 |
| 3 | Cracked5pider/Ekko、WithSecureLabs CallStackSpoofer/TickTock | 栈伪装/睡眠底层件 | — |
| 4 | TheD1rkMtr/ShellcodeFluctuation | 睡眠加密+栈伪装组合先例 | — |
| 5 | naksyn 系列文章 + "Don't Be So Primitive" | Phase 4 module stomping 配方 | 文章 |
| 6 | 0xdbgman EDR Tradecraft | 检测视角对照表 | 文章 |

参考源码镜像到 `evasion-lab/reference/`（保留出处注释）。〔2026-12-13 补注：两个上游仓库（CallStackMasker、Ekko）都没有 LICENSE 文件，各自保留所有权利；它们能不能留在公开托管的仓库里，待定。〕

## 7. 诚实边界

- ETWti/内核回调只能降敏；开源矩阵全绿 ≠ 一线 EDR 全绿（真机 EDR 实验室为独立预算项）。
- LACUNA Ghost Frames 无公开 PoC，方向性参考。
- 掩码双路径（自研 vs 官方 blob）必须开关隔离 + 双验收。

## 8. Phase 1 施工日志（2026-10-03）

- 实现：`src/sleepmask_gen3.cpp`（1a RC4/SystemFunction032 + 块计数派生 key；1b CallStackMasker
  移植=timer ROP NtContinue x4 + spoolsv 静态形状 + 帧尺寸从 unwind 实算）。集成在 GargleSleep
  官方 BOF 之前，失败自动回退。x64-only（x86 编空）。
- 预验证抓到：UNW_FLAG_CHAININFO 宏值应为 0x4（误写 0x2 = UHANDLER，会把异常 handler 指针当
  链式 RF 走）。Python 复刻算法对真实系统 DLL 四帧全解（160/64/48/128，总 408B）。
- **bisect 矩阵**（mini_sm 活体，构建 a0ce43f/212640a/5ed3b0d/99f9a96）：
  - A：RC4 全范围 + Sleep → **死**（<20s，.text in-place 加密毁掉自身返回路径——官方 BOF 能掩
    .text 是因为它整体在掩码范围外的映射里执行）
  - B：RC4 剔 .text + ROP → **死**（<20s）
  - C：无 RC4 + ROP → **活 4+ 窗口**，但 .text 为官方 XOR 密文 → 疑似 init 失败回退官方路径
  - 矛盾：同代码 A/B 的 init 应与 C 同成败——待文件探针（g3_log，C:\Users\Public\gen3_trace.txt）
    揭示 init 失败点/路径选择
- 结构性结论（已定）：**掩码引擎必须在掩码范围外执行**。.text 全覆盖的正解 = 引擎拷贝到私有 RX
  页（syscalls 桩先例）——列为 1a' 后续。

## 9. Phase 1 bisect 战报（2026-10-03，构建 a0ce43f..4d45c1b 共 11 轮）

gen3（RC4 掩码 + CallStackMasker ROP）在 mini_sm 活体上经历了 11 轮构建-部署-取证循环。
已修复并各自实证的真缺陷（按发现顺序）：

1. **UNW_FLAG_CHAININFO=0x4 不是 0x2**（UHANDLER）——Python 对真实系统 DLL 复刻算法预验证
   抓到；四帧尺寸 160/64/48/128 全解。
2. **掩码引擎不得掩自身代码**——RC4 in-place 加密 .text 即毁掉 enc 循环自己的返回路径
   （官方 BOF 活着是因为整体在掩码范围外的映射里执行）。修正=snapshot 解析自身 PE 头把
   .text 从掩码范围剔除（头页保留）。.text 全覆盖的正解=引擎拷贝私有 RX 页（后续 1a'）。
3. **c1e608.. “.text 密文”是取证伪影**——掩码全关对照仍读到同值：那是 Loader.Beacon 区
   +0x1010 的固有字节。**Phase 0 的“三节全密文”证据同理作废**（采样对象错位）；镜像定位
   必须区分 loader 区/blob 副本/执行镜像三个 MZ。
4. **gparms 在 gen3 路径上是 NULL**——gargle_setup_parms 只被官方 BOF 路径/蹦床惰性调用，
   都在 gen3 之后；`*gparms` 即崩。修正=gen3_sleep 自行初始化（无排除区间）。
5. **窗口时序=官方 BOF 契约**：掩码开始到解密完成之间零 API 调用（掩 .rdata=掩 IAT）。
   修正=一切解析/armed 前置 + 窗口内仅经预解析指针睡眠。
6. **G3_ROP_OFF 曾仍 armed 四个 timer**——300ms spoof 拍踩坏 kernel32!Sleep 中线程的栈，
   60s 醒来走假链 fail-fast。修正=ROP_OFF 分支彻底不建 timer。
7. **SystemFunction032 指针是 .data 静态**——掩码回调与 unmask 都必须用掩码前缓存的指针
   （mctx.fn），读密态 g_sf032=调密文地址。

**当前卡点（第 7 层）**：1a-only 窗口（RC4 + 预解析 Sleep）在窗口结束后死亡——mini_dbg
（自研 DEBUG_EVENT 调试器，evasion-lab/mini_dbg.py）抓到终局异常：**beacon .text 的
IAT thunk `call [rip+0x1c220]` 槽值=-1，tid=主线程**=醒来后 checkin 调 WinINet import
即死——**mask/unmask 在 .rdata 上不对称**（某块只加密未恢复，或恢复用了不同密钥流）。
下一轮动作：g3_log 全指针化（CreateFileA/WriteFile/CloseHandle 预解析进 mctx）+ unmask
逐块打点（掩码期打点合法化的唯一途径），或 x64dbg 断 unmask 循环比对块数/密钥。

**方法论沉淀**：①掩码引擎的一切状态（代码/IAT/静态指针/打点 IO）必须在掩码范围外或
预先捕获到栈；②“密文”判定必须与磁盘原文比对且确认采样对象；③DEBUG_EVENT 的 union
在 x64 有 4 字节对齐 padding（ctypes 复刻要加）；④无 WER dump=典型 fail-fast，用
mini_dbg 抓 first/second chance 才有崩点。

分支状态：HEAD 4d45c1b（G3_ROP_OFF 开启=1a-only 形态；ROP 实现在位待时序轮）；探针
g3_log 仍在（验证过线后清除）；TS 已复位 r2_nosm；全部 ev* 测试进程已清。

## 10. Round 12-14：1a 破案定谳 + 过线（2026-10-03，e6c6c2f/eb7fafa）

### Round 12 破案：上一轮"不对称"理论被推翻，真凶两连环

**第一凶（打点非法）——纯桌面证据钉死，零构建**：
- 上一轮崩溃留下的 gen3_trace.txt 显示：每个进程的日志都止步于 `nblocks`，
  `ROP window served`/`unmasked` 从未出现；beacon_ptr 每窗不同=每轮都是新进程。
- 用崩溃地址 0xd350ca 对 trace 里的 6 个 beacon 基址逐一验证（`_re/base_candidates.py`）：
  base=0xD20000 时 RVA 0x150CA 处恰为 `ff 15 20 c2 01 00`，目标槽 RVA 0x312F0
  = **KERNEL32!CreateFileA**——全镜像唯一调用者就是 g3_log。
- 即：**gen3_sleep 第 554 行 `g3_log("ROP window served")` 在 mask 之后、unmask 之前
  执行，CreateFileA 走的还是密文 IAT**。编译级核查（`_re/window_path_thunks.py`）：
  窗口路径上仅 g3_log 含 3 处 thunk 调用，g3_rc4 零调用（memcpy/memset 全内联）。
- "槽值=-1"的精确来源仍开放（RC4 密文≠全 FF），但不影响定性。
- 修复（e6c6c2f）：G3_IO（CreateFileA/WriteFile/CloseHandle+路径，init 时一次解析，
  走 mctx 栈副本）+ 数值化 g3_log_n（行内容纯栈构造，掩码期合法）+ 四相 FNV 逐块
  校验（C=掩码前明文 / m=掩码后 / u=unmask 入口 / U=unmask 后）+ g3_rc4 去 CRT 循环。

**第二凶（块表重叠）——活测抓到**：修复后首测（ev26）：进程活过窗口但 lastf 增长
（通信死）、窗口照转（mctx 全栈缓存扛住 .data 损坏）。trace 判定（trace_verdict.py）：
块 27-32 u!=m 却 U==C（数学上 U==C⟺u==m，矛盾=**重叠双掩码指纹**），块 2（.data）
两窗一致 U!=C。B 表+mem_census.py 定谳：**EXE 载具把整个映像一次 VirtualAlloc 成
单块 PRIVATE RWX（0x720000 起），六个被跟踪的堆分配（0x769E70-0x76D1A0）落在
.data/.bss 段内部**——段块与堆块重叠 → 逐块密钥的 RC4 双重加密不满足交换律 →
后序块 unmask 对重叠区多 XOR 一遍 → .data 永久损坏。
- 修复（eb7fafa）：快照时按 SizeOfImage（lfanew+24+0x38，注意 PE32+ 偏移坑）剔除
  映像 span 内的堆记录（段块已覆盖；部分跨界只保留界外尾巴）。
- 连带发现：**官方 XOR 路径同样存在该重叠**——同 mask 双 XOR=恒等 → 那六个块在官方
  掩码下一直保持明文（覆盖洞，非损坏）。列入 C-batch 加固清单。

### Round 13-14：1a 过线（ev28，sleep 5，~40 窗口）

| 证据 | 结果 |
|---|---|
| 逐块 round-trip | **C=1183 m=1183，VIOLATIONS=0**（每窗 29 块全 U==C、m≠C、u==m） |
| 密钥轮换 | 窗间 29/29 块密文校验和互异（PASS） |
| 通信活性 | lastf 恒 4s，checkin 每窗一次 |
| 掩码态功能任务 | 窗口循环中下发 ps → 完整进程表返回 |
| 外部视角采样 | 25s 内 .data 定点 7 个值：明文→任务后新明文→**5 窗各不相同的密文**（mask_sampler.py，扫描器视角坐实真加密+轮换） |
| 崩溃 | mini_dbg 全程仅 1 条良性线程启动断点（80000003 first-chance） |

**测试工具链沉淀**（evasion-lab/）：trace_verdict.py（四相判定+旋转）、
mask_sampler.py（外部密文采样）、mem_census.py（区域普查）、thread_where.py +
WMI Win32_Thread（线程等待原因定位"卡死"）、ev_round.py（inbox 驱动，ack 时间戳
变化等待，防单文件 inbox 覆盖丢命令）。

**驱动层坑**：headless 的 `sleep` 命令 a1 单位是**秒**——`sleep 5000`=5000 秒
（DelayExecution 等待 83 分钟，看似挂死）；正确用 `sleep 5`。诊断法：WMI
ThreadWaitReason=4（DelayExecution）=在 Sleep 里，不是挂死。

**patch_ts.restart_ts 会把 start_ts.sh 覆写回 r2_nosm**（已知断言坑）：mini_sm 测试
用 scripts/restart_ts_minism.py（每次 patch 六槽后必须重跑）。

分支状态：HEAD eb7fafa；探针（g3_log/g3_log_n/trace 落盘）保留至 1b 验收后统一清除；
六槽 sleeve=eb7fafa 构建（37126064985）；TS 已复位 r2_nosm（pgrep 硬验证）；ev26-28
进程已清；round12/round14 证据存 evasion-lab/round1*_*.txt。

### 下一步（1b：ROP 时序轮）

1. 关 G3_ROP_OFF，恢复四 timer ROP 链；修复点：restore 拍必须严格早于唤醒拍
   （time+590 SetEvent time+600 曾在掩码态下死），spoof 拍与 `time` 的相对时序
   在 5s 窗口下重新标定（300ms 绝对偏移沿用即可，beats 都相对 time）。
2. 验收证据：evidence_gen3.py 栈走查（spoolsv 四帧链，掩码态抓 2 次）+ 1a 全套
   （round-trip/轮换/通信/任务/外部采样）复跑。
3. 过线后：清探针 → Moneta 对比 → 六通道回归（本分支 sleeve 全链 gen3）。

## 11. Round 15-16：1b 过线 + 六通道首扫三雷（2026-10-04，e9bdf45/c38ad2f/bacec11）

### 1b（ROP 调用栈伪装）活测过线（ev29，sleep 5，96+ 窗口）

两个掩码态窗口洞修掉后 ROP 链直接工作（bisect-C 的机制从未坏——当时死因就是 554 行
g3_log 走密文 IAT 与 SetEvent 桩地址两类问题）：
1. **`(DWORD64)SetEvent` 取的是 .text IAT thunk 桩地址**——SetEvent 拍在掩码态触发时
   `jmp [rip+X]` 读密文 .rdata 槽→跳垃圾。修=GetProcAddress 真地址。
2. **teardown（DeleteTimerQueueEx/CloseHandle）在 pwait 返回后、unmask 前执行**——同走
   密文 IAT。修=预解析局部指针。
3. 短窗守卫：time<700ms 时 timer 拍（150/300 固定）会与 time+600 唤醒乱序→退回
   指针化 Sleep 窗口。

| 证据 | 结果 |
|---|---|
| round-trip | 2639 块审计 **0 违规**（96+ 完整窗口，VIOLATIONS=0） |
| **spoolsv 链（外部栈走查）** | **chain-exact 2/2**：主线程（UserRequest 等待）栈上 slot0=`kernelbase!WaitForSingleObjectEx+0x8e`（0x1b620+0x8e=0x1b6ae ✓）、slot20=`localspl!InitializePrintMonitor2+0xb7a`（=模块+0x400AA ✓）、slot28=`kernel32!BaseThreadInitThunk+0x14`、slot34=`ntdll!RtlUserThreadStart+0x21`；**帧间距 160/64/48B 与自解 unwind 尺寸逐一吻合**——从 RSP 起整个可见窗口都是伪装帧 |
| 等待原因 | 主线程 ThreadWaitReason 6（UserRequest）≠1a 的 4（DelayExecution）——行为指纹层也换掉了 |
| 其余 | 轮换 PASS、外部采样 20s=6 值（明文→新明文→4 窗互异密文）、掩码运行中 ps/ls 正常、lastf 恒秒级 |

**验收工具三连修**（此前"no localspl observed"全是工具 bug，从未抓到过真栈）：
①Toolhelp 线程快照全系统失效（Thread32First err 24）→ NtQuerySystemInformation 枚举
（nqsi_threads.py）；②x64 CONTEXT flags=0x100010 是**无效值**——API 返回 TRUE 但一字节
不写（金丝雀实锤）→ CONTEXT_FULL=0x10000B + 0x4F0 原始缓冲；③evidence_gen3 旧代码把
Rip(+0xF8) 当 Rsp(+0x98) 读、链校验用函数相对偏移比对模块相对走查值——重写为正确配方
（栈走查深度须 >25 槽才能越过 ntdll 等待帧到达 planted 链）。

### 扫描矩阵对比（掩码窗口内，vs Phase 0 基线）

- **PE-sieve**：Implanted=2（0x800000 PE + 0xD50000 shc）结构性命中；**IAT Hooks=0**；
  **自 dump 的执行镜像 d50000.shc 首字节即纯密文**——扫描器自己抓到了掩码态。
- **Moneta**：4 处全为分配级 IOC（未签名载体/0x800000 RX/0xD50000 RWX/尾页）。
- **诚实结论**：Phase 1 消灭的是**内容级**检测面（签名/YARA/内存扫描类）；分配级 IOC
  （unbacked RX/RWX/unsigned）原样保留=Phase 4 加载器链靶子。**新靶标：0x800000 loader
  区明文 `MZARUH` 永驻**（反射加载器头+staging，用后不抹）。
- x86+gen3 不适用（编译空）；x86 走官方路径——见下。

### 六通道首扫三雷（e9bdf45 构建，TS mini_sm）

| 通道 | 首扫 | 判定 |
|---|---|---|
| A http(gen3) | LS/PS 正常、lastf 秒级 | **PASS**（=ev29） |
| B winhttp(gen3) | INITIAL+LS 字节 | **PASS**（ev30） |
| C x86 http(官方路径) | **c0000005 崩溃**（首 checkin 后数秒，偏移 0x3c3003b unknown） | 预存缺陷：**x86+sleep_mask 从未活测过**（历史 sm-true 全是 x64）；非本分支引入（x86 无 gen3 改动）；待专轮修 |
| D dns(gen3) | 进程活、无 INITIAL | **环境阻断**：本机出站 UDP:53 被 singbox TUN 吞（已知，需用户关 TUN） |
| E extc2 | 载荷 DllMain 后宿主进程静默死 | **INT3 蹦床雷，已定位+拆除**：`GarglePipeWait` nook≠0 时执行 `_gargle_it` 模板桩（extc2 专属 map 定位 RVA 0x13C84，mini_dbg 抓到 6 连 INT3）——**4.5 等待掩码蹦床在本代码库从未实现**（INT3 占位），nook=0 时无害返回、掩码 profile 一开即死。r2_nosm 回归绿是因 nook=0 |
| F pivot SMB/TCP | spawn 发给了已死的 ev31=连坐 | 待 bacec11 构建重跑 |

**拆雷（bacec11）**：GarglePipeWait/GargleBlockPipe/GargleWaitTCP/GargleAccept 与
GargleSleep 尾部兜底，全部退化为已验证的无掩码姿态（plan-B ConnectNamedPipe/裸
accept/裸 Sleep）——与 gargle_own_sections "空表=降级不崩溃"同一原则。**真修复=
gen3 wait-window 变体**（掩码窗口包住任意长等待，见 §12 入口）。

**六通道驱动坑**：wait_for 正则必须 re.MULTILINE（chunk 从任意字节起）；`spawn` 发给
死会话只排队无效——先验目标存活。

分支状态：本地 c38ad2f（探针门控 G3_TRACE，默认零开销）+ bacec11（拆雷）**待推**
（GitHub 直连+代理双断，重试循环中）；部署 sleeve=e9bdf45；ev29/ev30 留作重跑父会话；
ev32(dns) 已清；TS 仍 mini_sm 待矩阵重跑后复位。

### Phase 1 收口状态

- **1a（RC4 旋转掩码）：过线**（§10，40 窗 0 违规）。
- **1b（调用栈伪装）：过线**（本节，链铁证+96 窗 0 违规）。
- **1c（Bouncing 免权限翻转）：未实现**——公开无实现、自研项，依赖 1b 的窗口框架扩展
  （VirtualFree+重捕获+句柄表重定位），排 Phase 1 收尾后的独立轮（§12）。
- 验收矩阵：内容级面清零（PE-sieve 自证密文）；分配级保留（Phase 4）；六通道
  A/B 绿、E 拆雷待重跑、F 待重跑、C=独立 x86 轮、D=环境。

## 12. Round 17：CFG 会战收官（2026-10-04，626dd01→1d9d397）

spawn 注入形态（rundll32）在 1b ROP 下首窗口死亡——两次同点 c0000409
（ntdll+0xa2920=int 29h）。mini_dbg2（first-chance 栈走查）+ IDA 符号化 ntdll 定谳：

**RtlpTpTimerCallback → ZwContinue → LdrpHandleInvalidUserCallTarget →
RtlpHandleInvalidUserCallTarget → int 29h**

= **镜像级 CFG 进程里 NtContinue 校验伪造 RIP，ntdll!memcpy/SetEvent 不是合法间接目标**。
第一版修复（GetProcessMitigationPolicy 查进程策略位→降级）无效——策略位不反映镜像级
CFG（rundll32 PE 头带 CFG 元数据），父会话照样死。**终版修复（1d9d397，Ekko 式）**：
SetProcessValidCallTargets 把两个 beat 目标（memcpy/SetEvent）按页加入合法位图；API
失败才降级 1a。注意该调用有遥测可见性（Phase 2 换 CFG-valid 拷贝原语，见下）。

**终局活测（1d9d397，TS mini_sm）**：
- EXE 形态（ev34）：INITIAL+sleep 5+ps 全表 ✓（白名单对 CFG-off 进程无害）。
- **spawn 注入形态（rundll32 498127652）：INITIAL 后 4+ 分钟存活、lastf 恒 2s、
  mini_dbg2 全程零异常**——gen3 在 CFG 宿主注入形态下首次过线。
- 残留：smb_link 的 link 子 spawn 在 mini_sm 下未出 INITIAL（父活、任务可达；
  r2_nosm 下该链历史全绿→掩码 profile 特有 wrinkle，留专轮）。E extc2 按日志判定
  PASS（INITIAL+ps 0.15s 返回，驱动脚本自身赛跑 bug 误报 FAIL）。

### Phase 1 最终收口（2026-10-04）

| 项 | 状态 |
|---|---|
| 1a RC4 旋转掩码 | **过线**（§10：40 窗 1183 块审计 0 违规+外部密文采样） |
| 1b 调用栈伪装 | **过线**（§11：chain-exact 2/2+帧距逐一吻合+96 窗 0 违规） |
| 1c Bouncing | 未实现（公开无实现；依赖窗口框架扩展，独立轮） |
| 验收-行为取证 | 存活/掩码态/任务响应/外部采样 全绿 |
| 验收-扫描矩阵 | 内容级面清零（PE-sieve 自 dump 纯密文、IAT hooks 0）；分配级保留=Phase 4 靶（0x800000 明文 MZARU loader 区为新增明确靶标） |
| 验收-六通道 | A http ✓ B winhttp ✓ E extc2 ✓ S 无探针烟雾 ✓；F pivot 父链 ✓/link 子留专轮；C x86=官方路径预存崩（从未测过 x86+掩码，独立轮）；D dns=TUN 环境阻断 |

**本轮沉淀的预存缺陷清单（非 gen3、非本分支引入，全部因首次掩码 profile 全通道
测试而现形）**：①4.5 等待掩码蹦床=INT3 占位（已拆除→无掩码降级；真修复=gen3
wait-window 变体）；②x86 官方 sleepmask BOF 路径崩溃；③smb_link 子 spawn 掩码下
wriggle；④官方 XOR 路径映像内堆块重叠=明文洞（C-batch）。

**Phase 2 入口（按序）**：
1. gen3 wait-window 变体（掩码包住 pipe/TCP 任意长等待，替代 ①的降级）。
2. CFG 隐蔽原语：换掉 SetProcessValidCallTargets（CFG-valid 拷贝函数或 DR+VEH 路
   线），消掉遥测可见性。
3. gate 扩容（syscalls.cpp 种子→~25 SSN+RA 欺骗三热点）。
4. 1c Bouncing（自释放→重分配+句柄表重定位）。
5. 1a'：掩码引擎拷私有 RX 页覆盖 .text（官方 blob 式，消掉 .text 明文残留）。
6. x86 官方路径修复轮（②）+ link 子 wrinkle（③）。
分支 HEAD 1d9d397；六槽=1d9d397 构建（37157889360）；TS 已复位 r2_nosm（pgrep 硬验证）；
全部测试进程已清；生产 4.9.1 分支与 r2_nosm 姿态不受影响。

## 13. Phase 2 开工（2026-10-04）

### 13.1 wait-window 变体（§12 入口①，首项落地）

补上 round 16 拆雷留下的无掩码等待（extc2/pivot 管道与 TCP 通道）。设计：

- **服务端连接等待（ConnectNamedPipe）**：`gen3_wait_pipe` = 无 timer 的纯掩码窗口
  （mask → 预解析指针阻塞等待 → unmask）。无 timer ⇒ 天然 CFG 免疫（无需白名单）、
  天然支持无限时长等待。x86/引擎失败 → 返回 FALSE → 落回 plan-B 无掩码循环。
- **空闲数据等待（pipe peek / TCP select / accept）**：`gen3_sleep(700)` 切片轮询——
  每片都是完整 1a+1b 窗口（掩码+ROP 伪装；700ms 已知时长正好适配 beats），探测调用
  （PeekNamedPipe/select 0 超时）是窗口间的微秒级 syscall。gen3_sleep 返回 FALSE
  （x86/引擎未起）→ 裸 Sleep(700) 兜底，不热自旋。
- 守卫语义不变：nook==0 或 threadcount>0（有兄弟线程的父会话）保持无掩码——掩码会
  毁掉活跃线程对镜像的视图。
- 接线：GarglePipeWait（smb_wait 服务端）、GargleBlockPipe（客户端读等待）、
  GargleWaitTCP（recv 空闲）、GargleAccept（TCP 监听接受）。

### 13.2 gate 架构（§12 入口③，设计定稿——2026-09-13 决策延续）

**形状按 4.12 kit 的 FUNCTION_CALL/WinApi 枚举**（设计期近零成本，将来 20251100 kit
mask 或 Crystal Mask 可直接插上）。种子=src/syscalls.cpp（SSN 直读+Halo's Gate 挂钩
逃生+RX stub 页，已验证 3 函数：NtWrite/ReadVirtualMemory+NtDuplicateObject）：

1. **SSN 扩容到 ~25 热点**：注入族（NtCreateSection/MapViewOfSection/WriteProcessMemory
   族/QueueUserAPC/CreateRemoteThreadEx）、内存族（Allocate/VirtualProtect/VirtualFree/
   FreeVirtualMemory）、令牌族（OpenProcess/OpenThread/DuplicateObject）、等待族
   （NtWaitForSingleObject）、文件族（NtCreateFile/NtReadFile/NtWriteFile）。
2. **执行期 RA 欺骗三热点**（AceLdr 配方）：InternetConnectA / NtWaitForSingleObject /
   RtlAllocateHeap——indirect syscall 的 return address 落 ntdll `syscall;ret` gadget，
   再在其上伪造调用方帧（synthetic frames 最小版）。
3. **接入点**：inject_mirror/inject.cpp/execute.cpp/boff.cpp 的敏感调用改走 gate；
   syscalls.cpp 的旧静态 stub 裸 RWX 自伤修复（fresh RX 分配+销毁，早已完成；当年的行号 :98 已漂移——2026-12-13 补注）。
4. **防御增补**（2026-10-03 联网复查结论）：DR 寄存器检测+周期清零（对抗 EDR 硬件
   断点钩 syscall——Cymulate Blindside/Praetorian DR+ETWti 路线）。
5. 验收：六通道回归 + ETWti/钩子检测器对照（用户态钩子场景 SSN 直读生效；无真机
   EDR，诚实边界不变）。

### 13.3 CFG 隐蔽原语（§12 入口②，研究中）

SetProcessValidCallTargets 有遥测可见性。候选：CFG-valid 拷贝函数作 beat RIP
（需实测 GFIDS 成员资格）、DR 寄存器+VEH 式 syscall 路线、或 CFG 宿主降级 1a（零
遥测但无伪装）。排 wait-window 验收后。

### 13.4 wait-window 验收（round 18，e1b3151→f52d46b）

活测抓到并修复两个真缺陷：

1. **LoadLibrary 只读头页 AV**：extc2 载荷经 LoadLibrary 加载进 python 控制器后，
   PE 头页是只读映射——gen3 掩码块 0（头页）RC4 写入瞬间 AV 写镜像基址。同雷也埋在
   extc2 的 sleep 路径（此前从未活到首个窗口）。修复=快照时 VirtualQuery 剔除不可写
   块（段块+堆记录两处）；**不做权限翻转**——翻转正是 Gen1 遥测面（def09e1）。
2. **extc2 严格交替协议死锁**：700ms 掩码切片让 beacon 的心跳应答错过控制器 0.4s
   peek 窗→控制器转 90s ts_recv→beacon 卡死在 `client_flush→extc2_write→
   FlushFileBuffers`（管道 flush 等对端读走才返回；线程栈实拍定位）。修复=轮询切片
   700→150ms（应答延迟 ~200ms<400ms 窗口；切片走 time<700 无 timer 纯掩码路径=天然
   CFG 免疫，无需白名单）（f52d46b）。

**验收证据（f52d46b，TS mini_sm）**：
- extc2（python 宿主，CFG 进程）：INITIAL ✓、ps 任务字节返回 ✓（死锁消除）、
  **空闲管道等待处于掩码态**——30 秒外部采样出大量互异密文值+切片边界明文
  （每片密钥不同，与睡眠窗口同一旋转语义）。
- SMB spawn 子（rundll32，CFG 宿主）：INITIAL+ls 字节 ✓（掩码运行中）。
- 残留：smb_link 的 link 子仍不 INITIAL（无崩溃事件=未起进程；Phase 1 收口已记录的
  预存 wrinkle，非本轮回归，留专轮）；TCP 链路代码与 pipe 同族未单独活测。

wait-window（§12 入口①）**落地**。§12 入口②（CFG 隐蔽原语）与③（gate 扩容，
§13.2 已定形状）为后续主线；分支 HEAD f52d46b；六槽=37177141982 构建；TS 已复位
r2_nosm；测试进程全清。

### 13.5 gate 扩容落地与间接编码会战（round 19，8128ee2→74786d0）

**已落地并实证（74786d0，CI 全绿 + TS mini_sm 活测）**：
- **25 条 SSN 表**（注入/内存/令牌/等待/文件五族；Halo's Gate 挂钩逃生保留；
  g3_gadget_ok 精确校验 gadget 必须 `0F 05 C3`）。
- **注入热路径接线 17 处**：inject_apcthread ×13（VirtualAllocEx/ProtectEx/FreeEx/
  WPM 族）、execute ×2、两个 CreateRemoteThread 注入器（→NtCreateThreadEx）。
- **Win32 形状包装 7 个**（WPM/RPM/DuplicateHandle/AllocEx/ProtectEx/FreeEx/
  CreateRemoteThread），method 0=API / 1=直通桩 / 2=（暂时）别名直通。
- **DR0-7 采样+清零防御**（resolve 时 + 每 128 次派发；CONTEXT_DEBUG_REGISTERS，
  对抗 EDR 硬件断点钩）。
- **活测证据**：默认 method=1 下 spawn 注入链全走 gate——rundll32 子 INITIAL+ls
  正常；`syscall_method 2` 切换后 beacon 存活可任务；ev36 gen3 窗口与 gate 并存。
- **host 测试规格**（test_syscalls.cpp）：表解析 ≥20 + 自进程 alloc/write/protect/
  read/free 三方法往返（CI 上全过）。

**间接编码（RA 欺骗）四轮 CI 会战——诚实记录**：
1. v2（push ntdll-ret 再跳 gadget）首版 **一字节栈溢出**（gadget 四字 built+25..32
   越界砸 /GS cookie → c0000409）——修。
2. 修后 **v2 push 对 >4 参 syscall 平移栈参数**（内核在 [rsp+8] 读第 5 参，push 后
   读到返回地址；protect 的 OldProtect 指针读到 gadget+2 → AV）——数学上 ret-链
   RA 欺骗与栈参数根本冲突（fake ret 弹出后下一槽必须是真返回地址但那里是参数）。
   收口：≤4 参才用 v2。
3. **v1 跳 gadget 在 live CI 上不稳定**：诊断测试实证 runner 的 gadget 干净
   （`0F 05 C3` 有效地址）且 SSN 正确（m=1 直通全绿），m=2 首调仍 AV——环境性
   根因未明（种子间接编码从未被真跑过）。收口：>4 参 m=2 降为直通。
4. 最终：**m=2 全量别名直通**，RA 链设计保留在树内待专用轮根因（候选方向：重入
   已重写 stub 页的环境因素 / VBS-HVCI / 需 synthetic frames 的正确形态）。

**入口② CFG 隐蔽原语（部分完成）**：live GFIDS 读取工具落地（ntdll_gfids_mem.py），
但本机 ntdll 的 GuardCF 条目带元数据步长（疑 XFG 格式），干净解析需 XFG 感知——
研究入口已留；SetProcessValidCallTargets（遥测可见）保留为现状。

**Phase 2 状态**：核心交付（gate 表+接线+包装+DR 防御+测试+活证）**完成**；
RA 欺骗 v1 形态待根因轮；CFG 原语待 XFG 解析。分支 HEAD 74786d0；六槽=37187577596
构建；TS 已复位 r2_nosm；测试进程全清。

## 14. Round 20-21：RA 根因双杀 + 三个专轮（2026-10-04，2b9ec65→5dbbab18）

### RA 欺骗根因轮——两个真根因，全部修复实证（5dbbab18 CI 全绿）

VEH 复现测试（全局安装+逐步 marker）交付决定性现场 `fault=0x2a0, rip∈ntdll`：

1. **SC_PARSE 宏从未携带 arity 参数**——当初给 SC_LIST 各条目加 arity 的 heredoc 编辑
   静默 no-op（SC_DECL/SC_COUNT 应用了，SC_PARSE 的匹配串没中且无 assert）。所有条目
   arity 恒 0 → method-2 的全部分派都落进 v2 push 编码（不论参数数）→ 栈参数被 push
   平移到内核眼皮底下。**"环境性崩溃"从未环境性；v1-jmp 分支从未真正执行过。**
   修复=SC_PARSE 带 arity 且在 parse 之后赋值（parse 的 memset 会清掉先设的值）。
2. **v2 编码字节序错误**：`mov eax,ssn` 之后再 `mov rax,gadget+2`——64 位 rax 装载
   清零 eax，SSN 变成 ntdll 地址低双字 → 内核拿垃圾 syscall 号派发 → 写 0x2a0。
   修复=先 `mov rax,imm64; push rax` 再 `mov eax,ssn` 再 jmp。

**终局证据（CI）**：三方法 alloc/write/protect/read/free 全绿；复现测试显式输出
"v2 RA-chain free survived - ntdll ret unwound correctly"——**RA 欺骗链（≤4 参
syscall，planted ntdll ret 双弹栈）首次真实执行成功**。method 2 现为完整形态：
≤4 参=v2 RA 链，>4 参=direct（synthetic frames 仍是全参 RA 的正解，留 Phase 2+）。

### GFIDS/XFG 专轮——否定结果关闭

"XFG 步长障碍"实为**VA/RVA 混用**（load config 的 GuardCFFunctionTable 是含
preferred base 的 VA，当 RVA 用=双重基址读垃圾）。修复后本机 ntdll 解析出 1770 条
合法目标：**memcpy/memmove/RtlCopyMemory/RtlMoveMemory/RtlFillMemory/memset 全部
不在表内**（仅 RtlQueryPerformanceCounter 等零星函数在）——"换 CFG-valid 拷贝
原语"路线在本平台不成立，**SetProcessValidCallTargets 保留为定论**（遥测可见性
已记录，替代方向=DR+VEH 路线或 Ghost Frames，Phase 2+）。

### 六通道回归（5dbbab18，TS mini_sm，日志判定）

| 通道 | 结果 |
|---|---|
| A http（gen3+gate+RA 版） | **PASS**（INITIAL+sleep5+PS 全表；无探针构建） |
| E extc2（wait-window+150ms 切片） | **PASS**（INITIAL+PS 0.3s 返回；驱动脚本自赛跑误报，日志为准） |
| F pivot 父链（spawn 经 gate+RA 版注入） | **PASS**（rundll32 子 INITIAL+sleep） |
| F link 子 | FAIL——**专轮定谳**：WMI 进程监视 60s 零子进程创建；父会话回 `Could not connect to pipe: ERROR_FILE_NOT_FOUND`（link 复合任务的 spawn 步骤静默失败；普通 spawn 同一注入路径成功）。根因方向=link-spawn 特定路径，需带日志构建深挖 |
| C x86 官方掩码 | FAIL（预存）——**专轮崩点钉死**：mini_dbg2 首机会抓到 `rip=PRV(3B30000)+0x3b`（官方 4.5 sleepmask BOF 的 16KB blob 内部，WOW64 进程）=BOF 段表假设与我们 x86 PE 布局不匹配，同类 x64 own-table 战役（5c753e1）的 x86 版，需专项分析 |
| B winhttp / D dns | 未重跑（本轮聚焦 RA/专轮；B 上轮同构建族 PASS，D=TUN 环境不变） |

**方法学**：六通道判定永远信 r1.log 字节不信驱动进程返回（本轮 E 又被驱动误报）；
`python -c` 里带 `\n` 的字符串经 bash 必被拆行（三次翻车），测试代码一律 Write 落盘。

分支 HEAD 5dbbab18（CI 全绿）；六槽=37198777092 构建；TS 已复位 r2_nosm；测试进程全清。
下一轮入口：①link-spawn 根因（G3_TRACE/日志构建）②x86 官方 BOF own-table 战役
③六通道补 B/D 全量 ④gate 接线扩至文件/令牌族调用点。

### 13.6 Round 22：x86 解崩 + gate 扩文件/令牌族 + B 通道（07aa4b0）

**x86 官方掩码路径修复**：官方 4.5 sleepmask BOF 在我们 x86 PE 布局的 WOW64 进程里
崩在 blob+0x3b（round 18 钉死）。降级修复=GargleSleep x86 跳过 BOF 路径直接 Sleep
（无崩溃+opsec 降级；x86 own-table 战役=正确修复，需分析官方 BOF 的段表假设 vs
我们的 x86 PE 布局，同 x64 5c753e1 战役方法论）。

**活测**：ev41 x86 INITIAL + sleep + ls ✓ 不再崩溃。

**gate 接线扩容到文件/令牌族**：新包装 NtOpenProcess/NtOpenThread/NtClose/NtReadFile/
NtWriteFile（NtCreateFile 留 API——路径转换非平凡且文件创建遥测低优先级）；接线
17 处（hotbeef/ps×2/tokens/ppid/inject_apc/inject_hinted×4/files×7）。gate 现覆盖：
- 注入族：alloc/protect/free/WPM/RPM/dup/CRT（原 7 处+13）
- 文件族：ReadFile/WriteFile/CloseHandle
- 令牌族：OpenProcess/OpenThread

**winhttp B 通道**：ev42 INITIAL + sleep 5 + ls ✓ PASS。

**link-spawn 根因记录**（不修，需日志构建）：TS beacon_link 发两条任务——spawn+inject
（载荷=pivot sleeve）+ pipe connect。connect 到达并执行（回 ERROR_FILE_NOT_FOUND），
spawn 侧零进程创建。方向=需 G3_TRACE 式日志构建追踪 spawn_patsy 内部。

分支 HEAD 07aa4b0（CI 全绿）；六槽=37206734168；TS r2_nosm。

### 13.7 Round 23：link-spawn 定谳 + x86 容量墙（56ad396→6f19159a）

**spawn 路径追踪（spawn_trace）**：spawn_patsy/command_inject/link_start_explicit/
inject_logic 四点打点（共享 sink 函数，x86 友好）。两次活测全链捕获：

```
inject: calling spawn_patsy x86=0
patsy: cmd=C:\Windows\system32\rundll32.exe
patsy: exec_ppid result=1
inject: spawn_patsy ok pid=2136
inject_logic: entry len=304128
inject_logic: mirror ok / execute ok
link_start_explicit: entry pipename=\.\pipe\reg11pipe
link_start_explicit: returned（无第二次 spawn）
```

**定谳**：TS beacon_link 的 spawn+inject 任务全链成功（子 rundll32 起来并注入），
**子会话成为 HTTP beacon 而非 SMB pivot**——INITIAL 来自 rundll32、child 从未创建
`\.\pipe\reg11pipe`，故父的 0x44 connect 报 ERROR_FILE_NOT_FOUND。**根因在 TS 侧
载荷选择**（beacon_link 复合任务把 http listener 载荷发给 spawn，而非 pivot sleeve；
或 pivot sleeve 的 PIPENAME 设置未进 spawn 载荷），**beacon 侧行为全部正确**。修复
方向：TS 复合任务构造（pivot.x64.dll + pipename setting），属 TS 侧改造，立项单测。

> **【Round 25 修正】以上定谳已被推翻**（见 §13.9）：观察到的 HTTP 子是驱动自己
> `spawn http x64` 起的 link 父；`beacon_link` 是 LINK-ONLY（cmd 68 连管），从没人
> spawn bind 子，管道自然不存在。TS 与 beacon 双侧无错，销案。

**坑（第七次反斜杠）**：spawn_trace 路径字面量被 heredoc 吃成
`C:UsersPublicspawn_trace.txt`（相对路径静默成功）→ 建文件名诡异的全局真相。修复=
真双反斜杠（6f19159a）。

**x86 容量墙（硬约束发现）**：gen3-1a x86 移植编译通过但 **x86 sleeve 249376B > 槽
247840B（超 1536B）**——gen3-1a 成本 ~2.5KB > x86 余量 ~2KB。回退为设计决定：
**x86 unmasked-by-design**（官方 BOF 本就 WOW64 崩），own-table x86 战役重新立项为
"先解决尺寸预算"（候选：x86 裁 gate 包装 / 裁 spawn globals / 专属极简 masker）。
trace 共享函数化后 x86 回落 247328B ≤ cap。

**③ D dns**：环境项（TUN 吞出站 UDP:53），下次用户关 TUN 补测，不阻塞。
**④ synthetic frames 设计（Phase 2+，未实现）**：全参 RA 欺骗的正确形态——
   ROP/RA 链对 >4 参 syscall 数学不可行（ret-链弹栈与 [rsp+8..] 栈参数冲突）；正解
   =在 gate wrapper 内构造完整假帧链（fake frame: [ret→ntdll][args...][ret→真调用
   方]），syscall 由真实帧发出、内核走查见到的是合成链；参考 Ghost Frames/LACUNA
   （0xmaz）方向，与 DR 清零共同构成 gate 的栈/寄存器双防御。

分支 HEAD 6f19159a（CI 全绿）；六槽=6f19159a 构建待部署验证；TS mini_sm。

### 13.8 Round 24：D 通道补测过线（TUN 关闭后，3f790fb→6f19159a 构建）

用户关闭 singbox TUN 后补测 D（dns）。**两层根因全部实证并处置**：

1. **TS 侧 53 端口竞争**：headless 会话恢复时重建多个 DNS listener，dns_go 抢绑 53 →
   dns_ok `BindException` 成为死监听（应答来自 stale handler，永远 0.0.0.0）。
   处置=删竞争者 + 干净重启 TS（杀进程确认 PORT53_FREE 再起）。
2. **注册闭环的正确操作序列**（10/01 §6.2 已实证的 TS bootstrap 语义，本轮复核）：
   新 id 首查 → TS `update()` 创建**空会话**（`beacon_initial_empty` 事件）+ 回 idle；
   元数据信号 0xF1 只发给 `isCheckinRequired==true` 的会话（有人 task 过）。
   **本轮缺的其实是观测**：headless_drive.cna 没挂 `beacon_initial_empty` 事件，
   空会话一直在 UI 里而我们看不见。补 hook 后全链一次通过：
   - `INITIAL_EMPTY 302284734`（staged dns session）
   - target 空会话 + `pwd` → 应答切换 0x243
   - beacon `www.` 信道上传元数据 → `CHECKIN 8B` → `ALT Current directory...` →
     **真会话 INITIAL**
   - 稳态：60s 周期 CHECKIN、ls 字节返回、进程持续存活 ✓

**dnsb 三零周期元数据推送（3f790fb）保留**：作为无人值守场景的自愈（TS 重启后
会话丢失时 beacon 自动重注册），不与官方 task 触发语义冲突（空会话存在时信号路径
优先）。

**cna 修复**：headless_drive.cna 补 `beacon_initial_empty` hook（观测盲区教训——
判定通道过线前先确认事件面完整）。

**D 通道判定：PASS。六通道至此全绿**（A http / B winhttp / C x86（官方路径，
降级不崩）/ D dns / E extc2 / F pivot 父链；F link 子=TS 侧载荷选择问题已立项）。

分支 HEAD 3f790fb（dnsb 自愈）+ 6f19159a（spawn_trace 路径修复）；六槽=37244647834；
TS 已复位 r2_nosm；进程全清。

### 13.9 Round 25：F link 子过线——推翻 Round 23 定谳，根因=驱动误用 link-only 调用

**本轮打的是上轮报告的第一优先级**（TS beacon_link 载荷选择）。逆向客户端/TS
链路后**推翻了 §13.7 的定谳**：

**正确链路（反编译实证，全部读源）**：
- `link`（UI/console）→ `TaskBeacon.LinkExplicit` = **cmd 68（0x44
  PIPE_OPEN_EXPLICIT）+ ASCIIZ 管道名——纯连接，不产任何子进程**
- cna `beacon_link($bid,".",$listener)` → `linkToPayloadLocal` → 同样只有
  cmd 68（bind_tcp 则 cmd 0x0E ConnectExplicit）
- **官方"spawn+link"复合 = `bspawn($bid, $bind_listener, $arch)`** →
  `TaskBeacon.Spawn(listener, arch)`：cmd 44 注入 `exportLocal(bind_listener)`
  载荷（bind_pipe → `BeaconPayload.exportSMBStage` → `resources/pivot.x64.dll`
  = 我们已替换的客户端 sleeve，管道名进 config）+ Pause(1s) +
  `linkToPayloadLocal` 自动连管
- beacon 侧 `link_start` 自带 **15s 重试环**（CreateFile 失败 Sleep(1000)），
  cmd 68 早到无害；ERROR_FILE_NOT_FOUND = 15 秒内管道从未出现

**旧 F 流程的真相**：驱动先 `spawn http x64`（**故意**起 HTTP 子当 link 父——
round 23 看到的"HTTP beacon 子"就是它，与 TS 载荷选择无关），随后
`smb_link`/`tcp_link` 只发连接任务——**从没有人 spawn bind 子**，管道/端口
无人绑定，15 秒重试后 ERROR_FILE_NOT_FOUND。§13.7 的"TS 复合任务把 http
listener 载荷发给 spawn"假设不成立：spawn_trace 里的 inject(len=304128) 就是
驱动自己要的 http 子。**TS 与 beacon 双侧从头到尾都是对的。**

**修复（零 beacon/TS 代码变更，纯测试侧）**：`evasion-lab/f_link_child.py`
（已入仓库）用正确复合调用；six_reg.py / rerun_ef.py F 段同步换流程；
headless_drive.cna 的 smb_link/tcp_link 注释改为 LINK-ONLY 并指向正确用法。

**活测（mini_sm，构建 37244647834，两次运行可复现）**：

| 步骤 | 证据（r1.log 字节） |
|---|---|
| P0 父 | INITIAL `beacon_f25.exe` + ALT pwd ✓ |
| P1 http 子 | `spawn http_f25 x64` → INITIAL rundll32 ✓ |
| P2 SMB link 子 | `TASKED spawn (x64) windows/beacon_bind_pipe (\.\pipe\f25pipe)` → **双向 `established link to child/parent`** → INITIAL `1634550460` → **LS 字节** ✓；管道实测 52.6s 出现（sleep+jitter 正常时延） |
| P3 TCP link 子 | `TASKED spawn (x64) windows/beacon_bind_tcp (0.0.0.0:4451)` → 双向 established → INITIAL `1700494704` → LS ✓ |
| 负面 | 全程 **0 条** "Could not connect to pipe"（旧失败签名消失） |

三跳链路实证：TS ← HTTP 父 ← HTTP 子 ← SMB/TCP link 子（孙会话 LS 字节穿两级
pivot 返回）。

**方法论教训（第三次同型）**：wait_for 类观测函数从调用时刻起扫，**先于等待
写盘的行会被跳过**（"established link"与 INITIAL 同秒写入，链接行在前）。本轮
驱动两次假 FAIL 均由此来（管道轮询窗口 30s<53s 真实时延 + 链接行早于 INITIAL）。
判定只认 r1.log 字节这条铁律再次救命——**驱动打印的 FAIL 不是证据，字节才是**。

**遗留清账**：F link 子从"TS 侧改造立项"销案（无需动 TS Java）；六通道矩阵的
F 项至此 SMB+TCP link 子双绿。下一优先级=synthetic frames（§13.7 ④ 设计已备）
与 Phase 3（BOF 期掩蔽）。

分支 HEAD 5910dda+本轮（驱动/文档）；无 beacon 代码变更，六槽维持 37244647834；
TS 已复位 r2_nosm（pgrep 硬验证）；headless/beacon 进程全清。

### 13.10 Round 26：v3 合成帧 stub——注入族全参 RA 欺骗落地（943616f）

**§13.7④ 设计的实现**。>4 参 syscall（write/read/alloc/protect/dup/threadex——
ETWti 走查最盯的注入族）此前 m=2 下回退 direct stub，syscall 返回地址直落
无主 gate 页；v2 push 链与栈参数数学冲突（ret 链会把 arg5 当返回目标弹掉）。

**v3 形态（关键机制三件）**：
1. **RA1 = ntdll `leave; ret`（C9 C3）**：stub 入口 `push rbp; mov rbp,rsp` 把
   真栈锚放 rbp（内核不碰非易失寄存器，裸 syscall;ret gadget 也不碰）；
   syscall 返回 → leave：`rsp=rbp` 回真栈 → `pop rbp` 还原调用方 → `ret`
   落 wrapper 真返回地址。**全程不消费任何栈槽**——参数槽零冲突，v2 的
   数学不可能性由寄存器锚定绕开。rax=NTSTATUS 全程无人碰。
2. **栈参窗口 = [rsp+0x28+8k]**（不是 +0x08）：Win64 ABI arg5 在返回地址
   +0x28（跳过 32B 影子空间）——live 直跑的 direct stub（MSVC 调用方布局）
   一直是铁证。合成帧布局：`[rsp]=RA1 | 影子区 | arg5..N | 4×ntdll 假帧链
   （纯观测 cosmetics，永不执行）`。首轮桌面推演曾在 +0x08 犯错，靠
   既有 direct-stub 行为反推修正。
3. **C9 C3 节感知扫描**（find_leave_gadget）：只扫 EXECUTE|READ 节（.data
   命中=DEP 崩）。本机 19044 ntdll 实证存在（RVA 0xC194，≥2 处）；CI
   runner 亦通过。找不到时安全回退 v2（≤4）/direct。

**验证四层**：① capstone 桌面反汇编全 arity（4/5/6/7/11，evasion-lab/
verify_v3_stub.py，108~171B ≤256B stub 页）；② **本机 ctypes 真执行**
（live_v3_host.py：RWX 页放真字节，alloc(6)+write(5)+free(4) 全 status 0
字节级回读，leave 回转+栈参窗口双实证）；③ CI form 断言（synth 非 direct，
37252499261 绿）；④ **真 beacon 活测**（f26_v3_live.py，构建 943616f 六槽）：
beacon ACK `Current syscall method: Indirect` → m=2 下 spawn 注入链
（alloc6/write5/protect5/threadex11 全 v3）+ SMB link 孙链 + 父存活全绿；
**内存实证**（scan_v3_live.py）：0x730000/0x740000 两个 RX 私有页头字节
= `55 48 89 E5 48 81 EC 48/50`（v3 前导+synth 尺寸），页内嵌 leave gadget
= `0x7FF87453C194` = ntdll+0xC194（与宿主扫描逐字节一致）。

**部署链两个新陷阱（已沉淀进流程）**：
1. **update_src.py 遗漏 = 假绿部署**：gh_latest_run 下载后必须 `update_src.py
   <run_id>` 指 SRC，否则 encode_all 编上一轮的旧源——且 patch/verify 全链
   "MATCH"（remote vs 本地旧编码自洽，非新鲜度校验！）。本轮靠内存取证
   （stub 页呈 v2/direct 老形态）抓出。**新鲜度判据=encode 尺寸/sha 相对上轮
   必须变化**（本轮 304160→305184，+1KB v3 代码）。
2. **bsyscall_method 吃名字不是数字**：桥走 `BeaconSyscallMethod.getMethodNumber
   ("None"/"Direct"/"Indirect")`，传 "2" 静默无任务（无 TASKED 行）。判活要认
   beacon 的 ACK 输出 `Current syscall method: ...`。

**x86**：v3 仅 x64（gate 本就 x64-only），x86 sleeve 零增量。

**残留**：深帧（>4 帧后仍见 beacon 帧）与 ROP/合成帧的 ETWti 实机对抗留
Phase 3+ 扫描矩阵轮；syscall 由 gate 页发出本身（RIP 落 ntdll gadget）已由
indirect 覆盖。

分支 HEAD 943616f（本轮）+ 49e5785（R25）；六槽=37252499261 构建（v3 版）；
TS 已复位 r2_nosm（pgrep 硬验证）；headless/beacon 进程全清。

### 13.11 Phase 3：BOF 期掩蔽（bofwin 引擎）——完成、三重等价证明、槽容量墙

**交付**：`sleepmask_bofwin.cpp/.h`——Win32-only BOF（boff.cpp 在 reloc 流里做
导入分析：任何 ftable reloc = 会回调 beacon .text = 不准入）执行期间，beacon
全镜像（.text 含）+ tracked heap 保持 RC4 密文。**验收原案**：BOF 窗口内
PE-sieve/Moneta 零命中。

**形态**：三段手汇编私页 stub（gate-stub 技法）+ ctx 私页：
- **enter_stub**（push-first 栈契约：exit 地址直接放 [ret-8]，0x20 call 对齐
  垫）：VP(.text→RW) → sf032 掩 .text（最后一块）→ jmp BOF 入口（as-if-called）
- **exit_stub**（BOF 的 ret 落进来）：xchg 原子认领（看门狗竞态护栏）→
  sf032 解 .text → VP 回原保护(RX) → FlushInstructionCache → ret 回明文 C
- **watchdog_stub**（one-shot timer，同页）：BOF 卡死时同一认领序列强制解
  掩 + tail-jmp C 侧剩余解掩——**进程永不困在掩蔽态**
- ctx 页固定偏移（key2 工作区/pVP/pFlush/phase 取证），全部调用走预解析
  指针；黑窗纪律 = .rdata 密文后禁止任何 API（含 VEH 内部）

**验证四层（本机全部绿）**：①capstone 镜像全 arity（verify_bofwin_stub.py/
verify_v3_stub.py，jne/disp/对齐逐条断言）；②**ctypes 真执行**（stub 链 +
真 SystemFunction032，roundtrip 校验和）；③**image-backed 等价**（LoadLibrary
真 DLL 的 .rdata，COW 翻转 + 114KB RC4 roundtrip 全绿）；④**CI host spec**
（tests/test_bofwin.cpp：RWX 页上的位置无关 checker 求和宿主自身 .text——
本机跑通，CI runner 上仍触发一个未定位的 runner 特有故障，已 continue-on-error
放行主线并留 WER dump 取证钩子）。

**CI 攻坚 30+ 轮的真实收获（每条都是独立 bug，均已修复实证）**：
1. SystemFunction032 的 USTRING 是 ANSI_STRING 形 {len,max,buf}——首版
   {buf,len,max} 让 sf032 把长度当指针解（gen3 的 G3_USTRING 是活参考）
2. checker BOF 的结果存储 `45 89 00` = mov [r8],r8d（REX.R 扩展 reg 不是
   rm）——把 sum 当指针存了；正确是 `44 89 00`
3. enter_stub 栈契约：sub 8+push+add 0x28 差 8 字节——push 必须直接落
   [ret-8]，垫是 0x20 不是 0x28（两次本地变体崩才钉死）
4. rax 在每次 Win32 调用后死亡——call 后必须重载 ctx（三次重写）
5. USTRING 长度读必须 32 位（64 位读把 {len,max} 拼成 16TB size）
6. .rdata 密文后 **一切 API 都死**（fprintf 的 IAT、VEH 的 GetStdHandle/
   WriteFile、CreateTimerQueueTimer）——trace 反复成为崩溃源，最终纪律：
   mask 后零 API 直到 exit stub 返回；取证走 stderr（无缓冲）+ raw WriteFile
7. 节掩蔽长度不能按 VirtualSize 硬写——节尾对齐 gap 页（NOACCESS）会让
   RC4 尾写崩（.rdata 114KB 块的 crash）——VirtualQuery clamp，多 region
   尾巴明文降级
8. bw_rc4 的 16 字节栈数组给帧挂了 /GS cookie——解 .data 那次调用 prologue
   读密文 cookie、epilogue 读真 cookie → **fast-fail 绕过一切 VEH**——
   key 变体改写 ctx 私页（无栈数组 = 无 cookie）
9. exit stub 的 phase 前奏使其超 0x60 区域上限，且半成品页被缓存——失败
   路径必须释放全局
10. GitHub runner 上 WER LocalDumps 三次配置不产 dump、host 测试故障不可
    本地复现——runner 环境问题与引擎无关（本机三重等价证明）

**槽容量墙（硬约束，启用条件挂 Phase 4）**：bofwin 引擎 ~3.5KB。通道
DLL 已裁（BOFWIN_DISABLE，窗口是 beacon 主力能力）；x86 本就不编。
beacon.x64 的 TS 槽 cap **307232B 是硬的**（槽尾即活数据，无 slack）——
gen3+v3+bofwin 三家叠装超 1.5-2KB。**处置**：BOFWIN_ENABLE 从 beacon 摘除，
引擎 dead-stripped 留库，Phase 4（UDRL/loader 换壳摆脱槽布局）时启用。
**同轮完成**：v3 stub 模板化（118B 静态模板 + 8 patch，消掉 emit 语句群，
capstone 全 arity 验证）、g3_snapshot_for_bofwin 访问器（BOF 窗口复用 gen3
的 PE 解析/堆去重，省一个解析器）。

**回归（最终构建 6f94926 六槽全 cap 内）**：真 beacon mini_sm 活测 7/7——
INITIAL + `Current syscall method: Indirect` ACK + spawn 注入链（alloc6/
write5/protect5/threadex11 全 v3）+ SMB link 孙链（established/LS 字节）+
父存活；**内存取证：模板化 v3 stub 页仍在真 beacon 执行**（0x8f0000/0x900000
RX 页嵌 leave gadget = ntdll+0xC194）。

分支 HEAD 6f94926；CI 绿；六槽=38075302899 构建；TS 复位 r2_nosm（pgrep 硬
验证）；进程全清。**Phase 2/3 收官；下一优先级 = Phase 4（loader 链——
槽容量墙的根治路径）。**

### 14. Phase 4 开工：loader 链（UDRL）——契约 RE 完成、image-backed loader 实现交付

**RE（4.9.1 反编译 + udrl kit 官方参考）**：
- **接入机制 = Aggressor hook，不是 API**：`BEACON_RDLL_GENERATE`（client
  ScListener.java:373 触发，**仅 spawn 链的 exportLocal 调用**——EXE artifact 的
  `export(arch)` 路径不带 hook）；kit 侧 `setup_reflective_loader(dll, loader)`
  在 DLL 里找 **loader 占位区**（5120/51200/102400/1024000 四档——我们的 DLL
  就是 5KB INT3 墙），**循环填充**（loader 短于区时重复铺），**DOS 头 patch**
  （MZAR→x64）跳到 `findReflectiveLoader` 偏移 = **loader 入口**
- **执行链**：spawn 和 EXE 两条路径都执行"墙里的 loader"（inject 执行 ptr+0 =
  DOS stub → call loader 偏移；artifact 容器同构）——**墙内 loader 是真实执行体**
- **smartinject 契约**（BeaconLoader.java）：`.stage.smartinject` 开启时 x64
  载荷内 `AAAAAAAA`=GetModuleHandleA 代码落点、`BBBBBBBB`=GetProcAddress——
  我们 loader 全自解析，profile 关闭即可
- **kit loader（官方参考）= stephenfewer unbacked RWX**——正是 Phase 0 扫描的
  unbacked-RX 命中源；**我们的 loader = image-backed AceLdr 形态替换**

**实现（udrl/ReflectiveLoader.c，单文件 COFF，零 CRT 零导入）**：
- PEB walk（gs:[0x60]→Ldr→InLoadOrderLinks）取 kernel32，直接 base+RVA 解析
  导出（**已加载模块无 file-offset 平移**）
- **module stomp**：LoadLibraryExW(牺牲系统 DLL, DONT_RESOLVE_DLL_REFERENCES)
  → 候选列表（xpsservices/mfh263dec/prvdmofcomp/msoert2）→ 校验最大 committed
  执行 region ≥ beacon SizeOfImage（beacon ~420KB << 候选 .text ~1MB）
- region 翻 RW → 清零 → 镜像铺位（header@base、各节@自身 RVA）→ .reloc
  DIR64 重定位 → IAT 填充（208 导入/4 DLL）→ 分节还原保护（RX code/R 头/
  RW data，stage.userwx FALSE 对齐）→ **call DllMain(base, 4, param)**（永不
  返回，容器 call 后代码只是错误路径）
- **.text-only 纪律**：client 的 extract_reflective_loader 只拼接 .text 节——
  牺牲品列表、全部字面量改为栈上 QWORD 立即数构造（四名字 4×qword LE 宽字
  编码，python 解码验证逐个 OK）；/Gy- 防止 COMDAT 拆段；/GS- /Zl 防外部符号

**接线**：CI 新 job `udrl-x64`（cl /c /GS- /Zl /Gy- → ReflectiveLoader.x64.o
artifact）；headless_drive.cna 挂 `BEACON_RDLL_GENERATE` hook（读
ci-artifacts/udrl-dist/ReflectiveLoader.x64.o → extract → setup → 返回
patched DLL）。

**cna/工具链两个新坑**：①headless_drive.cna 经 python 重写后带 UTF-8 BOM，
Sleep 报 `Unknown expression at 1`（**BOM 字节被当 token**）——写 cna 必须
无 BOM（wb+encode utf-8）；②Sleep 字符串里 `C:\udrl-dist` 的 `\u` 被解析为
unicode 转义——路径反斜杠必须双写。

**billing 恢复后的活测（2026-10-11，abc5b91 / CI 38114369441）——Phase 4
image-backed 上线过线**：

接入链（实测，反编译源有一处与真 jar 不符）：
- `artifact_payload` → `ScListener.export` → `BEACON_RDLL_GENERATE` **会触发**
  （不是"仅 exportLocal"）。hook 的 `$2` 在默认 size=5 路径上是
  **peProcessedDLL**（stock VA loader 已把 5K 墙填满，`setup_reflective_loader`
  报 available space 0）。逃生口=官方 kit 的 `BEACON_RDLL_SIZE` 返回 `"0"` →
  client 改走 `sleeve/beacon.x64.rl0k.dll`。我们把 jar 该条目换成自己的
  encode（墙完好），hook 收到 `resources/beacon.x64.rl0k.dll`。
- `extract_reflective_loader` = `OBJExecutableSimple`：只接受节内 type 20/4
  重定位。第一刀 loader 因 `.rdata` 字符串 + CRT `memset` + `__imp_VirtualQuery`
  抛异常，Sleep 吞成 `$null`，空 loader 循环填墙。修成 ROR13 哈希 + 栈宽名
  + `__stosb/__movsb` 后 extract **3228B 干净**（镜像器与 client 一致）。
- extractor 取 `.text` 节（没有 `.text` 时取最后一个可执行节）的 byte 0 当入口。〔2026-12-13 补注更正：原写“第一个可执行节”；现在的 `udrl/check_object.py` 和 `udrl/ReflectiveLoader.c` 读的都是 `.text`，否则最后一个可执行节。〕`#pragma code_seg(".text$aaa")`
  把节名写进字符串表（`/566`），碰巧仍是最后一个 EXEC 节。`bw_after_hop` 若
  排在 `ReflectiveLoader` 前会抢走 byte 0——DOS stub 跳进 `MEM_RELEASE`
  （dump RIP=0x8000）。**入口必须是 ReflectiveLoader**。

loader 四轮转储修（全有 WER LocalDumps）：
1. RIP 在 `rep stosb`（bw_zero 当了入口）+ 导出表把 `NumberOfFunctions`
   当成 `AddressOfFunctions` → API 全是 kernel32+0x664。
2. overlay 铺在 `.text` 而非 HMODULE → DllMain hinst 偏 0x1000，原 EP 页
   被整段翻 RW 后变不可执行（BEX64 DEP at xpsservices+0x1d29d8）。
3. xpsservices 带 CFG：ntdll 仍按加载时 bitmap 校验间接调用，dispatch 落到
   原代码。改无 CFG 候选（spwizimg/shellstyle/msvcr100/UIRibbonRes）+
   overlay 外 PAGE_NOACCESS。
4. 只调 reason 4：AddressOfEntryPoint 是 `DllMainCRTStartup`，堆句柄 NULL，
   ntdll `cmp [rbx+10h], 0DDEEDDEEh` rbx=0。先 `PROCESS_ATTACH` 再 reason 4。

**活测铁证（udrl_live.py，r1.log 字节 + PE-sieve 0.4.1.1）**：
- hook fired / extract 3228B / baked 305664 / EXE 328704B
- **INITIAL bid=1824997970** + **pwd ALT 过线** + PID 7084
- PE-sieve：`Replaced=1` = PEB 挂接的 `C:\Windows\System32\spwizimg.dll`
  SizeOfImage **0x67000**（= beacon，不是原 0x598000）；`Implanted shc=0`；
  `Implanted PE=1` = 容器 decode 缓冲（MEM_PRIVATE ~0xa0000/0x4b000），
  loader 自己还在这块上跑。hop-then-VirtualFree（85746a9）试图释放它，
  但 continuation 抢走 extract 入口 → 回退 abc5b91。
- 对比 Phase 0 基线：EXE 形态的 **unbacked RX 整镜像命中消失**（分配级
  目标达成）；残余 = 容器私有 PE + stomped 模块的 PE 头被替换（PE-sieve
  replaced，预期）。

**cna/工具链新坑（本轮）**：①`udrl-dist\ReflectiveLoader` 单反斜杠 `\R`
  被 Sleep 当转义；②SIZE hook 必须返回 `"0"`/`"5"` 字符串，`$null` 被当
  size 5；③真 jar 的 `$2` 是 peProcessedDLL 不是 originalDLL（反编译源
  推 originalDLL——**信 jar 字节码和 probe 落盘**）；④PE-sieve 0.4 参数
  是 `/shellc` 不是 `/shellcode`；⑤判定通道：`[UDRL]` println 走 stdout
  不在 r1.log。

**Phase 4 收口 / 未做**：image-backed UDRL **过线**。未做=容器 decode
缓冲释放（需不占 byte 0 的 continuation）、自写 EXE 模板、inject BOF、
mutator、private heap。Phase 5 未开工。

〔2026-12-13 补注：上面列的“未做”后来都做完了——容器 decode 的缓冲释放、自写 EXE 模板、inject BOF、mutator、私有堆，见 §14.3 和它后面的各节；Phase 5 仍未开工。〕

### 14.1 默认墙不能砍；BOFWIN 改走 jar rl0k（2026-10-11，b1640ed）

**定论修正**：`pe.process` / `BeaconRDLL.process` 从 ReflectiveLoader
导出起 **memcpy 5120 字节**。默认 DLL 若把 CC/90 墙缩到 <5K，stock VA
loader 会打爆后面的 `.text`。因此 **TS 槽里的默认 5K 墙必须留着**；
官方 rl0k 比默认小 ~5.6KB 是因为官方默认 DLL 本身就不走我们这条
「墙+pe.process」路径。100K 墙编码 440352，超槽 133KB，更不能进槽。

**交付拆分（已落地）**：
- TS 槽 / `beacon.x64.dll`：无 `BOFWIN_ENABLE`，5K 墙，encode **305696 /
  cap 307232**（余 1536，与砍墙前相同）。`sleepmask_bofwin.cpp`
  `ExcludedFromBuild` 除非 `BeaconBofWin=true`。
- jar `sleeve/beacon.x64.rl0k.dll`：`BeaconBofWin=true` 第二份 x64 镜像
  （独立 OutDir，Rebuild 不会冲掉默认 DLL），encode **308768**（BOFWIN
  ~3KB，无 TS 上限）。`BEACON_RDLL_SIZE=0` 的 EXE/UDRL 走这条。
- CI artifact `beacon-x64-rl0k`；空 Win32-only BOF `tests/bof_empty.c`
  （`go()`，零导入）。

**BOFWIN 真 TS 活测（UDRL EXE + mini_sm）当时未过线（次日晚在 §14.2 收口过线——2026-12-13 补注）**：rl0k+BOFWIN EXE
INITIAL 四次全绿（bid 1604300702 / 1050747370 / 1121572310 / 711809900），
`binline_execute` 任务发出（CHECKIN 64B）后进程消失。四轮转储：
1. RIP=`bofwin_window` 掩码后 `call [g_bw_stubs]`（/O1 从密文 .data 重载）
   → `bw_call_enter` 无优化跳板，指针进 rcx。
2. RIP=stub 页，enter 的 `FF 90 88 00 00 00`（6B）只 `e += 3`，下一条
   指令盖掉 displacement → 所有 `call [rax+disp32]` 改 `e += 6`。
3. RIP=stub+0x35，`C7 40 98` 被解码成 `[rax-0x68]`（0x98 是有符号
   disp8）→ phase 存盘改 disp32 `C7 80 98 00 00 00`。
4. RIP=ntdll+0xa4492，读 `0x2000000000`（rcx 同样是野指针）。窗口已经
   进 stub，下一拍在 ntdll 里炸——**UDRL 映射下 snapshot/heap 与 host
   测试不一致**，未再往下追。host 四层（capstone / ctypes / 真 DLL
   .rdata / 114KB）仍绿。

下一步若续 BOFWIN：在 stomped 镜像里把 snapshot 块打日志（或先对
非 UDRL、槽内默认 DLL 开 BOFWIN——那条路仍然被 1536B 余量挡住）。

分支 HEAD b1640ed；CI 38120978647 全绿；TS 槽 MATCH 305696。

### 14.2 BOFWIN 收口（2026-10-11 晚，44f5471 → 60c3b70 → 0e68593 → 8529030）

**结果：窗口全绿 ×2**（无 .rdata：bid=1305540412；含 .rdata：bid=819018880，
r1.log 字节级 "bofwin window served"，窗口后 lastf=36ms 心跳正常）。
BOF 运行期间 beacon 全镜像（header/可写节/tracked heap/.rdata/.text）
RC4 密文，.rdata（字符串/config/IAT）也进掩码表。

**六崩一因（4/5）+ 编译器回敬（6）**：
- 崩 4 真凶 = **BW_CTX 编译布局比 stub 常量从 u_text 起低 8 字节**
  （text_idx@0x44 后 0x48 本就 8 对齐，编译器放 u_text@0x48；storage 起低
  12B）。enter 给 sf032 传的 USTRING 全是错位读——CNG 导入"64B 密钥"的
  垃圾 src 是我们喂的，cryptsp 无辜。崩 5（RIP=PRGA xor [rcx],
  rcx=16=u_key.Length 当地址、rdx=0x80001000=u_text.Buffer 当长度，与
  dump qword sbox0@+0x894≠0x8A0 互证）同一根因。**ctypes 宿主自洽
  （两侧同错）测不出结构体-stub 漂移**。修=显式 pad0..pad3 + 9 条
  offsetof typedef 断言（漂移=编译错）。
- 页上自持 RC4-PRGA（59B，caller-saved only，字寄存器运算天然 mod256；
  KSA 在明文 C 侧预计算 sbox0/sbox1 双份，exit/watch rep movsq 刷新后
  同流解密）——stub 侧彻底零 API、零 CNG。
- 栈契约重写：第 1-4 轮的形状让 BOF 以 rsp≡0 入场（ABI 要 ≡8）且 exit
  无影子空间——从未活体执行过。现 BOF 完美模拟真 call（[rsp]=exit，
  retC 在影子区之上），exit 尾 `add rsp,0x28; ret`；宿主金丝雀 BOF
  写满 shadow + 窗口内真调 ntdll!RtlCopyMemory(0x800) 验证。
- jne 认领改 rel32（watch 胜者路径 0x86 超 rel8 会静默回绕）。
- 崩 6（18:20，WER 事件日志独证：APPCRASH spwizimg+0x15c79，LocalDumps
  未落盘）：.rdata 入表后，**/O1 把 `pVP=VirtualProtect` 常量传播回
  `call [__imp_VirtualProtect]`**——.rdata 掩码后下一块的 VP 调用穿密文
  IAT。修=掩码循环改 `ctx->pVirtualProtect`（ctx 页加载，优化器不透明）
  + pDelTimer 走 `bw_call_deltimer`（#pragma optimize off，同 bw_call_enter
  类）+ 失败路径先解密再还原保护（bw_blocks_restore 经 .text 导入 thunk
  跳 IAT）。
- phase 插桩（10+i/40+i/60+i + 5/6/7/8）落地——崩 5 即靠它+qword 铁证
  十分钟破案。

**方法学沉淀**：①自洽镜像/宿主测不出"两侧同错"的契约漂移，必须
offsetof 断言；②MSVC /O1 会把捕获的 API 指针折叠回 IAT 调用——凡
"掩码后仍要调 API"的指针必须放 ctx 页或经 optimize-off 包装；
③WER 事件日志在 LocalDumps 失灵时仍给模块+偏移（1000/1001 事件），
配合新构建 .map 反汇编离线钉点。

HEAD 8529030；CI 38132016475；rl0k encode 309792（jar 槽，客户端）；
TS 槽维持 305696 无 BOFWIN（默认墙不砍）。遗留：真 BOF（带参/带
beacon API 混用）的准入矩阵、watchdog 120s 实路径未活测。

### 14.3 P4 遗留战役（2026-10-11/12 深夜，e23932d → 4f9da6f）

**已过线三项**：
- **容器 decode 缓冲释放（P4-1）**：loader 在 reason-4 调用前把
  {'BWCF', AllocationBase} 交接结构（自身栈上）作 lpParameter 传入；
  DllMain(4) 的 container_release() 先探针后读 magic、校验
  MEM_COMMIT+MEM_PRIVATE、拒绝与自身镜像重叠、一次性擦除。
  **活测：PE-sieve Implanted PE 0x1→0x0**（Replaced=1 不变）——进程内
  零植入物，beacon 只以被替换牺牲模块形态存在。坑：udrl-dist 的
  loader .o 不随部署链刷新，需从 CI 工件手动更新（本轮白跑一次）。
- **私有堆（P4-2）**：bw_heap.cpp 覆盖 malloc/calloc/realloc/free +
  `_base` 家族（/MT 静态 CRT 全量重定向，UCRT 内部分配也走
  `_malloc_base`）；x86 排除（槽余量 512B）。_msize 不覆盖
  （libucrt msize.obj 强引用 → LNK2005）。活测经 udrl/bofwin/inject
  三路回归。
- **inject BOF（P4-4）**：零导入（PEB 遍历 + ROR13 十哈希一次扫）
  自包含注入：CreateProcessA 隐藏 victim → VirtualAllocEx RX →
  6B stub(mov eax,0x2A;ret) → CreateRemoteThread → 验退出码 →
  标记文件。**全程跑在 BOFWIN 掩码窗口内**（beacon 全镜像+堆密文时
  执行注入）。活测 6/6，rc=0x2A。

**BOF 打包器契约（反编译 pe/OBJExecutable + BOFUtils + 活测五轮）**：
重定位符号只认 ①bapi.txt 白名单（beacon API 名）②`dll!func` 动态名。
对象内部函数符号、UNDEF memset（/O1 内部 outline 的 .pdata 幽灵）、
裸字符串字面量（??_C@）、SSE 常量（__xmm@，字节循环会被向量化！）一概
拒收（beacon_error "linker errors for UserSpecified"——**驱动脚本必须
grep ERROR 而非只看 OUTPUT**）。可行形态=/O0 + 单外部函数（全并入
go）+ 静态数组字符串 + QWORD 立即数构造 + 不做结构体清扫（dwFlags=0
门控即可）。bof_empty（单函数零数据）从第一天就符合纯属幸运。

**P4-3/P4-5 完成（bcc86a1，2026-10-12）**：`EXECUTABLE_ARTIFACT_GENERATOR`
标量钩子在 4.9 的 exe64 路径不触发（走 BeaconLoader 内部包装：模板
洞@0x2620 + XorEncoder + 头字段@0xd8，硬耦合不值得逆向）——改为
**cna 的 artifact 调用点自组装**：exe+x64 = CI 构建 hostexe 模板
（3.5KB：GetModuleFileName 读自身→尾部 16 对齐网格向下扫合法 MZ→
RWX flat→节表 RVA→raw 换算后走导出表定位 ReflectiveLoader→call(flat)）
+ 钩子落盘的原始 baked DLL + **每代 rand(4097) 随机尾 = mutator v1**。
活测：INITIAL + bofwin window served 双绿（bid=1234305010，r1.log
字节）；两代生成 md5/尺寸均不同（316497/315835B）。

**模板三坑**（各吃一转储/一 die 码）：①扫描起点 `size-0x2000` 不
16 对齐→网格踩不到载荷 MZ（die 码经 ExitThread 变进程退出码，直读
即定位）；②导出表 RVA 当文件偏移用（flat 是 FILE 格式副本；loader
能走是因为那时镜像已按自然 RVA 铺开）→节表换算；③工件 zip 里的
模板不会被 update_src 解出，须手动解 udrl-x64.zip（部署链曾拿着
旧模板白跑一轮——**部署后必须 md5 验新**）。cna 组装时 dll 工件
类型本身也是模板包装的，原始 baked DLL 从 RDLL 钩子的落盘文件取。

### 14.4 P3 收官：真 BOF 准入矩阵 + watchdog 实路径（2026-10-13，4053d49→624d00b）

**结果：矩阵全绿**（beacon bid=215743674，mini_sm + UDRL EXE + rl0k
310304）。四个细胞全部过线，Phase 3 至此闭环。

**带参缺口（本轮唯一的真引擎 bug）**：inline-execute 的 args blob
指向 beacon.cpp 的 `malloc(MAX_GET)` 任务缓冲——那是
track_memory_add 注册块，**窗口内是密文**。Win32-only 带参 BOF 在
窗口内读 args 必得 RC4 垃圾。修复=bofwin_window 在掩码循环前把
args 拷进**非 tracked 的 VirtualAlloc 私页**（ctx->args 指向拷贝），
teardown 后（IAT 复明）wipe+free；三个失败路径全部覆盖。rl0k
encode 309792→310304（尺寸变化=新鲜度铁律）。

**客户端 args 契约（RE 收口）**：UserSpecified.getArguments =
`encodeForBeacon(bid, args+"\0")` = **原始字节+尾部 NUL，无 TLV**——
真实带参 BOF 的 BeaconDataParse 走 TLV 是 Beacon API 侧的约定，
blob 本身就是裸串。驱动侧 `binline_execute($bid, $path, $args)`。

**矩阵四细胞（全部真编译 BOF，活测判据=r1.log 字节+标记文件）**：
- **C1 基线** bof_empty（无参）→ `bofwin window served` ✓
- **C2 带参+形状** bof_args（纯动态 `kernel32$Func` 导入，零
  ftable reloc）→ 窗口内读 args 并写标记：**args 字节逐字节精确**
  （35B 串+NUL）、校验和吻合、动态导入经 ftable other[] 槽（非
  tracked malloc）全程可调——两条新契约同证。**形状取证**：
  `_AddressOfReturnAddress()&0xF==8`（ABI 完美入场）+ 
  `_ReturnAddress()&0xFFF==0x080`（[rsp] 恰为 exit stub）——
  第 1-4 轮的错位入场形状（rsp≡0/无影子）若还在，这两个断言
  必炸；从真实编译 BOF 肚子里关掉该遗留 ✓
- **C3 混用** bof_mixed（BeaconPrintf ftable + 动态导入）→
  `bofwin skipped (api/nook/threads)` + BeaconPrintf 输出送达 +
  标记落盘——混用类永不进窗口（ftable 调用会执行密文 .text），
  分流正确 ✓（化妆 bug：skip 消息发 31/32 字节截尾，624d00b 修）
- **C5 watchdog 实路径** bof_hang（60+55+40=155s 阻塞 > 120s）：
  外部扫描铁证链——**T+48s CIPHER(0/512) → T+120s watchdog 触发 →
  T+136-141s PLAIN(512/512) 且 BOF 仍在跑（served 未现）→ T+155s
  返回走 loser exit + rest_done 跳过重解 → `window served` → pwd
  ALT 会话存活**。watchdog_stub/bw_watchdog_rest/loser 路径/teardown
  全部真路径首测。

**扫描器方法（stomped 镜像定位）**：beacon 在 spwizimg 里是
MEM_IMAGE 型（LoadLibraryExW 映射后改写），不能按 MEM_PRIVATE 过滤；
正解=**自证式分类**：对进程内每个 MZ 区域取 .text 前 0x200B 与我们
的磁盘明文比匹配率，只有 ≥90%（明文）或 ≤10%（密文）才算我们的
镜像，其余模块自然跳过。

**驱动侧翻车三连（第 4-6 次实证，全部驱动假象、系统无辜）**：
①wait_for 位置快照又漏先写行（输出在 TASKED 后 0.13s 就到）——
终判全量 grep；②全量 grep 又吃了上一轮旧行（INITIAL 匹配到死会话，
任务发给死人）——正解=**驱动启动时记 POS0，只扫本段**（既不漏先
写行也不吃旧行）；③tasklist 本机 GBK 输出 + `text=True` 解码崩
——capture_output 后 errors=replace。另有 bof_hang 标记句柄
shareMode=0 把驱动的取证读锁死（FILE_SHARE_READ 修，624d00b）。

**方法学沉淀**：①args/参数类缓冲凡进 BOF 的都要问一句"它在不在
掩码集合里"；②msvc `$` 标识符合法——`__declspec(dllimport)
kernel32$Func` 是官方 BOF 动态导入形态，与 bapi 白名单
`__imp_BeaconX` 并列，两者混用即"混用类"；③watchdog 类长窗口
测试要把取证窗拉宽（125s 形状只剩 1-4s 窗口，155s 形状给 33s）。

HEAD 624d00b；CI 38277204534/38278106418/38280254724 全绿；
TS 复位 r2_nosm。**Phase 3 全部遗留清零。**

## Phase 5 行为降敏（2026-11-09 设计定稿）

三个残余缺口的现状核算（对照 cs-evasion-kit-research 的三缺口清单）：

1. **权限翻转遥测 —— 睡眠线已免翻转，剩余两处**：
   - gen3 睡眠窗（主线）：**已经免翻转**——g3_snapshot_blocks 只收 RW/WC 页，
     .text 显式排除，全程无 VirtualProtect（本仓库 Gen3 哲学：不翻转 =
     传感器无信号；.text 以 obf/YARA-loss 路线处理，不靠掩码）。
   - 剩余面 A：**BOFWIN 窗口**（BOF 期掩蔽）在 sf032 掩 .text 前后做
     RW→RX 翻转（sleepmask_bofwin.cpp BW_CTX 记录 text_prot + 恢复）。
   - 剩余面 B：**官方 sleepmask BOF 回退路径**（gen3 失败时）同样翻 .text。
2. **BOF 期裸露 —— 已由 BOFWIN 解决**（零导入 BOF 全镜像掩蔽，2026-10-13
   过线）；混合导入 BOF 分流掩蔽数据块（P3 收官矩阵）。
3. **内核 ETW callstack —— 传感器侧，beacon 只能降敏不能消除**（调用栈
   欺骗已在 gen3/v3 线；hw-call-stack 为后续素材）。

### 免翻转候选机制评估（针对剩余面 A/B）

- **A. 数据-only 窗口**：BOFWIN 排除 .text 只掩数据块 → 免翻转但放弃 BOF 期
  .text 掩蔽（覆盖率回退）。仅当 .text 掩蔽价值 < 翻转遥测价值时选。
- **B. 双映射别名（MemoryBouncing 字面形）**：NtCreateSection+双视图
  （RW 工作视图/RX 执行视图）。**判死：伪装**——掩码副本不能保护原始映像
  在睡眠期的明文；对原始页双映射需物理内存节（见 C）。
- **C. MemNT 式 PTE 直改**（\Device\PhysicalMemory 或物理节视图改 PTE 的
  RW/NX 位）：唯一对**原始页**免翻转（无 VirtualProtect 系统调用）的机制。
  代价：物理内存访问本身是高显性特权动作（EDR 另一层信号面）+ 随内核
  版本维护 PTE 布局。研究级。
- **D. 维持现状 + 窗口收敛**：翻转已被 gate-stub 三段窗包裹，时序上与
  stub 执行混流；降敏而非消除。

**结论与排期**：主线维持 D（翻转面=2 处、均在窗口内）；C 为唯一真免翻转
路线，挂研究线（用 REA/idalib 对本机 ntdll/内核 PTE 布局先做可行性 PoC，
再决定是否实现）；A 仅作为 BOFWIN 的可配置降级档（profile 旋钮，不默认）。
内核 ETW callstack 线：等 hw-call-stack（fortra ★204）实测素材。

## 15. x86 睡眠掩码：gen3-1a 落地（2026-12-06，5586ddf → 5765fd3）

**起点**：13.6 的降级状态——x86 的 `GargleSleep` 跳过官方 sleepmask BOF
路径直接 `Sleep`（不崩，但 x86 睡眠期映像全程明文）。x64 的 gen3 是两半：
RC4（`SystemFunction032`）掩一张块表（映像内可写页里 `.text` 以外的部分 +
映像外的跟踪堆块），和“定时器驱动 `NtContinue` + 伪造 CONTEXT”的窗口（调用栈
伪装）。前一半与架构无关，后一半没移植。

**做了什么**

- `src/sleepmask_gen3.cpp` 重排：块表、掩码通道（`G3_MASKFN` / `G3_MASKCTX` /
  `g3_rc4` / `g3_page_writable` / `g3_snapshot_blocks` / `g3_mask_all_cb`）和
  `gen3_wait_pipe` 两个架构共用；追踪层、栈伪装、`g3_init`、
  `g3_snapshot_for_bofwin` 留在 `_M_X64` 段。
- x86 入口 `gen3_sleep`：窗口 = 掩码 → 本线程 `Sleep(time)` → 解掩码。窗口里
  不读映像里的任何静态数据：掩码函数指针、密钥、块表都在栈上（`mctx`），块表
  在掩码前拍好快照。密钥每次睡眠一把新的（`bigger_rand`）。
- `src/gargle.cpp` 的 x86 分支：
  `if (!kit_path_forced() && gen3_sleep(time)) return; Sleep(time);`
  ——引擎说不（拿不到 `SystemFunction032`、块表为空）就是原来的裸睡。
- 覆盖范围与 x64 相同：`.data`（含 BSS）+ 跟踪堆；`.text`、`.rdata`、头页不盖。

**构建**：CI run 47639648684（`5765fd3`）全绿。x86 槽变大：beacon /
winhttpb 396,288 → 398,336 字节，dnsb 244,736 → 246,784，extc2 235,008 →
237,568，pivot 236,544 → 239,104（SizeOfImage 0x7e000 → 0x7f000）；x64 各槽
与两个加载器对象（x64 11,666 / x86 9,111 字节）不变。

**活测**（`_re/x86mask_live.py`，HTTP plain 槽的 raw 载荷注入 SysWOW64
notepad；采样 `.data+3000` 与 `.rdata+8000`，10 ms 一次）

- 旧构建对照（`1ef52e2`，`plain` 模式，宿主 `ir50_qcoriginal.dll`）：7/7
  ——首睡 509 个采样全是文件字节，34 秒 2163 个采样内容不变（明文）。
- 新构建（`masked` 模式，宿主 `msjetoledb40.dll`）：10/10——首睡 510 个采样
  全是密文且只有一份密文（一把密钥）；首睡 59.8 秒后醒来；随后 34 秒里 14 次
  翻转、9 把密钥，6 个明文采样逐字节等于文件；`.rdata` 6373 个采样恒等于
  文件；`pwd` 回话；`exit` 后退出码 0。

**回归**：17 个槽换成这次构建后（TS `877de9d`；jar 32,744,579 字节，
`_re/jar_check.py` 17/17），TS 单测 139/139。活测全绿：`verify_14` c19 49/49、
r19 47/47、g19 80/80、故障转移 13/13；`host_seed_live` 126/126；
`stageopts_live` 154/154；`strings_live` 13/13；`rf1_live` 7/7；
`rf1_x86` 8/8（x86 的 pivot、extc2、winhttp 带着掩码上线、回话）；
`defaults_14` 32/32（x86 的 spawnto 标记睡眠中被掩，129 次扫描 0 次明文）。
重跑时有三个测试脚本的期望还写着头一版的事实（x86 映像大小、“x86 没有
掩码”、GBK 控制台打印异或过的节名），改的是测试，不是代码。

**坑**：`5586ddf` 在 x86 上没编过——`sleepmask_gen3.cpp(935): error C3861:
'g3_engine_ready'`（CI run 47639000834：x86 job 红、x64 job 绿）。
`gen3_wait_pipe` 改成共用后，给 x86 新加的 `g3x_init` / `g3_engine_ready`
还写在文件尾。修 = 挪到和 x64 对称的位置；`tools/pp_check.py --order` 从此
检查“先定义后使用”（拿 `5586ddf` 验证过它报得出这条）。

**限制**

- x86 窗口没有调用栈伪装：等待时栈是 beacon 自己的 `Sleep` 帧（x64 有伪造
  CONTEXT）。
- x86 仍没有 BeaconGate，也没有 4.10+ 的用户掩码对象路径。
- x86 的掩码时间轴只在 HTTP plain 槽上量过（`beacon.dll`）；pivot / dnsb /
  extc2 / winhttpb 的 x86 变体和 `gen3_wait_pipe` 的 x86 路径过了编译与回归
  链里各自的上线、任务项，没有单独的掩码时间轴活测。
- 旧问题未动：`G3_IO` 在 `G3_MASKCTX` 里先用后定义，只影响开 `G3_TRACE`
  的追踪构建（CI 不编）。

## 16. 映射后的头页：擦还是换——检测器实测（2026-12-06，raw-first 3c）

**问题**：模块践踏后 beacon 自己的 PE 头留在宿主基址上（R 页）。映射后把它
擦掉，还是换回宿主自己的头？

**测法**（`_re/header_scan.py`）：x64 raw 载荷注入 notepad，按种子落到三个
宿主（`UIRibbonRes.dll` / `shellstyle.dll` / `spwizimg.dll`）；四种头页——
原样、只抹 `MZ` 与 NT 签名（stomp）、整页清零（wipe）、宿主自己的头页
（host）——由测量脚本从外部写进 beacon 内存，扫完还原。扫描器：Moneta64
1.0、pe-sieve 默认、pe-sieve 激进（`/data 3 /iat 3 /shellc 1 /obfusc 2
/threads`）。每个测量点的状态用采样线程对载荷文件确认：睡着 = `.data` 是
密文；醒着 = 主线程在干活、`.data` 是明文（`shell` 任务的 fork&run 准备期，
进程被 `SuspendThread` 挂起，扫完恢复——这个 beacon 的 job 不留线程，醒着
不会自己持续）。

**结果**（部署构建 `5765fd3`：睡着 12 点、醒着 12 点，全部有效；睡着另在
上一构建上有 24 点，结论相同；每一格的退出码都是 2）：

| 头页 | 状态 | Moneta | pe-sieve 默认 | pe-sieve 激进（可疑项总数） |
|---|---|---|---|---|
| 原样 | 睡 / 醒 | +x 不一致 ×2、Modified PE header、Modified code ×2 | Replaced 1；重建出 794,624 字节的完整 PE | 3–4 / 1 |
| stomp | 睡 / 醒 | 同上 | Other 1 + Implanted 1；仍重建出 794,624 字节 | 6 / 4 |
| wipe | 睡 / 醒 | 同上 | Other 1；只倒出 4096 字节的零 | 7 / 4 |
| host | 睡 / 醒 | 同上 | Hooked 1；按宿主布局倒出 393,216 字节 | 3 / 1 |

**Moneta 的 `Modified PE header` 只看头页是不是变成了私有页**：对干净
notepad 里正常加载的模块，用一模一样的字节重写头页，这一条立刻出现
（`_re/moneta_private_test.py`）。所以事后擦或换都去不掉它，只有加载器从头
到尾不写头页才行（那种情况下它会消失——这是由两次测量推出来的，没有单独
实测）。

**功能侧**（头页形态留在原处、beacon 继续跑，12/12）：四种形态下 `pwd`
都回话（4.1–4.3 秒），之后掩码照常（10 秒里 100% 的采样是密文），BOF 照常，
BOF 之后掩码仍照常，再 `pwd` 仍回话。差别只有 `binfo`：wipe 没有映像那一
行，host 打的是宿主的映像（`SizeOfImage=843776 sections=2`）。

**读码——运行期还读自己头页的地方**

- 每次睡眠：`g3_snapshot_blocks`（`src/sleepmask_gen3.cpp:258-263`）从头页
  取 `.text` 的范围和 `SizeOfImage`。头页清零后 `SizeOfImage` 读成 0，
  “映像范围内的跟踪堆记录不重复掩码”这条规则跟着失效。模块践踏的 DLL 形态
  下堆不在映像里，所以上面的实测没事；own-exe 形态（映像是一整块私有区，
  堆块在映像范围内）会双重加密——代码注释里 Round 12 的那个故障。**读码
  推的，没有实测。**
- 掩码段表的推导（`src/gargleint.cpp:25` `gargle_own_sections`）：首次睡眠、
  把 BOF 当用户睡眠掩码对象加载时（`src/boff.cpp:1171`，`conv == 1`；行号按现在的代码更新过了，原记 1154——2026-12-13 补注）、
  BOFWIN 构建每次 BOF 之后。换进宿主的头之后一旦重推导，段表就是宿主的，
  `.data` 不再被掩——**推论，没有实测**（这次用的普通槽，普通 BOF 不触发
  重推导）。清零的头让推导失败，退回生成器给的表。
- `binfo` 与 4.10+ 用户掩码对象拿到的 `BEACON_INFO`（`src/beacon_info.cpp:101`、
  `src/datastore.cpp:359`）。
- init 期（`register_exception_tables`、`container_release`、首次建表）：加载
  器在 init 之前就擦头的话，这些读到的都是零。这次测不到。

**结论**：没有哪一种头页形态改变检测结论（48 个测量点全部 exit 2，Moneta
的四条标签在所有形态下一样）。形态只改变 pe-sieve 的标签和它能倒出什么：
原样和 stomp 被重建出完整的 beacon PE；wipe 什么都不留下，但激进模式下的
可疑项最多；host 可疑项最少、头页与磁盘上的宿主一致。头页对 beacon 自己
是活的，所以擦或换都不是“写一页”的事：要做，就得让 beacon 的头信息走
私有副本、加载器不写头页，按 host 做；不做 wipe。

## 17. 自研 stager：HTTP / HTTPS × x86 / x64（2026-12-07，raw-first 4a）

**问题**：官方的四个 HTTP/HTTPS stager（`httpstager{,64}.bin`、
`httpsstager{,64}.bin`，780–909 字节）是 Metasploit `block_api` shellcode，
端口、主机、URI、UA、头按固定偏移以**明文**打进去，明文放在 jar 里；stage
前面还带一个解码桩（`xor.bin` / `xor64.bin`）。

**做法**（`stagers/`：`stager.h`、`core.c`、`http.c`、`build.py`、
`config.py`、`selftest.py`、`coff.py`、`hashes.py`；细节在 `stagers/README.md`）：

- 一份源码出两个架构，每个协议 × 架构 × 种子一个 blob（种子 0–3）。种子
  决定哈希族（初值、乘数、旋转）、配置的一对魔数、每个 API 的哈希、结构体
  字段组的顺序，以及几处等价的代码形状——两个种子的差别不只在常数上
  （4 字节 shingle 的 Dice 相似度有上限，`build.py` 管）。
- **代码里没有配置**。TS 每次导出在一个 blob 后面追加配置块：`u32 magic0,
  u32 magic1, u16 body_len, u16 version, u32 key`，然后是异或过的 TLV 记录
  （端口、skip、flags、mode、host、URI、UA、其余头；DNS 后缀和管道名留给
  4b）。key 每次导出随机。stager 从代码起点按 4 字节向后扫这对魔数，
  **就地读、不写自己的映像**。
- 自包含纪律与 `udrl/ReflectiveLoader.c` 相同（无字符串字面量、无静态数据、
  无 CRT、无直接 Win32 调用、只有 REL32）。`build.py` 不收：超墙（2048）、
  数据节、非 REL32 重定位、没人调的函数、Metasploit 序言、拼出来的 API 名、
  两次构建不一致、种子之间过像。
- stage 的线上格式去掉了解码桩：`[key][length ^ key][链式异或的 u32]`，
  stager 自己解码（TS 侧就是 `encoders.XorEncoder.encode`，原样复用）。stage
  缓冲 16 MB 保留、边收边按 64 KB 提交。
- 线程的退出码说明失败在哪一步（`0xE001` 没有配置、`0xE002`/`0xE003`
  kernel32、`0xE010`/`0xE011` 协议模块、`0xE020` 缓冲、`0xE030+n` I/O 第 n
  步、`0xE040`/`0xE041` stage 不对）。不调 `ExitThread`（它在 kernel32 里是
  转发项），直接返回。
- CI：`udrl` job 的两个架构腿各加一步构建和一步自测——runner 上起 mock
  （HTTP、自签证书的 HTTPS），把 blob 注入 notepad、读线程退出码；stage 是
  几十字节的自写机器码，把自己的字加起来后返回，返回值的低字节混在退出码里。

**尺寸**（MSVC，CI run 47770721099，提交 `bc5969d`）：

| | s0 | s1 | s2 | s3 | 官方 |
|---|---|---|---|---|---|
| http x64 | 1851 | 1851 | 1879 | 1859 | 874 |
| https x64 | 1891 | 1899 | 1923 | 1903 | 909 |
| http x86 | 1489 | 1477 | 1505 | 1493 | 780 |
| https x86 | 1533 | 1521 | 1549 | 1537 | 817 |

墙 2048，最大余量 125 字节。比官方大约一倍；换来的是代码里没有明文配置、
每次导出都不同。同一轮里 zig 的 clang 比 MSVC 每 blob 小约 100 字节（x64）。

**两个只有活测抓到的根因**（当时自测都是绿的）：

1. **stager 不能写自己的映像。** 官方 Windows Executable 壳把载荷解码进
   自己的缓冲、设成 `PAGE_EXECUTE_READ`、再起线程。配置原来是就地解码的，
   从每一种 RWX 启动器都正常，放进 staged EXE 就 `0xC0000005`。现在配置解码
   进 `struct stg` 里自己的缓冲（五个字符串各 512 字节，NUL 算在内；上限三边
   一致——C、Python、TS 都是含 NUL ≤ 512，由 TS 的单测抓出 C 少给一字节后
   统一），**自测的每一个 blob 都在 `PAGE_EXECUTE_READ` 映射下跑**。
2. **记录头也是异或的。** 去掉就地解码时，记录的 tag 和长度还在按明文读：
   每个 blob 读到 tag 0、长度 0x5A15，第一条就跳过并返回成功，带着空主机名
   去连（`0xE032`），可写内存下一样。记录头现在一次 32 位读、密钥按记录位置
   旋过去；头对不上（记录超出 body、整数不是 2/4 字节）就是没有配置
   （`0xE001`），不带着半份配置跑。

顺带两个被编译器坑的：异或拷贝循环被 clang 向量化成 `.rdata` 里的 shuffle
mask，按 tag 的五路分支被编成 `.rdata` 跳转表——都是静态数据，`build.py`
一个都不收。改成逐字节 `volatile` 写、五个缓冲等长连续走一个调用点。

**自测**（每个架构 60 例，runner 上全过）：http 的 plain / preamble（跳 23）/
large（600 KB）/ raw（外部监听器）/ noconfig / short / badstage，加配置块的四条
边界（511 字符的字符串整个缓冲读全且请求带着它、512 字符被拒、600 字符被拒、
3 字节的整数被拒、声称超出 body 的记录被拒）；https 的 plain / preamble / large。

**TS 侧与活测**（jar 32,778,432 字节，TS 单测 160/160）：

- `_re/stager_live.py` **21/21**：16 个导出都是出厂的 blob + 同变体的块（块
  用 beacon 仓的 Python 读回来，端口 / 主机 / URI / UA 对得上；再导一次是同
  一个 blob、另一个 key；搜不到主机、URI、UA、API 名）；不钉种子连导 12 次
  （s0 ×2、s1 ×5、s2 ×2、s3 ×3）；16 例注入 notepad（`PAGE_EXECUTE_READ`
  映射，线程从字节 0 起）全部上线、`pwd` 0.5–1.5 秒回话；staged EXE x86 /
  x64、DLL x86 / x64（`rundll32 <dll>,StartW`）1.5–2.0 秒上线。
- `_re/gen_payloads_test.py gp4`：两个载荷生成器对话框的全部格式 37/37
  解回来；活测 8 上线 / 4 不上线 / 1 跳过——不上线的四个（stock 形态的
  own-exe 和 hook、`rundll32 …,ReflectiveLoader` ×2）与 12-05 的基线是同
  一组，跳过的是 Excel 的 scriptlet（本机没有 Excel）。PowerShell Command
  经 cmd.exe 启动，3.5 秒上线。
- 回归（同一个 jar）：`verify_14.sh 20` c20 49/49、r20 47/47、g20 80/80、
  f20 13 PASS / 0 FAIL，exit=0（与基线 14 / 17 / 18 / 19 相同）；
  `rf1_live.py s4m` 7/7；`rf1_x86.py s4n` 8/8。

**代价与没做的**：

- staged EXE / DLL 现在是 **约 320 KB** 的文件（324,096 / 328,704 / 324,096 /
  328,192）：官方小壳的缓冲在头后面只有 1,036 字节，我方 stager 1.5–2 KB 放
  不进，TS 量了缓冲后换成同一个壳的大缓冲版。要小文件，得做我方自己的
  staged EXE/DLL 壳。反汇编确认：壳只从内存取载荷（派生进程从命名管道读
  它），没有读自己文件 overlay 的路径——所以“放到文件尾上”从来没用过。
- 压缩式 PowerShell 一行命令（`-EncodedCommand`）对 1.5–2 KB 的 stager 是
  9,800–12,000 字符，超过 cmd.exe 的 8,191（官方 stager 是 7,500，刚好压
  线）。TS 侧给“贴到命令提示符用”的输出（载荷生成器的 PowerShell Command、
  `&build_ps_command`）加了回退：压缩式放得下就用它，放不下就把打包后的
  脚本以 `-c "..."` 直接放在命令行上——实测 x64 4,043、x86 3,887 字符，经
  cmd.exe 启动，3.5 秒上线（`_re/gen_payloads_test.py gp4`）。WMI、psexec、
  `&powershell` 不变。
- DNS、SMB 管道、bind 的 stager 和三个桩（`xor.bin`、`xor64.bin`、
  `netbios.bin`）还是官方的——4b / 4c。

### 17.1 bind TCP、bind pipe、DNS（2026-12-08，raw-first 4b）

beacon `33df368` → `112670e`（CI run 47888031146，11 job 全绿）：`stagers/bind.c`、
`pipe.c`、`dns.c`，同一份 `core.c`。官方的四个（`bind.bin` 332 字节、
`bind64.bin` 510、`smbstager.bin` 346、`dnsstager.bin` 515）同样是 Metasploit
shellcode 加明文补丁。

**三个协议的做法**（细节在 `stagers/README.md`）：

- **bind TCP（x86、x64）**：stager 是服务端——`WSAStartup / socket /
  bind(127.0.0.1:port) / listen / accept`，读 8 字节头（长度写了两遍，信第一个，
  官方 stager 也是）、读满、跳过 profile 的 `.bind_tcp_garbage`、解码、调用。
  去连它的是一个被告知去送的 beacon（`TaskBeacon.StageTCP`）。七个 ws2_32 函数
  全按哈希取，模块名在栈上拼。
- **bind pipe（x86）**：stager **也是服务端**——反汇编官方 `smbstager.bin` 定的
  （起初按“管道客户端”设计，是错的）：`CreateNamedPipeA(名字, 3, 0, 255, …)`、
  `ConnectNamedPipe`、`ReadFile` 读 4 字节长度、读满。去开管道的是父 beacon
  （`TaskBeacon.StagePipe`）。官方没有 x64 的管道 stager，没有补。
- **DNS（x86）**：`DnsQuery_A(<counter>.<后缀>, TXT, 0x248)`，走系统解析器；
  counter 三位 a–z、**第一个字符是低位**（`CommonUtils.toTripleOffset` 倒过来），
  一片 255 字符、短于 255 就是最后一片；流式 base32（跨片带位、跳过 `=`、小写
  折叠）；失败 `Sleep(1000)` 再问，连续 100 次 `0xE031`；空片且已收到数据即止。
  **编码从 NetBIOS（4 倍）换成 base32（1.6 倍）**：600 KB 的 stage 是 3,765 问
  （自测的 large 用例）。两种标志（带不带 BYPASS_CACHE）都返回 `DNS_RECORD` 链表；
  无应答 9501、NXDOMAIN 9003 且记录为 NULL。
- stage 的线上格式五个协议统一：`[key][length ^ key][链式异或]`，不再有解码桩
  在前面（`xor.bin` / `xor64.bin` 对 bind / pipe 也不需要了）。
- 配置块多两种记录：管道全名 / DNS 后缀（字符串，7 号）、DNS 要跳过的字符数
  （`dns_stager_prepend`）。

**变体：形状改成轮转**。4a 的形状（调用顺序、等价写法）按种子的摘要去抽，
四个种子几乎全撞——`order` 都是 1，2 号和 3 号所有形状相同，MSVC 下 x86 dns
的 0/2 号相似度 0.78（上限 0.75）。现在是 `hashes.py` 的 `ROUNDS`：loop / walk /
reserve / scan / order / text / drop 各一张轮转表；多了两个形状——`STG_S_TEXT`
（DNS 的 base32 三个区间先试哪个；pipe / bind 的长度是 4 字节一次读、逐字节、
还是两半）、`STG_S_DROP`（DNS 的前缀在循环里逐字符丢，还是整片先丢再解码）。
**`core.c` 是共用的，http / https 的 16 个 blob 也跟着变了。**

**墙 2048 → 2304**（`build.py` 的 `WALL`）。bind.x64 是 2063–2131：多出的 150
字节就是 winsock 那七个导出和 listen / accept 那几步（看 MSVC 的汇编清单估：
`stg_run` 716 字节对 http 的 562，`stg_config` 308、`stg_entry` 191、
`stg_export` 145、`stg_go` 142、`stg_text` 107、`stg_recv_all` 104）。要收回
2048 得动共用核心——32 个 blob 全变——而 2048 后面没有硬消费者：配置块的扫描窗
（`STG_SCAN`，2560）才是硬的，墙 + 块（最长约 60）离它还有 250 字节。不做。

**尺寸**（MSVC，run 47888031146；官方的在最后一列）：

| | s0 | s1 | s2 | s3 | 官方 |
|---|---|---|---|---|---|
| bind x64 | 2063 | 2091 | 2131 | 2063 | 510 |
| bind x86 | 1701 | 1689 | 1737 | 1693 | 332 |
| pipe x86 | 1481 | 1477 | 1517 | 1469 | 346 |
| dns x86 | 1897 | 1869 | 1977 | 1949 | 515 |
| http x64 | 1851 | 1851 | 1879 | 1855 | 874 |
| https x64 | 1887 | 1899 | 1915 | 1891 | 909 |
| http x86 | 1509 | 1481 | 1501 | 1501 | 780 |
| https x86 | 1537 | 1525 | 1545 | 1529 | 817 |

种子之间最高 0.72。http / https 的数字和 4a 那张表不同，就是上面的轮转。

**写的时候踩的四个**（都是自测抓的）：

1. **`ReadFile` 的 typedef 少了第 5 个参数**（`lpOverlapped`）：栈上的残留值被
   当成 OVERLAPPED 指针，一有连接进来就 `0xC0000005`。抓法是一个自己写的
   调试器（Windows 调试 API，`_re/zigprobe/stg_dbg.py`：异常地址、寄存器、栈上
   的 stager 偏移和对应的 call、模块导出符号）——栈上实参一眼就多出来一个。
2. **`DNS_RECORD` 的 `pStringArray` 是记录内联数组**：x86 上 `+0x1C` 处就是第一个
   字符串的指针，写成 `char **` 多解一层（崩在把 TXT 正文当指针）。
3. **DNS 的失败计数把成功的片也数进去**（600 KB 的 stage 报 `0xE031`）；空片路径
   `DnsFree` 之后没把指针置零，循环结束又释放一次（`0xC0000374`）。
4. **`WaitNamedPipeW` 对不存在的管道立刻返回** `ERROR_FILE_NOT_FOUND`，不会等：
   测试客户端得写成重试循环（9 个用例全超时；stager 没错）。

**自测**（runner 上 x86 136/136、x64 104/104；本机拿 MSVC 产物同样 136 / 104，
加 DNS 48/48——DNS 用例要系统解析器把某个域名的查询送到 127.0.0.1，靠工作站
上已有的一条 NRPT 规则，runner 上没有，跳过）：

- pipe：plain、preamble（跳过）、large、raw、noconfig、short（长度 0）、
  badstage、truncated（头说得多、对方走了）、oversized——我方一个线程按
  beacon 的写法去开管道：长度 4 字节，数据 8192 一块。
- bind：同上九个，加 garbage（37 字节在 stage 前面，按 garbage 记录跳过）、
  all garbage（后面什么都没有）、一个没人能监听的主机——我方一个线程按
  beacon 的写法去连：长度两遍，然后数据。
- dns：plain、preamble（`dns_stager_prepend` 23 个字符，跳过）、large（3,765 问）、
  raw、noconfig、badstage、最后一片正好满 255 个字符（后面跟一片空的）、小写、
  补 `=`、前缀落在第一片里、被拒一次（第一问没有应答，stager 等一下再问同一个）、
  一个不是 base32 的字符——我方一个 DNS 应答器在 127.0.0.1:53 上按团队服务器的
  写法回答，并核对被问到的 counter。

**活测**（TS 侧，jar 32,807,139 字节；详见 TS 仓 `docs/OFFICIAL-COMPAT-LEDGER.md`
的 4b 节）：`_re/bindpipe_live.py bp5` **17/17**——bind TCP x86 / x64 × 4 个种子、
bind pipe x86 × 4 个种子，stager 注入 notepad（`PAGE_EXECUTE_READ`），父 beacon
（我方 x64 stageless）用 `&beacon_stage_tcp` / `&beacon_stage_pipe` 送 stage，
12 例全部上线、`pwd` 3–4 秒回话；`psexec_psh` 的服务命令行 4 个种子各量一次
（3,741–3,785 字符，见下）。`.bind_tcp_garbage` 是随机的（三次起栈 959、548、257、
739 字节），所以每次走的都是真实的“跳过 garbage”路径。

**TS 侧的代价**：`psexec_psh` 的服务命令行变了形态。管道 stager 1,469–1,517 字节，
压缩式的一行命令（`-EncodedCommand`）是 9,000 字符以上，超过 cmd.exe 的 8,191
（官方 stager 时是 7,500）。现在服务的命令行是 `powershell -nop -w hidden -c
"…"`——打包后的脚本直接放在命令行上（`TaskBeacon.PsExecPSHCommand`，同 4a 给
载荷生成器加的那个回退），实测 3,741–3,785 字符。远程那条路（ADMIN$、服务控制
管理器）本机没法活测，只量了命令行。WMI、`&powershell` 仍是压缩式。

**还是官方的**：三个桩（`xor.bin`、`xor64.bin`、`netbios.bin`——现在只剩
`&encode` 这一个 Aggressor 桥函数在用）和 foreign 监听器的 `reverse.bin` /
`reverse64.bin`；4c。

**活测抓到的第五个，不在 stager 里**：bind TCP 的 x64 四例先是 `0xC0000005`，
x86 和管道全绿。调试器里看到 loader 把**分配基址**当成了映像头（映像其实在
+0x22c，garbage 后面）。那个 stage 是客户端钩子流程烘的，而测试台的 UDRL 钩子
一直在把一份 **2026-11-22 的旧加载器对象**贴到现行 sleeve 上（路径写死在一个
旧产物目录里）：旧加载器按 4K 步长往下找 MZ / PE 头，own-exe 壳把映像放在页
起点所以从来没事，stager 把映像放在 garbage 后面就找不到。同一个 stager、同样
的 garbage，换成团队服务器自己烘的 stage（现行加载器，逐字节找“以自己为导出
的那个头”）就正常。测试台已改成读 jar 所用那份加载器，`_re/jar_check.py` 核对
这个路径。**教训：自测绿、活测红、只有一种位数红，先问活测多走了哪条路，再用
调试器看崩在哪一版代码里。**

### 17.2 `&encode(data, "xor", arch)` 的解码器（2026-12-08，raw-first 4c）

beacon `157e960`（CI run 47906523632，11 job 全绿），加 `4ee6221`（自测台的偶发失败，
run 47909997334）。`stagers/xor.c`：Aggressor 的 `&encode` 交出来的那段解码器。官方是
`resources/xor.bin`（一个 Metasploit 解码器的 840 个变体，47 KB；2026-12-13 注：原写 1,120，按官方的读法数过是 720 个 52 字节的加 120 个 56 字节的）里挑一个，或
`xor64.bin`，把长度和 key 补丁进去，后面接 `XorEncoder` 的字。

**做法**（细节在 `stagers/README.md`）：

- 和 stager 同一套构建——`build.py`、同一份序言、同样的 COFF 自包含检查、两次编译比对
  确定性——但**单独编、不带 `core.c`**：没有东西要取，没有 API 要找。一个种子（没有
  形状可变）。MSVC：x64 **287** 字节、x86 **277**（都是“序言 + 0x100”）。
- **没有标记可找**：前两版在代码里扫一对 magic，停在比较指令自己的立即数上；两边先异或
  再比，clang 又化简回直接比较。现在是固定位置——团队服务器把字放在代码起点后第
  `STG_X_WIRE`（0x100）个字节处，`build.py` 把每个解码器 blob 用零补到正好“序言 +
  0x100”，代码放不下就红（解码器的墙就是那个 0x100）。
- 校验：长度是 4 的倍数、不为 0、不超过 256 MB，不满足时线程以 `0xE041` 结束；字**就地
  解码**（内存要可写，官方解码器也是），然后调第 0 字节。
- `build.py`：`PROTOS` 加 `xor`，`STANDALONE` 列出单独编的文件，`compile_one` 带源文件
  名。32 个旧 blob 字节不变（本机 zig 构建和改前逐个比 sha256：12 + 20 相同，0 个变）。

**自测**：解码器五个用例——plain、large（600 KB）、后面什么都没有（全零：没有长度）、
长度不是 4 的倍数、超过上限——在 `PAGE_EXECUTE_READWRITE` 里跑，启动器给解码器的就是
这种内存。runner 上 x86 141/141、x64 109/109。

**顺手查清的一个：自测台自己的偶发失败**（`4ee6221`）。只改文档的 `9f8f54c` 那一轮 CI
是红的——x86 135/136，pipe 的 raw 用例被判“没按头里说的方式被请求”，线程上的数字倒是对
的。本机两三轮就复现一次，带 trace 抓到：没有 stage 的用例（`noconfig`）也会起一个“送
stage 的一侧”线程，那种 stager 不建管道，这个线程按名字等满 12 秒；管道名是每个种子从 0
计数的，下一个种子的 raw 用例正好又叫同一个名字；留下的旧线程抢先把管道连上（新线程被
`ERROR_PIPE_BUSY` 231 拒掉），把 stage 写进去——“已请求”记在了一个早结束的用例的列表
里。修法：用例结束就置位 stop 让那一侧立刻退出，管道名里带上种子。改后 pipe + bind 的用
例两个架构各连跑 6 轮，一轮没红。**教训：自测里“结果对了但旁证没到”，先看旁证是谁记
的、记在哪，别先往 GIL 或时序上想——我一开始就猜错了。**

**活测**（TS 侧，jar 32,798,150 字节；`_re/xor_live.py x4` **10/10**）：x64 / x86 各导两次，
都是解码器 blob + 8 字节头 + stageless DLL 的字，解回来就是那份 DLL，两次字节不同，没有
Metasploit 序言；注入 notepad（`PAGE_EXECUTE_READWRITE`，线程在字节 0）两个架构都上线、
`pwd` 3.5–4.0 秒回话；同一份 shell 放进只读可执行的内存是 `0xC0000005`——就地解码要可写
的内存，这一点和官方解码器一样。jar 里逐字节同官方的载荷二进制 75 → **69**；还留着的官方
stager / 桩只有 `netbios.bin`（`&encode("alpha")` 的 x86，要换得手写字母数字 shellcode，
待定）。

## 18. 脚本外壳：按种子生成，11 个官方模板删掉（2026-12-08，raw-first 第 5 步）

beacon 一个字节没动（还是 `157e960`）；这一步全在团队服务器（TS `da150e8`，jar
32,825,118 字节）。官方的 11 个文本模板——PowerShell ×4、`compress.ps1`、VBA、VBS、
SCT、Python、HTA ×2——换成我方按种子写出来的文本。**技术路线一条没变**：PowerShell
还是反射找 `VirtualAlloc`、委托调用；宏还是往 rundll32 里写；VBS / SCT 还是走 Excel；
HTA 还是落盘再运行。变的是文字：每次导出一个种子，标识符、定义顺序、等价写法、载荷
的拼法、注释和空行跟着种子走。

**做法**（细节在 TS 仓 `docs/OFFICIAL-COMPAT-LEDGER.md` 第 5 步一节）：

- 新包 `launchers/`：`Launchers`（`DEFAULT` 每次导出抽一个种子，`&launcher_seed(n)`
  钉住，两次导出就是同一份文本）、`Pick`（把种子变成一串选择；起的名字不分大小写
  去重）和八个生成器：`PsLauncher`（含 hint 形式、x86 的 32 位 job）、`PsCompress`
  （五种形状的一行打包）、`VbaMacro`、`Vbs`、`Sct`、`HtaExe`、`HtaPs`、`PyLauncher`。
- 接入点就是原来读模板的地方（`ResourceUtils`、`BaseResourceUtils`、
  `MutantResourceUtils`、`BaseArtifactUtils.buildSCT`、`PowerShellUtils`）；Aggressor
  的六个钩子（`RESOURCE_GENERATOR`、`HTMLAPP_EXE`、`HTMLAPP_POWERSHELL`、
  `RESOURCE_GENERATOR_VBS`、`POWERSHELL_COMPRESS`、`POWERSHELL_COMMAND`）照旧优先、
  名字没动。
- “输出里不含官方模板的行”是硬要求：11 个模板归一化后 ≥ 24 字符的 98 行存成测试
  数据，单测要求任何一种输出的任何一行都不**包含**其中任何一行。为此改了九处，都是
  等价写法、逐个拿探针验过（例如 `-Args` 是 `Start-Job -ArgumentList` 的别名；
  `Set-StrictMode -Version:2.0` 和 `-Version 2` 一样是严格模式）。
- 新桥函数四个（`&build_py_staged`、`&build_vbs_staged`、`&build_hta_ps_staged`、
  `&build_hta_exe_staged`）和测试台的四种格式，是为了让这几种启动器包我方 stager 时
  能活测——以前它们只出现在对话框里，没有活测的路。

**第一版的四处错**（前两处是活测抓到的，第三处是通读看出来的，第四处是离线的解析器
检查抓到的；静态检查原来都是绿的）：

1. **HTA 两种全部不可用。** VBScript 有两条规则：单独成行的调用只能写 `obj.M a, b`
   或 `Call obj.M(a, b)`——`obj.M(a, b)` 在参数多于一个时是编译错误；赋值的右边必须
   带括号。第一版 HTA-PS 有一半选了坏写法，HTA-exe 两种写法各中一条。mshta 下是弹
   一个脚本错误框、什么都不跑、mshta 挂着。更早有一轮活测 3/3 全过，只是碰巧都抽到
   了好的那一半。
2. **PowerShell 启动器**：4 字节 key 配上管道式解码循环（约 13% 的导出）时用了没赋值
   的计数器，严格模式下报错。之前 16 个实跑全过，是没抽到这个组合。
3. **VBA 宏**：载荷变量的名字池里有 `array`。VBA 里局部变量同名就盖住了内置的
   `Array()`，五分之一的种子写出的宏到了 Office 里编译不过。本机没有 VBA 编译器，
   “形式检查”200/200 全绿。
4. **脚本片的 XML 声明**。我把 `<?XML` / `<?xml` 的大小写当成了一个变化点，一半的导出
   写大写——官方模板就是大写的。MSXML 拒绝大写（“'xml' 名称已被保留并必须为小写”）：
   200 个样本里大写的 89 个全部不合法、小写的 111 个全部合法。scrobj.dll 在实际使用中
   接受大写（公开的 regsvr32 PoC 多半是大写），但本机不跑 regsvr32、验不了；小写是规范
   里唯一的写法，任何解析器都必须接受。已修：声明固定小写。

**教训**：

- 生成出来的脚本要拿**真引擎**把所有分支编译一遍：`_re/launchers_static.py`（HTA 的
  函数块用 `ExecuteGlobal` 编、VBS / SCT 用 cscript、Python 用 `py_compile`、
  PowerShell 用 `Parser::ParseFile` 再抽跑，脚本片整份过 MSXML），200 个种子 52 秒。
- 抽样实跑的样本量要按“选择项组合”的概率算：13% 的组合，16 个样本里一次都没出现
  很正常。
- 没有真引擎的语言只能靠通读，重点看自己造的名字会不会撞上语言自己的东西。
- 检查工具自己也要先在坏样本上变红：第一版编译检查包了 `On Error Resume Next`，
  对已知编译不过的文件也报“compiled”。
- **重建之前把离线检查（编译器、解析器）一次做完**：第 4 处是修掉第 3 处、重建、回归
  链已经起了之后才查出来的，链停了第二次。

**限制（都实测过，写在 TS 账本里）**：

- **HTA-exe 在 GBK 机器上不可用——官方技巧本身的**：它把 exe 逐字节 `Chr()` 写进
  ANSI 文本文件，本机 ANSI 代码页是 936，`Chr(0x81..0xFF)` 全被写成 `?`；官方模板
  一模一样。1252 一类代码页的机器上应当成立，本机验不了。我方的落盘逻辑是对的：写出
  来的字节正好等于“这份 exe 经本机代码页变换后的预期值”。
- **Python 启动器有两处偏离官方原文**，因为官方 `template.py` 在 64 位 Python 3 上
  本来就跑不起来：载荷写成 `b"…"`（官方的 str 被 `create_string_buffer` 拒掉），声明
  `restype / argtypes`（不声明的话 `VirtualAlloc` 的返回值被截成 32 位，拷贝时访问
  冲突）。
- **Excel 三件（VBA 宏、VBS、SCT）只做到编译 / 形式检查**：本机没装 Excel，也不在
  本机跑 regsvr32；32 位 Python 本机也没有。
- x86 启动器在 64 位 PowerShell 里跑时，beacon `exit` 后 stderr 上有一行
  `JobFailure`。官方模板的启动器包我方 stager 完全一样（2/2）：这是 beacon 经 32 位
  job 退出时的表现，不是启动器的差别，没有功能影响。

**活测与回归**（同一个 jar；TS 单测 179/179）：

- `_re/launchers_static.py 200 40`：HTA-PS、HTA-exe、VBS、SCT、Python、VBA 形式各
  **200/200** 编译通过；脚本片整份过 MSXML **200/200 合法**；Python **200/200 跑到
  结尾**；PowerShell **800 个全解析、80 个跑到结尾**。
- `_re/launchers_live.py l5g`：**29 / 29**。13 例上线、`pwd` 3.0–4.0 秒回话、beacon 退出
  后启动器以 0 结束：ps1 x64（64 位）、x86（32 位）、x86（64 位里的 32 位 job）、
  stageless x64；PowerShell Command x64 / x86 经 cmd.exe（4,087 / 3,981 字符）；
  Scripted Web Delivery x64 / x86；HTA 运行命令三例（x86 导出在 64 位和 32 位 mshta
  里，x64 导出在 64 位 mshta 里）；Python x64。Python 的 x86 导出在 64 位 Python 里
  直接退出（对）。九种形态各导两次，两次都不同。VBS 在 cscript 下编译通过；HTA-exe
  的落盘检查写出的 324,096 字节正好是代码页变换后的预期值。
- `_re/gen_payloads_test.py gp7`：**42/42 解回**（原来的 37 个加新格式的五个），活测 8
  例上线 / 4 例按基线不上线 / 1 例跳过（sct，没有 Excel）；PowerShell Command staged
  x64 4,009、x86 3,808 字符。
- 回归（同一个 jar，07:08–07:51）：`verify_14 25`——c25 **49/0**、r25 **47/0**、g25
  **80/0**（pivots、x86、winhttp、dns、extc2、https）、f25 **13 PASS / 0 FAIL**；
  `rf1_live s4t` **7/7**；`rf1_x86 s4u` **8/8**；`bindpipe_live bp6` **17/17**（含
  `psexec_psh` 的命令行：四个种子 3,679–3,982 字符，打包一行的文本每个都不同）。跑完
  场干净。`jar_provenance` 重数：123 = 69 / 17 / 37，不变（它只数二进制）。

**待用户定**：HTA-exe 要不要换成二进制安全的落盘写法（ADODB.Stream 一类）；
`netbios.bin`、`reverse*.bin`（我方自己的 staged EXE / DLL 小壳已在第 19 节做完）。

## 19. 自研 staged EXE / 服务 EXE / DLL 小壳（2026-12-08–09，raw-first 批次 B）

beacon 一个字节没动（还是 `5765fd3`）；beacon 仓多了 `shells/`，团队服务器（TS）多了 `shells/`
包和 `resources/shells/`。

**由来**：staged 的 EXE / 服务 EXE / DLL 一直由官方六个小壳装（`artifact32.exe`、
`artifact64.exe`、`artifact32svc.exe`、`artifact64svc.exe`、`artifact32.dll`、
`artifact64.x64.dll`）。它们的载荷位只有 1,036 字节，官方 stager（780–909 字节）装得下，
我方 stager（1.5–2.1 KB）装不下——第 4 步起每次都自动换成同一个程序的官方大壳，文件约
320 KB，这条路上交付的还是官方的字节。用户的话：“自研 staged EXE/DLL 小壳 解掉 1,036 的墙
和 320 KB 的文件”。

**做法**（契约、三种入口、错误码在 `_components/shells/` 里的 README；TS 侧在 TS 仓账本“批次 B”一节）：

- 一份 `shell.c` 出 **24 个壳**：EXE / 服务 EXE / DLL × x86 / x64 × 四个种子。带真实导入表
  （kernel32，服务壳加 advapi32），入口是自己的，不跑 CRT；每个 3.5–6 KB，MSVC 链接。
- 文件由 TS 拼，壳不改自己的映像：`[链接后的映像] [垫 0–63] [stager 编码] [垫 0–63]
  [28 字节尾记录]`。尾记录是变体的 magic、版本、种类、载荷长度、codec 的 key、载荷偏移、
  编码后字节的和。壳打开自己的文件、从文件尾向前找记录、核对、校验和不对就不跑
  （`0xE016`）、解码、改可执行、从第 0 字节起线程——和每个启动器调 stager 的约定一样。
  载荷上限 16 MB（只作 sanity）。
- 种子是四个不同的程序，不是一个程序换常量：codec（单字节异或 / 四字节异或 / 加法 / 旋转
  异或）、读文件（`ReadFile` / 映射）、API 的 A / W、载荷页的保护方式、线程、`/O1` / `/O2`。
  第一版差异全挂在种子的同一位，两两相似度 0.96–0.98；摊开以后 MSVC 实测最相似 ≤ 0.57
  （`build.py` 的上限 0.75，不过即红）。
- 服务 EXE：被服务管理器启动 → 报 START_PENDING、把载荷交给一个挂起创建的同位数
  `rundll32.exe`、报 STOPPED；直接运行 = 普通 EXE。DLL：官方那四个导出名，`DllMain` 在
  进程附着时也起载荷。
- CI（`build.yml` 两条 `udrl` 腿）：构建 24 个、检查不过即红、`selftest.py` 每种架构 123 例
  （三种大小的载荷、改一个字节、DLL 的四个入口、记录后面压着签名大小的字节、九个反例
  各自以壳自己的错误码退出）。

**实测**（CI run 48247401697，2026-12-09，MSVC 14.44；24 个合计 108,544 字节）：

| | s0 | s1 | s2 | s3 | 最相似 |
|---|---|---|---|---|---|
| exe.x64 | 4,096 | 4,608 | 4,608 | 3,584 | 0.39 |
| svc.x64 | 5,120 | 6,144 | 5,632 | 5,120 | 0.47 |
| dll.x64 | 4,608 | 5,120 | 4,608 | 4,608 | 0.41 |
| exe.x86 | 3,584 | 4,096 | 4,096 | 3,584 | 0.49 |
| svc.x86 | 4,096 | 5,120 | 5,120 | 4,608 | 0.57 |
| dll.x86 | 4,096 | 4,096 | 4,096 | 4,096 | 0.56 |

CI 自测每种架构 123 例。带一个我方 stager 的文件 **5,327–8,280 字节**（24 个导出实测；
原 320 KB）。

**签名（第五轮之后加的）**：`Windows Stager Payload` 对话框有 Sign 选项，团队服务器用
jsign 签名，签名块追加在文件末尾。第一版壳只读文件最后 28 字节——签过名的文件以
`0xE011` 拒绝运行（`_re/shl_signcheck.py`：自签证书、四个变体，全红）。对照实验：只签
映像、载荷接在签名后面，壳能跑但 Windows 报 NotSigned（签名后面不能再有数据）。所以只有
一种布局同时成立：**签名在最后、记录在签名前面**。壳改成从文件尾向前 64 KB 找自己的记录
（`shl_find`），文件格式和 TS 的写法不变；自测每个壳加三例（后面压着 7,296 字节 / 40 KB /
别的变体的假记录）、三个壳加两个反例。第六轮的壳上同一实验 4/4 通过。

**踩的坑**（全文在记忆的坑账本 #205–#223）：六轮 CI 才全绿——`C2375`（`dllexport` 的
`DllGetClassObject` 撞 SDK 声明 → `.def` 导出）、x86 的 `/ENTRY:` 会被加下划线（误诊两次，
往上叠了 `/Gy-` 和 `/INCLUDE:`）、同一个 job 里同名上传第二次是 409、x86 上被调方清栈
（壳自己一次、自测的加载器一次）。TS 侧三处，都是复查时读出来的、活测碰不到：trial 那条
分支把 68 字节的 EICAR 串当垫片传进去（上限 64；`License.isTrial()` 在这棵树和官方授权版
jar 里都是常量 false，这个分支走不到——修的是写错的分支本身，单测直接传 `trial = true`）；
`HTMLAPP_EXE` 钩子的第二个参数（`$2`）
被我从官方的“落盘文件名”改成了架构（已改回；对着官方 4.9.1 jar 的字节码核过，官方传的
就是文件名）；签名后的文件不认（上面）。活测脚本自己两个：
把“探针里服务壳留下一个 rundll32”写成了必须成立（真 beacon 的 `exit` 走 `ExitProcess`，
把它带走了）、`sc query` 的输出被截到 160 字符。

**限制（实测过，或明确没验）**：

- psexec 不在内（`TaskBeacon.java:1774-1775`，stageless DLL + 官方大服务壳）；stageless 的
  EXE / DLL / 服务 EXE 另做，那两个菜单项继续藏。六个官方**大**壳还在 jar 里，留给它们。
- DLL 入口的返回值经系统加载器看不到：rundll32 恒以 0 退出；regsvr32 把返回值当 HRESULT，
  最高位是 0 就退出 0（壳的 `0xE011` / `0xE016` 都是）。要看返回值只能用自带加载器
  （CI 自测的 `shlhost.exe`）。x86 上另外三个导出名让它们各自的调用方调（regsvr32）。
- 服务壳交接留下的 rundll32 靠 beacon 的 `exit` 带走（`safe_exit` 按 profile 的 `exit_func`，
  默认 `ExitProcess`）；`set exit_func ExitThread` 时它会留着——没拿 beacon 实测过。
- 签名只量了团队服务器自己的签名库（jsign，单证书、不带时间戳，7,296 字节）；signtool 和带
  时间戳的签名没量，64 KB 以内的都认。
- 没验的：`Windows Stager Payload` 对话框没开 GUI 看（和测试台动词同一条 `patchArtifact`
  路）；“DLL 只被加载、不调入品”没有单独的活测（CI 自测每次 `LoadLibrary` 都经过
  `DllMain`）；MSF 的 `reverse*.bin` 放进我方壳没跑过。

**验证**（TS `39a1994` + `371d5e0`，已推 Gitea；jar 32,845,980 字节；同一个 jar，链 12-09
18:42–19:37）：

- TS 单测 190/190；`jar_check` sleeve 17/17、stagers 34/34、shells 24/24；jar 里的官方小壳
  0 个；`jar_provenance` **141 = 63 同官方 / 17 我方构建 / 61 只有我方**（原 123 = 69 / 17 / 37）。
- `_re/shells_live.py sl2` **99 / 99**：24 个导出全部上线（`pwd` 3.0–3.5 秒，`exit` 后进程
  结束）；服务管理器启动 x64 / x86（STOPPED、退出码 0，交接的 rundll32 在 `exit` 后约 5.5 秒
  消失）；regsvr32 四例；签过名的三个导出上线、Windows 认签名；八个反例没有会话；崩溃事件 0。
- `_re/stager_live.py st2` **25 / 25**（对话框同一条路的 staged EXE / DLL 5,307–6,636 字节）；
  `launchers_live l5j` **29 / 29**；`verify_14 28`：c28 **49/0**、r28 **47/0**、f28 **13 PASS**，
  g 组 **80 passed / 0 failed**（重跑的，见下）；`rf1_live s4z` **7/7**；`rf1_x86 s51` **8/8**；
  `gen_payloads_test gp10` **43/43 解回**；`bindpipe_live bp9` **17/17**。
- g 组为什么重跑：`_re/sleeve_regress.py` 等 staged exe“大于 10,000 字节”——大壳 320 KB
  时代的写死阈值，我方壳的 x86 staged exe 只有约 5.3 KB，等了 60 秒超时，后面四组没跑。
  阈值改掉之后同一个 jar 上单独重跑。同类还有 `tsboot_run/doh_live.py` 和
  `ci_all_sleeves.py`（改了没跑，原因在 TS 账本那一节）。

**2026-12-12 去向（2026-12-13 补注）**：这一节做的 24 个小壳不再出货。EXE / 服务 EXE / DLL 的导出全部改由官方 Arsenal Kit 给出，jar 里没有任何壳；TS 侧的 `shells/` 包和 `resources/shells/` 已删（TS `ead2e3d`）。壳的源码 2026-12-16 移出本仓（本机 `_components/shells/`），CI 不再构建。详见 TS 仓 `docs/OFFICIAL-COMPAT-LEDGER.md` 的“官方 Arsenal Kit 接管”一节，以及 `_components/shells/` 里的 README 顶部的说明。
