# 功能与矩阵完成度（2026-09-11）

> **2026-12-13 状态**：本文件是 2026-09-11 到 10-02 对官方 4.9.1 团队服务器的活测矩阵，判定冻结在 2026-10-02（HEAD `805998c`）。那之后交付链整体换代（11-05 换成自有槽、12-06 raw-first、12-12 Arsenal Kit），§1 的总览不要再当现行状态引用；现行的兼容状态在 TS 仓的 `docs/OFFICIAL-COMPAT-LEDGER.md`。文中的分支 `4.9.1`、工作树名 `CobaltStrikeBeaconCppSource-main`、官方 TS `192.168.100.98`、探针机 `.198` 都是当时的：分支已删（现在只有 main 和 cmake），`.98` 已重装，2026-12-06 起配置块绑定自编译的 TS，新 sleeve 不能在官方 TS 上上线。本文件的路径和 §6.3 的编号被 `src/client_smb_extc2.cpp` 的注释引用，不要改名，不要重排节号。

> **[2026-11-20 勘误]** 本文提到的 sleeve/stageless 体积上限（247808/309248 等）是
> 官方容器时代（官方 artifact exe .data 节 / 官方 4.9.1 镜像 blob 槽）的约束，
> 已被自编译 TS + own-exe/own-sleeve 交付链全部突破——DLL 本体当前无体积上限
> （详见 memory beacon-delivery-size-caps.md 2026-11-20 考古）。正文保留作历史记录。

范围：`CobaltStrikeBeaconCppSource-main` 分支 **`4.9.1`**，官方 4.9.1 TeamServer（`192.168.100.98:50050`），探针机 `192.168.100.198`。

图例：**过** = 活体对官方 TS 行为符合；**失败** = 已测且未过；**范围外** = 明确未做，不要当缺口。

判定只认 **OUTPUT / ALT / PS / LS / DATA_STORE / CHECKIN 字节 / screenshot 文件**。TASKED 只说明任务入队。空闲 GET 经常没有 CHECKIN，用 lastf。

---

## 1. 总览

| 通道 / 架构 | 主循环 | 核心任务矩阵 | cmd 117（store EA） | 备注 |
|---|---|---|---|---|
| HTTP WinINet x64 | **过** | **过** | **过** `grok-ea-117` | 父会话曾用 `988387210` / `1403836542` |
| HTTP WinHTTP x64（我方 `winhttpb.x64.dll`） | **过** | **过**（B1 子集） | **过** `grok-ea-117` | 子 `1204167688` CHECKIN **290312**；旧 `1117505292` lastf 31h 已不用 |
| HTTP WinINet x86（我方 `beacon.dll`） | **过** | **核心过** | **过** `grok-ea-117` | GargleSleep 堆分配；store EA 同架构；见 §4.1 |
| dnsb / SMB·TCP pivot / ExtC2 | **过** | **过** | **过**（§6.3） | 见 §6 |
| SMB·TCP pivot | **过** | **过** | — | 见 §6.1 |
| UDRL / rl0k | — | — | — | **范围外** |
| Post-Ex prepend | — | — | — | **范围外** |
| steal `PROCESS_QUERY_LIMITED_INFORMATION`（A3） | — | — | — | **范围外**；跨会话 ERROR 5 是官方语义 |

---

## 2. x64 WinINet（完整）

证据：`docs/LIVE-HTTP-X64.md`。会话 `988387210` 等。

| 项 | 结论 |
|---|---|
| checkin / 不掉线 / Cookie RSA-1024 128B | **过** |
| spawn + exit | **过** |
| pwd / cd / ls / ps / shell / getuid | **过** |
| steal 同会话 + rev2self + token-store | **过** |
| steal 跨会话 | **官方语义** ERROR 5 |
| syscall None/Direct/Indirect 运行时 + 生成期 Direct | **过** |
| clipboard BOF cmd 100 | **过** |
| data-store add/list/remove + cmd 116 BOF | **过** |
| upload / download | **过** |
| screenshot / keylogger + jobkill | **过**（screenshot 缺 sleeved postex-loader，回落 jar） |
| SOCKS5 TCP | **过**（绑 TS，不是 Windows 客户端） |
| SOCKS5 UDP ASSOCIATE | **过**（DST.PORT 必须是本机 UDP 端口，禁止 `0.0.0.0:0`） |
| Host Profiles | **过** |
| Guardrails 匹配上线 / 不匹配无 INITIAL | **过** |
| sleep_mask ON / OFF | **过** |
| **cmd 117** store execute-assembly | **过**，OUTPUT `grok-ea-117` |

---

## 3. x64 WinHTTP 我方套筒

CI `winhttpb.x64.dll` 槽 `0x05624CC0`（编码 cap 309280）。B1 子 `1117505292`（已 stale）。cmd 117 补测子 **`1204167688`**（2026-09-11，CHECKIN **290312** = 明文 290304+8，profile 当时 `r2_winhttp`，随后 TS 已改回 `r2_nosm`）。

过：spawn/INITIAL、syscall Direct、pwd/ps/ls/shell、getuid、steal+rev2self、clipboard、cmd 116、upload/download、screenshot、SOCKS5 TCP、**cmd 117** store EA `grok-ea-117`。

2026-09-23 补测（profile `r2_winhttp`，子 **`952730060`** pid **2508**，CHECKIN **290312**，随后 TS 已改回 `r2_nosm`）：

| 项 | 结论 |
|---|---|
| 运行时 syscall Indirect → Direct | **过** `Current syscall method: Indirect/Direct` |
| token-store steal + show | **过** `TOKEN_STEAL` / `TOKEN_STORE` `Administrator (admin)` |
| keylogger | **过** TASKED + CHECKIN **83770**（作业下发） |
| SOCKS5 UDP ASSOCIATE | **过（复测）** ASSOCIATE 须等 implant 下一轮 CHECKIN（sleeptime 60s）；12s 超时是测试窗口不是套筒。`c1_winhttp_four.py` 90s 过 |
| Host Profiles `http_hp` | **过（复测）** hosts `192.168.100.98 hp1.test.local` 后 INITIAL `1903551958` + pwd |
| Guardrails | 旧 `http_gok` 仍 33。匹配 `http_whgok` **过**。不匹配 `http_whgbad` **过**（CHECKIN 290312、无 INITIAL） |
| sleep_mask true | **过（真掩码，2026-09-30）**。`5c753e1`：自建 PE 掩码表（跳 .pdata/.fptable/.reloc），子 `1305512946` 3+ 掩码睡眠周期存活、pwd 过、reloc=0、还原 diffs=0。根因=TS 下发表按官方布局，pair 5 打中我们 .pdata 的 CRT unwind 条目 → 窗口期异常分发 fail-fast。详见 `SLEEP-MASK-FEEDBACK.md` |

---

## 4. x86 WinINet 我方套筒

明文 cap **247808**，编码 cap **247840**，槽 `0x054968E0`。profile `r2_nosm.profile`（`syscall_method "Direct"`，`sleep_mask false`）。

**上线修复（保留）**：`GargleSleep` 16KB 改堆分配，避免 x86 `__chkstk` 第一次 GET 后死。与 cmd 117 无关。

| 项 | 结论 | 证据摘要 |
|---|---|---|
| spawn x86 / INITIAL / 二次 checkin | **过** | GargleSleep 修复后主循环稳定 |
| pwd / ls / shell / getuid / ps | **过** | |
| syscall Direct | **过** | |
| steal 同会话 + rev2self | **过** | |
| clipboard cmd 100 | **过** | `clipboard.x86.o` |
| data-store + **cmd 116** BOF | **过** | |
| upload / download | **过** | |
| screenshot | **过**（同架构作业） | |
| keylogger | **过** | |
| SOCKS TCP + UDP | **过** | |
| Host Profiles | **过** | 子 `1146059844` |
| sleep_mask true | **过** | 子 `1975336374` lastf 56s→11s |
| **cmd 117** store EA | **过** | 见 §4.1；收敛后再测仍过 |
| 非 store `execute_assembly` | **过** | 子 `1026850514`：无 Data Store 横幅，CHECKIN **112904**，OUTPUT `grok-ea-117` |
| hashdump | **过** | 同子；SAM hashes + 后再 pwd |
| mimikatz | **过** | 子 `1026850514`：`privilege::debug` → OUTPUT `Privilege '20' OK`；后再 pwd |

### 4.1 x86 cmd 117（2026-09-11 过）

官方 store EA 在 x86 上是 **同架构作业**（`ExecuteAssemblyJob`：`beacon.is64() ? x64 : x86` → inner 70/87，x86 `invokeassembly.dll`）。不要用 Heaven’s Gate / `spawn_patsy(TRUE)` 当修复。

过线活测（implant **`1ffbde2`** 仍含探针，Headless `grok-hl117k`）：

| 项 | 值 |
|---|---|
| 父 | `890778478` / pid **17600** `beacon_x64.exe` |
| spawn CHECKIN | **245768** B |
| 子 | **463543496** / pid **1216** |
| 进程标记 | CI `TimeDateStamp` + ReWolf；**无**官方 `0x64F88C5F` |
| store | **Stored** index 0 |
| banner | `Executing the .NET program from Data Store` |
| OUTPUT | **`grok-ea-117`**（无 `0x8007000b`） |
| EA 后再 pwd | PASS |

**收敛后再测（`b243338` / CI `34593437113`，无 `cmd117probe`）**：Headless `grok-hl117m`，overlay 明文 ts **`0x6AA3E415`**，编码头 `9b980d33…`。子 **`1026850514`** pid **13476**。SCAN `ci_ts`×4 ReWolf×2 **probe=0** stock=0。store 117 仍 OUTPUT **`grok-ea-117`**。unload 完成后再非 store EA：**无** Data Store 横幅，CHECKIN **112904**，OUTPUT **`grok-ea-117`**。hashdump OUTPUT 含 `Administrator:500:aad3b435…`，随后 pwd 仍过。

真修复（保留）：

- **`1050045`**：68 字节 guardrails needle 只留在 `guard_region`，避免 Java `indexOf` 盖掉 LTC / 公钥 → checkin 前 `abort`
- **`1ffbde2`**：cmd 117 作业参数 = store 余下的 `[len][assembly]` + extra 宽参数，不再把 extra 单独当 CLR 输入

排查插桩已从树里拿掉（**`b243338`**）：`cmd117_probe.h`、管道 `'1'/'2'/'3'`、`C:\Users\Public\cmd117_force_x86`。注入仍是 `9539bb2` 行为。CI 收敛后全绿：https://github.com/bXZb/Beacon/actions/runs/34592888623

交付：`bspawn` 走 Headless `exportLocal`，overlay **client jar** + CWD 影子，不是 TS 槽。步骤见 `docs/LIVE-OPS.md`；经过见 `docs/history/CMD117-X86-FEEDBACK.md` 结案、`docs/history/CMD117-X86-DELIVERY.md`（2026-12-13 归档后的路径）。

hello.exe：`cs-agscript-mcp/scripts/ea/hello.exe`（现在位于工作区的 `tools/cs-agscript-mcp/scripts/ea/hello.exe`——2026-12-13 补注）（PE x86 / 0x14c），stdout `grok-ea-117`。

---

## 4.2 三 DLL 全量回归（2026-09-30 晚，HEAD 5c753e1，CI 36700547283）

`regr_drive.py`（scripts/）对三条已过线通道整体重测，套筒=当日 CI 重新编码 overlay（jar 备份 `.pre_regr_E51B9BD2`）：

| DLL | profile / listener | spawn 针 | 结果 |
|---|---|---|---|
| beacon.x64.dll | r2_nosm / http | **292872** | **21/21 过**：pwd/ls/ps/shell/getuid、upload+download 回环（47B）、steal(`Impersonated`)+rev2self(静默)、clipboard(1488B)、syscall 查询+Indirect+Direct、data-store 存/列/卸、cmd117 store EA、keylogger、screenshot、矩阵后存活 |
| winhttpb.x64.dll | r2_winhttp / http_wh2 | **291848** | **10/10 过**：pwd/ls/ps/shell/getuid、data-store、cmd117 store EA |
| winhttpb.x64.dll（sleep_mask true） | r2_winhttp_sm / http_wh2 | 291848 | **过**：2+ 掩码睡眠周期存活（lastf=1s）、pwd、0 reloc 错误 |
| beacon.dll (x86) | r2_nosm / http | **245768** | **11/11 过**：pwd/ls/shell/getuid、hashdump（`Administrator:500:aad3b435…`）、mimikatz（`Privilege '20' OK`）、非 store EA + cmd117 store EA（两次 `grok-ea-117`） |

驱动脚本判定期望的四个已知坑（非 beacon 缺陷，原始日志均验证）：upload 成功静默（用 download 回环判定）、rev2self 静默、data-store 存/卸确认走 OUTPUT 类型（非 DATA_STORE）；sleep 单位是秒。测试后 TS 已回 `r2_nosm`，进程已清。

## 7. 全量替换 + 六通道全量回归（2026-10-01 晚，HEAD ebf98d3，CI 36833611193）

### 7.1 替换范围（client + teamserver 两条链全部换成当日构建）

编码产物（CrackSleeve，明文 cap 全过）：beacon.dll 245792、beacon.x64.dll 292896、winhttpb.x64.dll 291872、dnsb.x64.dll 289312、extc2.x64.dll 280096、pivot.x64.dll 282144。

**client 链**（spawn 真正走的路，三处哈希一致）：CWD 影子 `4.9.1\out\artifacts\sleeve\`、fat jar `4.9.1.jar` 的 `sleeve/*` 条目（备份 `.pre_36833611193`）、源树备份 `4.9.1\src\sleeve\`。

**TS 链**（六槽一次打齐，sha256 逐一核对 + 尾部清零 + r2_nosm 重启）：

| `--slot` | VA | enc cap | 本轮 enc |
|---|---|---|---|
| x86 | `0x054968E0` | 247840 | 245792 |
| x64 | `0x04B40EE0` | 307232 | 292896 |
| winhttp | `0x05624CC0` | 309280 | 291872 |
| extc2 | `0x0553E9A0` | 295968 | 280096 |
| **dnsb64（新定位）** | `0x055DA860` | 304160 | 289312 |
| **pivot64（新定位）** | `0x058CD600` | 297504 | 282144 |

dnsb64/pivot64 槽定位方法：官方 client jar 的 sleeve 条目（官方编码字节）做 96B 指纹在镜像内搜索，各**唯一命中**且 slot-4 长度前缀=官方 enc 尺寸。全量备份 `TeamServerImage_patched.pre_full_36833611193`。`patch_ts.py` 已收录两个新槽。

### 7.2 回归结果（父会话本轮新引导：EXE `beacon_r2a.exe` → bid 973130948）

| 通道 | 驱动输出 | 裁定 | 关键证据 |
|---|---|---|---|
| x64 WinINet（http） | 16/21 | **21/21 过** | 四静默坑同 §4.2（upload 静默→download 47B 回环、rev2self 静默、ds 存/卸走 OUTPUT）；steal 死 PID 假失败→活 PID 9656 补测 `Impersonated DESKTOP-4CPCB7A\Administrator` + rev2self 清空 |
| x64 WinHTTP（http_wh2，r2_winhttp） | 8/10 | **10/10 过** | Stored/Removed 各 ~1s 往返、store EA `grok-ea-117` |
| x64 WinHTTP 真掩码（r2_winhttp_sm） | — | **过** | 5+ 掩码周期存活（lastf 23→38→53→回绕）、pwd 过、0 ERROR（sm_build_own_table 未动，行为与 5c753e1 一致） |
| x86 WinINet（http） | 10/11 | **11/11 过** | hashdump `Administrator:500:`、mimikatz `Privilege '20' OK`、非 store EA + store EA 双 `grok-ea-117` |
| pivot SMB bind（smb_r2b/regr2smb） | — | **过** | 双向 `established link`、pwd/shell `regr2-pivot-smb`/getuid |
| pivot TCP bind（tcp_r2b:4446） | — | **过** | 双向 link、pwd、shell `regr2-pivot-tcp` |
| extc2（ext_r2b:2222/RegrExtC2） | — | **过** | TS 给载荷 280064B（=TS 槽新构建，经 stage 变换后与 CI 明文同尺寸不同哈希，官方行为）；INITIAL+pwd/shell `regr2-extc2-ok`/getuid 全部秒级、224 帧 0 错 |
| dnsb（dns_go/go.regr.test） | — | **过** | 空 session 1907877810(=0x71b7e7b2) → task pwd → 39s 后 CHECKIN+ALT+INITIAL（bootstrap 语义复现）；shell `regr2-dnsb-ok` 22s 往返；60s 周期轮询稳定 |

过程要点：残留 8 个 extc2 监听器抢 2222（hd_ext2 先绑成功）→ 全删后 ext_r2b 正常起；`sm_drive.wait` 有 pos 追踪 bug 会报假超时（dnsb INITIAL 实际 20:37:30 已到，看原始 r1.log）；`regr_drive.py` 已修 steal PID（env）与 ds 类型期望。测试后监听器/子会话/Headless 已清，TS 留 r2_nosm。原始日志 `ci-artifacts/regr2_*.log`。〔2026-12-13 补注：已清理，不在盘上；§8.2、§10.3 的 regr3_*、regr4_* 同。〕

## 6. dnsb / pivot / extc2 首轮活测（2026-09-30 深夜，套筒=CI 36700547283 重新编码 overlay）

### 6.1 pivot.x64.dll —— **两种链路全过**

cna 新增 `smb_listener_create`/`tcp_listener_create`/`smb_link`/`unlink`（bind_pipe 监听器的**管道名存 `port` 选项**，payload 类型串=`windows/beacon_bind_pipe`/`bind_tcp`）。

| 链 | 步骤 | 结果 |
|---|---|---|
| SMB bind | `spawn smb_li3 x64`（staging **282159**）→ 子自动 bind `\.\pipe
egr3pipe` → `established link to parent` → INITIAL | **过**（INITIAL `140939900`） |
| SMB 转发 | 经链 pwd（ALT `Current directory…`）/ shell `pivot-smb-marker`（OUTPUT）/ getuid（ALT `You are …Administrator (admin)`） | **过** |
| TCP bind | `spawn tcp_li x64`（端口 4445）→ `established link to parent` → INITIAL `1362593722` | **过** |
| TCP 转发 | pwd / shell `pivot-tcp-marker` | **过** |

要点：`beacon_link(bid, ".", listener)` 对本地已 bind 的子是**接管**语义；spawn 到 bind 监听器的载荷会自行 bind 并回连父。

### 6.2 dnsb.x64.dll —— **过线（2026-10-01 凌晨，根因定位并绕开 TS bootstrap 语义）**

**根因（反编译 4.5 jar `BeaconDNS`/`BeaconC2`/`BeaconData`/`Beacons` + dig 实证）**：TS 应答器语义——新 DNS beacon 首查 `<hexid>.<domain>` 只会 `update()` 创建**空会话**（fire 无消费者的 `beacon_initial_empty` 事件）并回 idle；**元数据信号（A=idlemask^240|x）只发给 `isCheckinRequired==true` 的会话**（= 有排队任务/SOCKS/下载/分片/pivot 子链）。无人 task 空会话 → 官方载荷也永远 idle。`isDNSBeacon` 门槛 = `(agentid & 0x4B2)==0x4B2`（官方/我方 agentid 生成均强制此位模式，验算通过）。

**操作闭环（每步 dig/wire 实证）**：spawn → 空会话出现在 dump（如 `1571999486`，pid/user 空）→ **target 空会话并 task（pwd）** → 下轮轮询应答变 `0.0.0.243`（240|1|2）→ beacon 经 `www.` 信道上传元数据 → 真会话 INITIAL → 任务经 `cdn./api.` 下行、`post.` 上行回包 → 稳态（无任务时回 idle）。

| 项 | 结果 |
|---|---|
| 监听器/显式 resolver | `dns_listener_create`（cna 键 **`dnsresolver`**=setting 66）；:53 单实例（第二个 `Address already in use` 会打残应答器） |
| 上线 | **过**：INITIAL `1571999486`（rundll32，internal=192.168.100.198，listener=dns_go） |
| 任务 | **过**：pwd（ALT `Current directory…`）、shell（OUTPUT `dnsb-marker-ok`）、多周期 CHECKIN（60s 周期）、进程持续存活 |
| 信道证据 | 轮询 `5db2cefe.go.regr.test`→idle/243 按任务状态切换（tshark）；stager 路径 `aaa.stage.<domain>` TXT 亦活（alpha 编码 stage 可下载） |

遗留：上一轮子会话在收到 243 后曾无声消失一次（WER 未捕获，本轮未复现）；后续回归若再现在意。**sing-box TUN 开启时本机 UDP:53 出站会被吞——测 DNS 须关 TUN 或加 LAN 直连。**

### 6.3 extc2.x64.dll —— **过线（2026-10-01 晨，全矩阵秒级往返）**

**关键前提**：TS 交付的 extc2 载荷来自 **TS 镜像槽 0x0553E9A0**（cap 295968），不是 client jar sleeve——必须 `patch_ts.py --slot extc2` 打槽（已打，`TeamServerImage_patched.pre_extc2_x64` 备份）。（2026-12-13 补注：这是官方镜像时代的路线。现在 extc2 的载荷来自自有 jar 的槽，由工作区的 `_re/deploy_sleeves.py` 写入、`_re/jar_check.py` 核对。）

**beacon 侧真修复与一次回滚**（槽内当前构建 `8195ac9`）：
- `926be56`/`e83a243`：SMB/extc2 通道读循环丢弃 **<4 字节的保活帧**（TS 空转储 1B 帧直接转发会把 beacon 线程杀死），且检查在解密**之前**
- ~~`39799bd` 零长度心跳帧~~ → **`8195ac9` 已回滚**：心跳发射基于对规范的误读——`block` 选项是 **TS 侧读超时**，会话循环自己推进，空闲 beacon 无需发任何帧；实测带心跳的构建输出时延 43-313s（输出帧被排在心跳后滞留），无心跳构建亚秒往返
- `patch_ts.py` 曾有 **ETXTBSY 静默失败**：对运行中镜像 `open('wb')` 写入被 Linux 拒绝，报错被输出过滤吞掉——已改为写临时文件 + `os.replace`（rename 对运行中二进制合法）

**控制器契约**（`ci-artifacts/extc2_controller.py`，全部实测钉死；脚本 2026-12-13 已不在盘上，表本身是钉死过的契约记录，与 `src/client_smb_extc2.cpp` 的实现注释互证——2026-12-13 补注）：

| 规则 | 内容 |
|---|---|
| 帧格式 | 两侧 [4B 小端长][载荷]；选项帧 arch/pipename + 字面 go；载荷=PE |
| 载荷启动 | LoadLibrary 后手动调 DllMain(reason=4)（PE32+ 入口在 opt+0x10）；beacon 自 bind 管道（setting 15） |
| 写侧 | **4B 头与载荷分两条消息写**（对齐 beacon read_all 粒度；合并写→ERROR_MORE_DATA→周期结束断连） |
| 读侧 | 客户端切 PIPE_READMODE_MESSAGE：每次 ReadFile=一条消息（心跳=1B 0x00；帧=4B 头+载荷消息，8KB 拆分） |
| 线程模型 | **单线程严格交替**（同句柄另一线程阻塞 ReadFile 会把同步 WriteFile 卡死） |
| 排水 | 转发输出后 PeekNamedPipe 短窗探测，静默即回主循环取 TS dump（否则 me-beacon-TS 三边环形死锁） |
| 心跳 | **无**——空闲 beacon 不发帧（TS `block` 超时自推进）；TS 空转储 1B 帧=beacon 护栏丢弃 |

**过线证据**（子 `679261210`，listener=ext_regr，python.exe 载体）：

| 项 | 结果 |
|---|---|
| 会话 | **过**：INITIAL + alive lastf=209ms（长连接心跳 ~10Hz 持续） |
| pwd | **过**：ALT `Current directory is C:/Users/Administrator/Desktop/cobaltstrike/ci-artifacts`（1s 往返） |
| shell | **过**：OUTPUT `extc2-matrix-ok`（1s 往返） |
| getuid | **过**：ALT `You are DESKTOP-4CPCB7A/Administrator (admin)`（1s 往返） |
| 错误 | 0 ERROR 行 |

cna：`extc2_listener_create <名> <端口> <管道名>`（pipename 选项；默认 externalc2）。官方规范 `externalc2spec.pdf` 存 ci-artifacts/（含 block 选项语义=TS 空转储超时）。

## 5. 本机不编、以 CI 为准

本工作站无 MSVC。C++ 对错只看 GitHub Actions `build.yml`：

- `dll`：beacon/dnsb/extc2/pivot x64 + beacon WinHTTP
- `dll-x86`：现场编 trimmed x86 lib → `Win32\Release\beacon.dll`
- `tests`：宿主机单测（`BEACON_TEST_ENABLE_KEYGEN`）

推送与套筒步骤见 `docs/LIVE-OPS.md`。C1 已结案后的下一会话：`docs/history/NEXT-HANDOFF.md`（mimikatz、WinHTTP 未重复项、dnsb；2026-12-13 归档后的路径）。

## 8. 加固批次 1–21 + own-table 回归缺陷（2026-10-02 晨，HEAD 2050a30，CI 36897836605）

### 8.1 代码批次（全部 CI 绿）

| 批次 | 内容 | commit |
|---|---|---|
| A | 线缆/解析缺陷 ×10：pivot listen 未初始化 parser、DNS UAF、GET 末块越界、loginuser/hotbeef 泄漏、BOF entry/reloc 边界、dns 尾写、hostprof 越读（新 `setting_length`）、recv_all 前进序、security 丢帧代替 exit | 95fb5c3 |
| B | 掩码覆盖：`TRACK_MEMORY_STATIC` 类型；security 密钥/IV/密钥表入掩码；strategy/client/pivot/link/gargle/extc2/pivot-beacon 缓冲注册；metadata 栈密钥即用即清 | f69a96f |
| C | RWX 收敛：syscall 桩移出 .data（独立页 RW→RX，永不 RWX）；BOF 映射 RW + 缓存页闲置 RW；apcthread/wow64/inlineexec RW→RX 拆分 + 错误路径释放 | c1afdf6 |
| D | 收敛：`client_smb_common.h`（SMB/extc2 共体）、`channel_http_common.h`（malleable 组装公共化）、own-table 下沉 gargleint、`GARGLE_TRAMPOLINE_STUB` 宏、use_tokenzz 委托、MAX_GET 括号、死代码（tcp.c/interfaces.c/kerberos.c/registry.c/水印族 ~580 行） | 1d87bb1 |
| 修复 | **own-table 回归缺陷**：conv==1 把 info.sections（官方表）赋回 gparms 后没有重推 own 表 → 掩码窗口 fail-fast（beacon_b2.exe 实测死亡）。`gargle_own_sections` 改公开并在赋值后重跑 | 2050a30 |

教训：beacon.h 曾无 include guard（公共头引入后 sessdata 重定义）；track_memory.h 曾不自含 Windows.h。

### 8.2 回归（套筒=36897836605，client 三处 + TS 六槽全 MATCH）

**r2_nosm（掩码关）六通道全绿**：x64 WI 裁定 21/21（针=明文+8，脚本 needle 已按新尺寸修正）、x86 11/11、pivot SMB/TCP（b1pipe/4451）、extc2（B1ExtC2，秒级 3 任务）、dnsb（bootstrap 39s + shell 60s）。WinHTTP phase2 矩阵 9/9 任务全过（needle 旧值 FAIL 不计）。

**掩码开（sm true）——关键实验记录**：

- **B3 轮（01:23–01:36，r2_hostprof）**：修复后构建 3 实例全健康——wininet 父 5+ 掩码周期（pwd 过）、**x86 子 6+ 周期（x86 own-table 首测过线）**、**SMB pivot 子掩码首测过线**（GarglePipeWait 路径，历史从未测过）。
- **01:42 后（r2_winhttp_sm / 复位回 r2_hostprof / 干净重试）**：所有**新启动**实例在第一次掩码睡眠窗口消失或卡死（INITIAL 后无联系；b5 系进程消失、b3 系进程存活但零通信；无 WER dump = fail-fast 形态）。同文件 beacon_b3.exe：B3 轮实例（3016）跨多次 TS 重启持续健康、新实例必死。
- **未解**：同代码同 stage，健康（01:23–01:36）与必死（01:42+）之间无已知变量。静态推理已穷尽（own 表在 .bss 被自掩、mask 随机数、heap_records 扩张、ASLR 均无法同时解释两轮结果）。**下一步**：x64dbg GUI 附加新实例，断 gargle BOF 恢复路径（`beacon_sleep_mask_set_exec` 区间 + info.mask 联动），或对 #11/#13/#19 三改动做 bisect 构建。
- 期间发现：老 pivot 链（601008948+1310891412）在多次 TS 重启后重连并继续工作，pivot 链路本身健壮。

测试后全部进程/监听器清理，TS 复位 r2_nosm，WER LocalDumps 临时键已删。原始日志 `ci-artifacts/regr3_*.log`。

## 9. sm-true 之谜破案（2026-10-02，x64dbg + 内存取证，HEAD 8c1e5b7）

§8 留下的"01:42 后新实例必死"已完全破案，共 **两个真实缺陷 + 三个验证陷阱**：

### 9.1 缺陷一：own 表从未建成 —— SizeOfImage 读错 PE 偏移（0f5490a）

`gargle_own_sections` 读 SizeOfImage 用 optional-header **+0x50**（PE32+ 是 DataDirectory[1]
= Import Table RVA ≈0x1000），正确偏移是 **+0x38**。所有节被 `va >= imgsz` 过滤 → 表永远
构建失败 → 回落官方布局表 → 掩码窗口罩我们 .pdata → fail-fast。**4.9.1 上 own 表从未成功
过**；5c753e1 时代的"成功"同样是在错误的 imgsz 下构建（结果恰为头页-only 表）。

### 9.2 缺陷二：BOF 在 RW 页执行 —— finalize 短路 + 批次 C 去掉映射 EXECUTE（8c1e5b7）

`finalize_memory_permissions` 在 PERMS_I == PERMS（未配置：0==0）时**短路返回 TRUE 不翻保护**。
批次 C 后 BOF 内存是纯 RW（映射视图无 FILE_MAP_EXECUTE / allocator0 VirtualAlloc RW）→
跳进 BOF 入口即 **DEP fault**，死在第一个掩码窗口。9-30（5c753e1）能跑是因为当时映射带
FILE_MAP_EXECUTE（视图 RX）。修复：finalize 会跳过时自己翻 PAGE_EXECUTE_READ（复用尾部
已有翻回 RW）。

### 9.3 验证陷阱（本轮全部踩过，记录防再踩）

1. **restart_ts 静默失败**：08:26 输出 TS_ON_r2_hostprof，08:27 ps 显示仍在跑 r2_nosm。
   每次 restart 后必须 `ps -o args=` 硬验证命令行里的 profile 名。
2. **41=0 ≠ 掩码开启**：`settings[41]`（GARGLE_NOOK）是唯一的掩码开关。r2_hostprof 下
   `option(".stage.sleep_mask")` 返回 false（原因未完全定位——同键 mini profile 却为 true，
   疑与 stage 块内其他键/结构相关，待查）。**mini_sm.profile（stomppe false + sleep_mask
   true + 最小 http 块）实证可启用掩码**。
3. **stomppe 默认 true**：不写 `set stomppe "false"` 时 TS 抹 PE 头，gargle own-table 的
   MZ 检查失败（且影响更广）。测试 profile 必须显式写 stomppe false。

### 9.4 最终验证（HEAD 8c1e5b7，CI 36947703091，TS=mini_sm）

- settings[41]=INT 1 生效：**gparms 槽读出 XOR 乱码值**（掩码中 .data 的直接证据）；
- 父会话 **6+ 掩码周期存活**、pwd 正常往返（09:23 INITIAL → 09:29+ CHECKIN/ALT）；
- 进程内 .data 段在掩码窗口不可读/XOR 态（ReadProcessMemory 失败/乱码交替）。

**x64 真掩码（own 表 + DEP 修复后）首次完整过线。** own 表页内容因 .data/页保护时序未能
在线 dump（读内存通道不稳定），以行为证据（存活+掩码态+任务响应）判定。

### 9.5 环境遗留

- `r2_hostprof` / `r2_winhttp_sm` 的 `option(".stage.sleep_mask")==false` 需排查（对比 mini_sm
  找出阻断键）；修复后这两条 profile 才能用于掩码回归。
- restart_ts 建议加 kill 后 `kill -0` 断言 + 启动后 profile 名回读（patch_ts.py 待改）。
- 套筒现状：client 三处 + TS 六槽 = 8c1e5b7（36947703091），TS 复位 r2_nosm。

## 10. 第二轮加固 A+B + 六通道全量回归（2026-10-02 晚，HEAD 53d593d，CI 36969540988）

### 10.1 A+B 批次（第二轮复查产物，commit 9f94746 + 测试桩 53d593d）

| 批 | 内容 |
|---|---|
| A | 线缆负长度族：`data_ptr` 拒负长度（一处收口全家）；`link_register` 帧须 ≥4B + `bformat_copy` 拒 `length<=0`（TCP pivot 监听器网络预认证可触发的 memcpy 巨长崩溃）；inject_ping/六处 4B 字段命令补最小长度前置；boff reloc 检查改免回绕减法式 + 拒负 symbol；elevate 三连（INVALID_HANDLE_VALUE 判据/ConnectNamedPipe 自旋退出/管道单方收尾）；inject_mirror 远端 VirtualFree→VirtualFreeEx；strategy tokens[200] 界 + rand()%0 + URI 槽钳；profile apply/recover + link_frame_header 钳真实 TLV 长度（hostprof 同族越读），frame header 调用方判 NULL |
| B | `threadcount` → `volatile long` + Interlocked 四处 + CreateThread 失败回滚；inject_hinted 挂起线程句柄全路径关闭；webserver serveit 线程句柄即取即关；execjob/job_spawn CreatePipe 检查 + 预置 INVALID + 早退关双句柄；security sanity 宏与 WSAStartup 失败改走 `safe_exit`（宿主测试桩 = loud-fail）；safe_exit 的 ExitProcess 线程建不起来时兜底 |
| 复核改判 | dns_put 4B 尾块**不改**：调用方缓冲是 1MB 通道缓冲（非精确分配），≤3B 读在分配内，且与官方逐字节同源，改了反而偏离线缆行为 |

中途事故：python 补丁读文件未保 CRLF，五个文件整文件行尾改写——`git ls-files --eol` 诊断后 HEAD 恢复 + 二进制重放（`_re/replay_ab.py`）。教训：**python 改 C++ 源必须 `open(rb)`/`open(wb)` 全二进制**。

### 10.2 回归（套筒=53d593d，client 三处 + TS 六槽全 MATCH，TS=r2_nosm→r2_winhttp→mini_sm→复位 r2_nosm）

| 通道 | 驱动输出 | 裁定 | 关键证据 |
|---|---|---|---|
| x64 WinINet（http） | 19/21 | **21/21 过** | upload 静默→download 47B 回环；steal `Impersonated`+rev2self 静默（四坑同前）；needle 294408 命中 |
| x64 WinHTTP（http_wh2，r2_winhttp） | 9/10 | **10/10 过** | needle 裁定：父交付 293408B = **新编码套筒精确尺寸**（公式应为编码尺寸非明文+8）；任务 9/9 全过 |
| x86 WinINet（http） | 11/11 | **11/11 过** | hashdump `Administrator:500:`、mimikatz `Privilege '20' OK`、双 `grok-ea-117`；needle 247304 命中 |
| pivot SMB bind（smb_r4/regr4smb） | 10/10 | **过** | 双向 link + pwd + shell `regr4-pivot-smb` |
| pivot TCP bind（tcp_r4:4451） | 10/10 | **过** | 同一轮驱动；shell `regr4-pivot-tcp` |
| extc2（ext_r4:2222/B1ExtC2） | 5/5 | **过** | INITIAL 亚秒 + pwd/shell `regr4-extc2-ok`/getuid；首轮 shell FAIL 是驱动脚本 bug（命令发成了 `cmd`），修正后 5/5 |
| dnsb（dns_go/go.regr.test） | 3/4 | **4/4 过** | 空会话全字段空白（**含 listener=**，匹配勿按 listener 过滤）；pwd 输出先于 INITIAL 0.3s 到达（pos 竞态，原始日志两度出现 `Current directory`）；shell `regr4-dnsb-ok` + 下一周期存活 |
| 掩码 sanity（mini_sm） | — | **过** | `artifact` 新建父 EXE（328704B，CWD 影子=新套筒）→ INITIAL `472895650` → 2 掩码窗口存活 → pwd 过。B1 动了 threadcount（gargle 门控变量），此 sanity 钉死掩码未被破坏 |

### 10.3 工具沉淀与坑

- `verify_all_slots.py` p[3]/p[4] 比较对象写反（tailzero 恒假阴性）——已修，现在 `VERIFY_SLOTS_OK` 可信。
- WH 通道 spawn 交付尺寸 = **编码套筒尺寸**（293408），WI/x86 = 明文+8——needle 公式按通道区分。
- dnsb 空会话 dump 行所有字段空白（`pid= user= listener=`），识别法 = spawn 后 beacon_count 增量 + bid 集合差。
- x86 明文余量仅剩 **512B**（247296/247808）——D 批收敛（dns_put 梯子表驱动等）是恢复余量的必经路。
- 原始日志 `ci-artifacts/regr4_*.log`；驱动脚本 `pivot_regr4.py`/`extc2_regr4.py`/`dnsb_regr4.py`/`dnsb_regr4b.py`/`mask_sanity_r4.py`。〔2026-12-13 补注：这批日志和驱动脚本已不在盘上。〕

测试后：本轮监听器（smb_r4/tcp_r4/ext_r4）已删、子会话已 exit、Headless 已关、TS 复位 r2_nosm（ps 硬验证）。旧父 beacon_b4.exe（今晨 mini_sm 轮产物）在 mini_sm 下静默之谜未查（TS profile 不应影响已烘焙配置的运行中 beacon）——记录在案，不影响本轮结论。

## 11. D 批收敛 + tier-104 事故（2026-10-02 深夜，HEAD 805998c，CI 37003242690）

### 11.1 收敛内容（eac12f9 + 310f861 + 805998c，净 -371 行）

| 项 | 内容 | 尺寸效果 |
|---|---|---|
| dns_put 表驱动 | 12 档手写 `_snprintf` 梯子（~700B .rdata + 26 参调用）→ 档位表循环 | **dnsb −4608B** |
| link 帧读写 | SMB/TCP 字节孪生 → `link_frame_read/write`（link.cpp）+ 各 8 行薄壳 | 每含 pivot 的 binary 收敛 |
| beacon 入口 | beacon_pivot/extc2 逐字节相同前 83 行 → `beacon_link_common.h` | 源码维护（binary 0） |
| STARTUPINFO ×7 → `startupinfo_hidden`；sysnative ×3 → `fold_sysnative`；file_copy/move、socket_bind/tcppivot、strategy tokenize 序言 ×2 | 各一小 helper | x86 收益被 512B 节对齐粒度吞掉（余量维持 512B） |
| 死代码 | `setting_option`、`tasks.h`、11 个无定义原型、水印注释尸体 | — |

**postmsgf 收敛主动跳过**：两版行为不同（精确 malloc vs 2048 截断）且调用约定不同。

### 11.2 tier-104 事故（活测抓到、已修复 805998c）

表驱动重写时 104B 档 label 布局误写为 `{8,9,9}`，真实布局是 **`{5,7,7,7}`**（tier 字符与 5 个 dword 同在 label1）。元数据上传是 128 字节 → 首块必是 104 档 → label 边界全错 → **TS 解码器静默丢弃全部上传**。活测症状：dns beacon 正常轮询、正常收到 check-in 信号、永不 INITIAL。
**教训（已入流程）**：等价性验证必须从 git 历史里**程序化解析**原始格式串，不能手抄（本轮的 Python 检查器用了与改写相同的错误假设，自证清白失效）。

### 11.3 回归（套筒=805998c，CI 37003242690，client 三处 + TS 六槽全 MATCH）

805998c 重建后**六个 binary 哈希全变**（channel_tcp.cpp 编进所有工程）→ 全通道重测：

| 通道 | 裁定 | 说明 |
|---|---|---|
| x64 WinINet | **21/21 过** | 三静默坑同前；交付 293944=encoded+24 |
| x64 WinHTTP（r2_winhttp） | **10/10 过** | 交付 292944=winhttp encoded 族 |
| x86 WinINet | **11/11 过** | 交付 247352=encoded+24；hashdump/mimikatz/双 EA |
| pivot SMB+TCP | **10/10 过** | link 帧收敛后双链复测 |
| extc2 | **5/5 过** | beacon_link_common 公共化复测 |
| dnsb | **4/4 过** | **tier 修复实证**：INITIAL 1245181942 + 两轮 pwd ALT + `regr6-dnsb-ok` |

**needle 口径三轮三样**（plain+8 / encoded / encoded+24）——判据统一改为"交付尺寸 ∈ 当轮构建已知尺寸族"（encoded 与 encoded+帧包装）。

### 11.4 尺寸与遗留

dnsb 286720 / x64 293888 / WH 292864 / extc2 281600 / pivot 283648 / x86 247296（余量 512B，未恢复——被对齐粒度吞掉，后续需更大收敛才有效）。

工具沉淀：`_re/rewrite_dnsput.py`、`_re/dns_layout.json`（从 git 解析的档位表）、`_re/verify_dnsput_equiv.py`（改用解析版）。〔2026-12-13 补注：这几个脚本和中间产物已清理。〕驱动：`pivot_regr4.py`/`extc2_regr4.py`/`dnsb_regr4*.py`。测试后 TS 复位 r2_nosm（ps 硬验证），监听器/子会话/Headless 已清。
