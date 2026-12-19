# 功能与矩阵完成度（2026-09-11；判定冻结 2026-10-02）

> 2026-12-16 摘要化：这是 2026-09-11 到 10-02 对官方 4.9.1 TS 的活测矩阵历史；完整原文在 `history/MATRIX-2026-10.md`。现行兼容状态以 TS 仓 `docs/OFFICIAL-COMPAT-LEDGER.md` 为准。**`src/client_smb_extc2.cpp` 引用本文件 §6.3，节号/路径不要改名或重排。**
> 当时的分支 `4.9.1`、工作树 `CobaltStrikeBeaconCppSource-main`、官方 TS `.98`、探针机 `.198` 都已成历史（分支删、.98 重装、2026-12-06 起配置块绑定自编译 TS）。

## 1. 总览（冻结于 2026-10-02，HEAD `805998c`）

x64 WinINet / WinHTTP / x86 WinINet 全通；dnsb / SMB·TCP pivot / ExtC2 全通（§6.3）；六通道回归全 MATCH；功能表（REST 26/26、BOF-PE、slots 128、DoH 等）当时均已过线。

## 2–5. 传输与套筒（摘要）

- §2 x64 WinINet（完整）；§3 x64 WinHTTP 我方套筒（`winhttpb.x64.dll`）；§4 x86 WinINet 我方套筒（§4.1 x86 cmd117、§4.2 三 DLL 全量回归 CI 36700547283）。
- §5 原则：本机不编，以 CI 为准。（2026-12-19 注：这是当时的原则。现在本机有 MSVC，出货件 CI 和本机都能出，见 `docs\BUILD.md`。）

## 6. dnsb / pivot / extc2 首轮活测（2026-09-30 深夜）

- §6.1 `pivot.x64.dll`：SMB/TCP 两链路全过。
- §6.2 `dnsb.x64.dll`：过线；根因定位并绕开 TS bootstrap 语义（首轮元数据信号）。
- §6.3 `extc2.x64.dll`：过线（2026-10-01 晨，全矩阵秒级往返）——TS 镜像槽 + 双修复 + 完整控制器契约；extc2 的 BOF/帧细节见 TS 账本 C-15/C-37。

## 7. 全量替换 + 六通道全量回归（2026-10-01 晚，HEAD ebf98d3）

client + teamserver 两条链换成当日构建；§7.1 替换范围、§7.2 回归结果（父会话新引导）全过。

## 8–11. 加固/事故（2026-10-02）

- §8 加固批次 1–21 + own-table 回归缺陷（HEAD 2050a30，CI 36897836605）；§8.1 代码批次、§8.2 回归。
- §9 sm-true 之谜破案（8c1e5b7）：own 表 SizeOfImage 偏移读错 + BOF 在 RW 页执行；修复+验证陷阱。
- §10 第二轮加固 A+B + 六通道回归（53d593d，CI 36969540988）。
- §11 D 批收敛 + tier-104 事故（805998c，CI 37003242690；活测抓到已修）。
