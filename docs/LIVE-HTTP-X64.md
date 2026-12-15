# Live 结论：CS 4.9.1 协议兼容 HTTP WinINet x64（2026-09 历史摘要）

> 2026-12-16 摘要化；完整原文见 `_archive/docs-backup-2026-12-16/`，分轮备忘在 `history/`（r1_report、r2_report、r3_report）。

- 测试对象：官方 4.9.1 团队服务器 / 客户端 + 我方 x64 WinINet beacon；`r1_report`/`r2_report`/`r3_report` 为分轮记录。
- 结论总表：会话建立、pwd、steal_token、BOF 资源、SOCKS、上传下载、data store、execute-assembly（cmd 117）等均过线；`bof_res`（setting 74）与 cmd 117 from data store 有专门记录。
- 当时发现/处理：SOCKS UDP 测法固定（防假失败）；`steal` 跨会话单列不判协议失败；`winhttpb.x64.dll`（B1）与 x86 `beacon.dll`（B2）套筒结论已被 `MATRIX.md` 取代。
- 明确不在本结论内：非 HTTP 通道、later 4.10+ 功能。现行矩阵看 `MATRIX.md` / TS 账本。
