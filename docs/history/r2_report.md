# Round-2 续测（Headless 误停后恢复）

- 恢复：`grok-hl2` + `headless_drive.cna`，JDK 21 AggressiveHeap/UseParallelGC
- 主 beacon `988387210` 仍在，`lastf=2ms`（interactive 残留）
- 时间：2026-09-02 17:28–17:34
- 原文：`r1.log` 从 `READY headless drive up` 17:28:10 起

## SOCKS5（再测）

| 项 | 结果 |
|---|---|
| TCP | **通过**。`192.168.100.98:21081` 握手 `\x05\x00`，example.com → `HTTP/1.1 200 OK` |
| UDP ASSOCIATE | **失败（可复现）**。控制连接 RST `WinError 10054`。beacon 未掉线（lastf 仍毫秒级） |

结论：TCP 通、UDP 一开控制连接被踢。与第一轮 21080 相同。cmd 103/104 这条路径在当前 implant/TS 上不通。

## Guardrails（单独 listener，未碰主 `http:8080`）

| listener | port | guards（tab: ip/user/server/domain） | spawn | 上线 |
|---|---|---|---|---|
| `http_gok` | 8084 | `"" / Administrator / DESKTOP-4CPCB7A / ""` | INITIAL `1570672918` rundll32 | **alive lastf=6s**（匹配，应上线） |
| `http_gbad` | 8085 | `"" / Nobody / NOHOST / ""` | INITIAL `900597388` rundll32 | **alive lastf=57s**（不匹配，官方应起不来） |

`http_gbad` 仍然 checkin 成功 → **当前这颗 C++ `beacon.x64.dll` 没有按官方 4.9 挡住不匹配的 guard**（或 listener 的 `guards` 字段没进 payload）。匹配侧能上线，说明 spawn/新 listener 端口 8084/8085 本身是通的。

## 未测（要改 TS 全局 profile 并重启，会踢 GUI）

- **Host Profiles**：要在 Malleable 里写 `http-host-profiles { profile { set host-name ...; http-get { set uri ... } } }`，listener 配 ≥2 host，再抓 URI/Header。现网 default profile 是空 Host Profiles。
- **sleep_mask 开关**：`.stage.sleep_mask` 是生成期全局项，不能只对一个 listener 改。
- **profile syscall_method**：`.stage.syscall_method` 同样是生成期；运行时 `bsyscall_method` 第一轮已测。
- **bof_res**：没有读 `BeaconGetValue("bof_res")` 的 BOF。

现网主 listener 仍是空 Host Profiles 的 `http:8080`，4.5 默认 URI 行为没被这次 listener_create 破坏（988387210 一直在跳）。
