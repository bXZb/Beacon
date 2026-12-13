# Round-2 续：Host Profiles / 生成期 syscall / sleep_mask ON

- TS 已换 Malleable：`/root/4.9.1/r2_hostprof.profile`（default HTTP 指示器 + host profiles + `stage.syscall_method Direct` + `sleep_mask true`）
- 日志：`r2_hostprof.profile loaded`；payload 生成行写着 `System Call: Direct`
- 主 beacon `988387210` 回连 `http:8080` 成功（空 Host Profile / 默认 URI）
- 新 beacon `957216250` rundll32 → listener `http_hp:8081`

## 9. Host Profiles（pcap `/tmp/hp.txt`）

Listener `http_hp` hosts = `hp1.test.local,hp2.test.local`，目标 hosts 解析到 192.168.100.98（ping 通）。

| 时间 | Host | 请求 |
|---|---|---|
| 17:58:12 | `hp1.test.local:8081` | `GET /hp1.js?h=1` + `X-HP: one` |
| 17:59:12 | `hp2.test.local:8081` | `GET /hp2.js?h=2` + `X-HP: two` |
| 18:00:13 | `hp1.test.local:8081` | `GET /hp1.js?h=1` + `X-HP: one` |
| 18:01:13 | `hp2.test.local:8081` | `GET /hp2.js?h=2` + `X-HP: two`；`POST /hp2p?id=957216250` |

URI / Header / parameter **按 host 轮换**，不是一直用 malleable 默认 URI。

对照：旧 beacon `988387210` 仍打 `http:8080`：

```
GET /match HTTP/1.1
Host: 192.168.100.98:8080
```

`/match` 来自 default.profile 的 uri 池（`/ca /dpixel ... /match ...`），**没有** `/hp1.js`。空 Host Profiles 的 4.5 行为没被破坏。

## 12. 生成期 syscall_method

| beacon | 何时生成 | `bsyscall_method` 查询 |
|---|---|---|
| 988387210（旧） | 换 profile 之前 | `Current syscall method: None` |
| 957216250（http_hp） | profile 含 Direct 之后 | `Current syscall method: Direct` |

TS 启动日志：`Generating Payload: http -- ... System Call: Direct`。生成期默认值生效。

## 11. sleep_mask ON

profile `set sleep_mask "true"`。新 beacon `sleep 5` 后 HEART `lastf=1s`，按约 5s 间隔还在 checkin，**没有因为 BOF/mask 解码失败崩掉或停跳**。

sleep_mask **关闭**对比（4.5 trampoline）本轮没再重启 TS。

## 其它

- bof_res：仍未测
- Guardrails 字段格式 TS 报 `Length error parsing guardrail callback`（listener 里的 tab 串没被正确解析），与「不匹配也能上线」一致
