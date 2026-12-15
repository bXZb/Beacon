# 活测规程：现行做法在前，2026-09 的旧台子在后

> **[2026-12-13 整理]** 本文件分两部分。**第一部分（§0）是现行做法。** **第二部分（§1 起）是 2026-09 到 11 月旧台子的规程原文**，留作历史：
> 其中的分支名、仓库根、主机、路径和体积上限多数已经失效，失效的地方原地用“〔2026-12-13 注：…〕”标出来，不要照着做。
> 这个文件的路径被 TS 仓的 `c2profile/Lint.java` 引用，不要改名或搬动。

> **[2026-11-20 勘误] 本手册描述的交付路线已过时**：官方 4.9.1 TeamServerImage
> （GraalVM 镜像 blob）+ CrackSleeve + client-jar overlay 流程已被 **FrankenTS 自编译
> fat jar 主线**取代——现行 sleeve = 我方 jar 的 zip 条目（SleevedResource 无大小
> 校验，560KB 级 DLL 实跑中），stageless 交付 = own-exe wrap（模板+DLL+pad，无体积
> 上限）。本文的 cap 表（247808/307200/309248）仅在"向官方 4.9.1 镜像部署 sleeve"
> 这一历史场景下有效。仅存官方容器语义 = x86 stager（httpstager.bin 拉取 stage）。

---

## 0. 现行做法（2026-12-13）

### 0.1 硬约束

- **本机不编 C++**，也不要为了编它在本机装 VS。C++ 的出货件一律来自 GitHub Actions（`windows-2022`，MSVC）；本机只有 MSYS2 的 gcc 和 zig，用来做预检。
- 只动 **`main`**：它是唯一的开发线，推送一律推 main。`cmake` 是 LLVM / 混淆的研制线，不往 main 合。`4.9.1`、`feat/post-4.9.1` 这些旧分支已删；本机的工作树在 `cobaltstrike-ours\beacon`（2026-12-13 搬的，此前在 `cobaltstrike-beacon\feat-post-4.9.1`；上一级目录 2026-12-15 从 `cobaltstrike` 改名）；团队服务器仓在旁边的 `cobaltstrike-ours\cobaltstrike`，Arsenal Kit 在 `cobaltstrike-ours\arsenal-kit`。
- 仓库：`https://github.com/bXZb/Beacon.git`，现在是私有仓。原先这里写着“内容上照旧按公开仓对待，官方 Arsenal Kit 这类专有的东西不进仓”；这条约束用户 2026-12-13 已取消，仓里原有的那几样（`tools/kit_*.txt`、`evasion-lab/reference/`、`docs/history/SLEEP-MASK-HANDOFF.md`）照旧留着。
- PAT：`C:\Users\Administrator\Desktop\cobaltstrike\GITHUB_PERSONAL_ACCESS_TOKEN.txt`。**禁止**写入 `.git/config`、禁止出现在 commit、禁止 `git remote set-url` 带 token。
- GitHub 走代理 `http://127.0.0.1:10808`（直连会 reset）。
- 推送按 URL 推，这样不会动 `.git/config`；它也不会刷新 `origin/main` 这个跟踪引用，核对远端用 `ls-remote`。输出里的 token 要打码：

```bash
TOKEN=$(tr -d '[:space:]' < /c/Users/Administrator/Desktop/cobaltstrike/GITHUB_PERSONAL_ACCESS_TOKEN.txt)
git -c credential.helper= -c http.proxy=http://127.0.0.1:10808 push "https://x-access-token:${TOKEN}@github.com/bXZb/Beacon.git" main 2>&1 | sed "s/${TOKEN}/****/g"
git -c http.proxy=http://127.0.0.1:10808 ls-remote "https://x-access-token:${TOKEN}@github.com/bXZb/Beacon.git" refs/heads/main | sed "s/${TOKEN}/****/g"
```

- 活测判定：OUTPUT / ALT / PS / LS / 文件，**不要**只认 TASKED。
- 用户杀掉的 Headless 会话，未经允许不要再拉起来。
- PowerShell 5.1：含中文的 `.ps1` 必须 UTF-8 **带 BOM**，否则当 GBK 解析。
- **不要为了测试改这台机器的网络配置。** 测试台的地址由工作区的 `_re/lab_ip.sh` 从网卡读（DHCP 的，会变），不要写死。
- 测试跑在用户正在用的桌面上：不要弹任何窗口。
- 同一时刻只跑一条链或一个活测；链在跑的时候不改 TS 的源码，不重建 jar。
- 跑“预期会坏”的映像（冲出的、坏头的、模糊测试的样本）一律在“挂起创建 → 放进作业对象 → 恢复”的约束里跑。

### 0.2 交付链：从 CI 到 jar

1. 推 `main`，等 `.github/workflows/build.yml` 跑完。它有 7 个 job：`dll`、`udrl`、`covertvpn-v2`、`ndisprot-driver`、`dll-x86`、`dll-x86-rest`、`tests`；另有手动的 `trimlib.yml`。换槽之前 `dll`、`dll-x86`、`dll-x86-rest`、`udrl`、`tests` 都要绿。**job 绿不等于测试跑过**：看 `tests` 日志里的用例计数行。
2. 取回产物。一次 run 放一个新的空目录：

   ```bash
   python -I _re/ci_fetch.py <run-id> <dest-dir> <artifact-name> [<artifact-name> ...]
   ```

   它按 GitHub 记的 sha256 核对每个 zip，并在 `<dest-dir>/_manifest.json` 里记下 run、提交号、每个 artifact 的摘要和每个解出来文件的 sha256。release 构建从 2026-12-06 起不带构建戳，“这是哪一次构建的”就靠这份清单。
3. 先停掉团队服务器、客户端和测试台，再写槽（只在内容会变的时候才重写一个槽，所以提交里看得出什么真的动了）：

   ```bash
   python -I _re/deploy_sleeves.py <ci-dir>      # 15 个 DLL 槽和 2 个加载器对象，对应关系在脚本的头注释里；每个槽解码回读核对
   python -I _re/deploy_stagers.py <ci-dir>      # stager 的 blob 和清单，用的是 stager 那一次 CI 的目录
   ```

4. 重建 jar，核对字节数，再核对 jar 里的 sleeve 就是取回来的那一份：

   ```bash
   ./gradlew shadowJar
   python -I _re/jar_check.py <ci-dir> <stager-ci-dir>
   ```

5. **sleeve 和 TS 绑定**：2026-12-06 起配置块按新的编码烘焙，beacon 的 sleeve 必须和 TS 在同一个 jar 里一起换。新 sleeve 在官方 4.9.1 的团队服务器上上不了线。

### 0.3 测试台

测试台的脚本在工作区的 `_re/`（不在仓里）；profile、cna 和驱动脚本在 TS 仓的 `tsboot_run/`。

- 起一套栈、拆掉：`bash _re/gate_round.sh up <profile> <tag>` 起团队服务器和无界面客户端（`data/` 每次是新的）；`bash _re/gate_round.sh down <tag> [image.exe]`。`down` 不按 tag 区分栈，所以同一时刻只跑一套。
- 发一条命令、等一行日志、取最新的 beacon id：`gate_round.sh send <TAB 分隔的一行>`、`gate_round.sh wait <regex> [秒]`、`gate_round.sh bid`。睡眠的单位是秒。
- 开关都是环境变量：`FIRST_SLEEP=<秒>`（见 0.4）；`KITCNA=0` 不带 Arsenal Kit 起栈（默认带）；`SMCNA=<sleepmask.cna>`、`PICNA=<processinject.cna>` 把那两个 kit 自己的脚本也交给客户端。
- 地址由 `_re/lab_ip.sh` 给出，不要在脚本里写死。
- 回归链：`bash _re/verify_14.sh <后缀>`（4.11 默认值下的四步回归）、`bash _re/run_kit.sh <后缀>`（2026-12-12 起带 Arsenal Kit 的回归链）。日志以 `exit=` 结尾的步骤在重跑时跳过——被截断的链是续跑的，要重跑某一步就删它的日志。
- **`verify_14.sh` 的外层退出码恒为 0**：看里面每一步的计数行。

### 0.4 测试台的睡眠：每个会话的“第一觉”

beacon 导出时带的睡眠和抖动就是 profile 写的那两样（2026-12-13 起；在此之前 Loader 给 `.sleep` 登记了默认值 `"60s"`，所有 profile 的 `set sleeptime` / `set jitter` 都被静默忽略，beacon 一律睡 60 秒——已修，见 TS 仓账本“profile 的睡眠选项”一节）。写法二选一：`set sleeptime "<毫秒>"` 加 `set jitter "<0-99>"`，或者 4.9 的 `set sleep "<时长串>"`（`"5s"`、`"20 25"`、`"1d 13h 34m 45s 25j"`）；两种都写时 `sleep` 优先，不报错。写 60000 的 profile 每个新会话仍先付一分钟：上线之后发的 `sleep 5` 要等它第一次醒才被接走。

- 要短的第一觉：profile 里写短的 `sleeptime`（5000 就是 5 秒）。`FIRST_SLEEP=<秒>` 仍然可用：`gate_round.sh up` 给 profile 的副本追加一行 `set sleep`，压过 profile 自己的值（profile 自己写了 `set sleep` 就不动它）。`verify_14.sh` 和 `run_kit.sh` 默认带 5，现在只对写 60000 的 profile 还有作用。
- 量睡眠窗口的探针不要带 `FIRST_SLEEP`。也不要设 0：beacon 把小于 3 秒的睡眠当交互态（不掩蔽、连续轮询），3 到 5 秒才和真实路径一致。
- 新写的活测等“第一次醒”一律等应答，不要写死秒数。
- 离线核对一个 profile 烘进 beacon 的睡眠和抖动：`java -cp <jar> _re/SleepOfProfile.java <profile>...`。

### 0.5 停一条链或一个活测的顺序

先停链的 bash（`TaskStop`，或 `_re/stop_proc.ps1 -Name '^bash\.exe$' -Pattern '<脚本名>'`），再停测试进程（`_re/stop_proc.ps1 -Pattern '<脚本名>'`），再 `_re/chain_pids.ps1 -Kill`，再 `bash _re/gate_round.sh down <tag> "<image>"`，最后用 `_re/field.ps1` 看残留。顺序反了，一个套件死掉只会让链接着跑下一个。按进程句柄和启动时间核对，不要用从日志里读来的 pid。

### 0.6 cap 表和 TS 的 1 MB 预算

第二部分 §3、§4 里的 cap 表（247808、307200、309248、295968 等）是官方 4.9.1 镜像里 blob 槽的容量，2026-11-20 起作废：我方的 sleeve 是 jar 的 zip 条目，DLL 本体没有体积上限（release 构建在 398 到 659 KB）。

TS 侧的 `Lint.java` 在 stage 变换后的结果超过 1 MB（`1048576`）时报错。那只是一个合理性的预算，和 cap 表没有关系。真正的约束来自 psexec：它把整个服务 EXE 当成一个任务下发，而 beacon 一次最多取 1 MB（`src/clientint.h` 的 `MAX_GET`）。Arsenal Kit 的 `artifactkit_stage_size` 因此定在 786432。

---

# 第二部分：2026-09 旧台子的规程（历史）

〔原文的引子，只对当时成立〕给后续会话直接照做。路径以本机 `C:\Users\Administrator\Desktop\cobaltstrike` 为准。

## 1. 硬约束

〔2026-12-13 注：现行的约束见 §0.1。下面“只动分支 `4.9.1`”和“仓库（公开）”两条已经变了：现在只动 `main`，仓库是私有的。〕

- **本机不编 C++**。改完 commit + push，等 GitHub Actions。不要在本机装 VS 去编。
- 只动分支 **`4.9.1`**。`main` 保持 4.5 基线。
- 仓库：`https://github.com/bXZb/Beacon.git`（公开）。
- PAT：`C:\Users\Administrator\Desktop\cobaltstrike\GITHUB_PERSONAL_ACCESS_TOKEN.txt`。**禁止**写入 `.git/config`、禁止出现在 commit、禁止 `git remote set-url` 带 token。
- GitHub 走代理 `http://127.0.0.1:10808`（直连会 reset）。
- 活测判定：OUTPUT / ALT / PS / LS / 文件，**不要**只认 TASKED。
- 用户杀掉的 Headless 会话，未经允许不要再拉起来。
- PowerShell 5.1：含中文的 `.ps1` 必须 UTF-8 **带 BOM**，否则当 GBK 解析。
- 写文件再跑脚本；不要 `python -c` 里塞反斜杠正则（bash 工具会吃掉 `\`）。

---

## 2. 推送并跑 GitHub Actions

仓库根：`CobaltStrikeBeaconCppSource-main`。
〔2026-12-13 注：现在是 `cobaltstrike-ours\beacon`（分支 main；2026-12-13 从 `cobaltstrike-beacon\feat-post-4.9.1` 搬过来，2026-12-15 上一级目录改名）。下面命令里的 `4.9.1` 分支已删，现行推法见 §0.1。〕

```powershell
Set-Location C:\Users\Administrator\Desktop\cobaltstrike\CobaltStrikeBeaconCppSource-main
$env:https_proxy  = 'http://127.0.0.1:10808'
$env:http_proxy   = 'http://127.0.0.1:10808'
$tok = (Get-Content -Raw ..\GITHUB_PERSONAL_ACCESS_TOKEN.txt).Trim()
git push "https://x-access-token:${tok}@github.com/bXZb/Beacon.git" 4.9.1
```

查最近一次 run（同样带 proxy + Bearer）：

```powershell
$h = @{ Authorization = "Bearer $tok"; 'User-Agent' = 'beacon-ops' }
Invoke-RestMethod -Headers $h -Uri 'https://api.github.com/repos/bXZb/Beacon/actions/runs?branch=4.9.1&per_page=5'
```

必须等 **`dll` / `dll-x86` / `tests` 全绿** 再套筒。刚结束的 job log 可能 404 约一分钟，重试或下 `.../runs/{id}/logs` zip。

### 2.1 下载 artifact

浏览器：`https://github.com/bXZb/Beacon/actions/runs/<id>` → `beacon-x86` / `beacon-x64` / `beacon-winhttp-x64`。

API（zip 解到仓库外 `ci-artifacts\<runid>\`，已 gitignore）：

```
GET /repos/bXZb/Beacon/actions/runs/<id>/artifacts
GET /repos/bXZb/Beacon/actions/artifacts/<artifact_id>/zip
```

x86 产物路径：`Win32/Release/beacon.dll`（zip 里可能带目录）。明文必须 **≤ 247808**。〔2026-11-20 起作废，见 §0.6。〕

---

## 3. CrackSleeve 编码

〔2026-12-13 注：本节和 §3.1、§4 讲的是官方镜像加 client jar overlay 的路线，已被 §0.2 取代。`4.9.1\CrackSleeve4.9`、`Desktop\4.9.1`、`Desktop\4.9.1\out\artifacts` 这些目录都不在了；JDK 在 `Desktop\jdk-21.0.12.1`，不在 Program Files。（2026-12-14 更正：JDK 21 已删，现用 `C:\Program Files\Java\jdk-25.0.5.1`，Gradle 9.9.4。）〕

4.9.1 TS 是 GraalVM `TeamServerImage`，套筒在镜像里，**不是** jar 的 `sleeve/`。**监听器启动时 generate** = 明文 DLL → CrackSleeve encode（+32B XOR）→ 覆盖镜像 blob + 长度 4 字节。

**`bspawn` / Headless `exportLocal` 不读 TS 槽。** spawn 在 **Headless JVM** 里 `SleevedResource.readResource("resources/beacon.dll")` → `CommonUtils.readResource("sleeve/beacon.dll")`：优先 CWD 相对文件，否则 jar 条目。x86 活测必须 overlay **client jar + CWD 影子**（见 §3.1）。TS 槽只给 TeamServerImage 自己的 `export()` / 监听器 generate 用。

目录：`C:\Users\Administrator\Desktop\cobaltstrike\4.9.1\CrackSleeve4.9\`

| 套筒 | Decode 文件 | 明文 cap | 编码 cap |
|---|---|---|---|
| x86 wininet | `Resource\Decode\sleeve\beacon.dll` | 247808 | 247840 |
| x64 wininet | `Resource\Decode\sleeve\beacon.x64.dll` | 307200 | 307232 |
| x64 winhttp | `Resource\Decode\sleeve\winhttpb.x64.dll` | 309248 | 309280 |

```powershell
# 推荐：统一入口（见 §4）
python C:\Users\Administrator\Desktop\cobaltstrike\cs-agscript-mcp\scripts\patch_ts.py --slot x86 --dll <beacon.dll> --encode --restart --profile r2_nosm

# 只编码 x86（encode_beacon_x86.ps1 会取 ci-artifacts 里最新 beacon.dll）
powershell -NoProfile -File C:\Users\Administrator\Desktop\cobaltstrike\cs-agscript-mcp\scripts\encode_beacon_x86.ps1
```

**禁止** `java ... CrackSleeve encode | Select-Object -First 1`：管道会把编码结果吃成 0 字节。让 Java 自己写 `Resource\Encode\...`。

`CrackSleeve encode` 会把 `Resource\Decode\sleeve\` **全部** 再编码一遍。只替换了 `beacon.dll` 时，其它 Encode 产物也会被重写；overlay 时只拷 `Encode\sleeve\beacon.dll`。

JDK：`C:\Program Files\Java\jdk-21.0.12\bin\java.exe`，`-cp cobaltstrike-client.jar;.`，工作目录必须是 `CrackSleeve4.9`。

### 3.1 Overlay client jar（spawn 真正走的路）

Headless 工作目录必须是 jar 所在目录，这样 `new File("sleeve/beacon.dll")` 能盖住 jar 里的官方条目：

| 目标 | 路径 |
|---|---|
| CWD 影子（优先） | `C:\Users\Administrator\Desktop\4.9.1\out\artifacts\sleeve\beacon.dll` |
| fat jar 条目 | `C:\Users\Administrator\Desktop\4.9.1\out\artifacts\4.9.1.jar` → `sleeve/beacon.dll` |
| 源树备份 | `C:\Users\Administrator\Desktop\cobaltstrike\4.9.1\src\sleeve\beacon.dll`（`build.ps1` 打 fat jar 时用） |

步骤：CI `beacon-x86` 明文 `Win32/Release/beacon.dll`（≤ 247808）→ 写入 CrackSleeve `Resource\Decode\sleeve\beacon.dll` → `CrackSleeve encode` → 把 `Resource\Encode\sleeve\beacon.dll`（≤ 247840）同时写到上表三处。改 jar 前备份（例如 `4.9.1.jar.pre_<sha>`）。

GitHub artifact zip 若 302 到 Azure blob：**重定向请求不要带 Authorization**，否则 401/415。

判别用 **TimeDateStamp** 和 ReWolf `66 8C D8 66 8E D0`，不要用 `MZRE`（MalleablePE）。`cmd117probe` 已从树里删除（`b243338`）。x86 `setExportName() failed` 不能当「官方 vs 我方」：CI 导出名已经是 `beacon.dll` 时是 no-op。

过线：新 spawn 的 x86 rundll32 CHECKIN = 明文+8（CI 245760 → **245768**），进程里是这次 CI 的时间戳，不是官方 `0x64F88C5F`。

---

## 4. Patch TeamServer（`patch_ts.py`）

〔2026-12-13 注：历史。`patch_ts.py` 现在位于工作区的 `tools/cs-agscript-mcp/scripts/`；`ci-artifacts/patch_all_slots.py` 已不在盘上；`.98` 在 2026-11-19 重装过，这一节里的主机、路径和口令都不再有效。〕

脚本：`cs-agscript-mcp/scripts/patch_ts.py`。它 SSH 到 `192.168.100.98`，改 `/root/4.9.1/TeamServerImage_patched`。〔2026-12-13 注：原句在这里写着那台主机的 root 口令，整理时删去了。〕

槽位（编码 blob，长度在 slot-4）：

| `--slot` | VA | 编码 cap | 备份后缀 | 远端临时名 |
|---|---|---|---|---|
| `x86` | `0x054968E0` | 247840 | `.pre_beacon_x86` | `/tmp/beacon.dll.enc` |
| `x64` | `0x04B40EE0` | 307232 | `.pre_beacon_x64` | `/tmp/beacon.x64.dll.enc` |
| `winhttp` | `0x05624CC0` | 309280 | `.pre_winhttpb` | `/tmp/winhttpb.x64.dll.enc` |
| `extc2` | `0x0553E9A0` | 295968 | `.pre_extc2_x64` | `/tmp/extc2.x64.dll.enc` |
| `dnsb64` | `0x055DA860` | 304160 | `.pre_dnsb_x64` | `/tmp/dnsb.x64.dll.enc` |
| `pivot64` | `0x058CD600` | 297504 | `.pre_pivot_x64` | `/tmp/pivot.x64.dll.enc` |

dnsb64/pivot64 于 2026-10-01 定位：官方 jar sleeve 字节指纹在镜像内唯一命中。多槽批量打参见 `ci-artifacts/patch_all_slots.py`（一次读写镜像打全部槽）。**残留监听器会在 TS 重启时抢端口**（extc2 全家用 2222、dns 全家 :53）：启动日志里 `Address already in use` = 有监听器没绑上，先 `listener_delete` 掉历史监听器再建新的。

```powershell
# 编码 + 写入 x86 槽 + 用 r2_nosm.profile 重启 TS
python ...\patch_ts.py --slot x86 --dll C:\path\beacon.dll --encode --restart --profile r2_nosm

# 已编码文件直接打槽
python ...\patch_ts.py --slot x86 --dll C:\...\CrackSleeve4.9\Resource\Encode\sleeve\beacon.dll --restart --profile r2_nosm

# 只重启（改完 profile、或 Headless 掉线后需要新 TS）
python ...\patch_ts.py --restart-only --profile r2_nosm
```

`--profile` 对应 `cs-agscript-mcp/scripts/` 下文件，会上传成 `/root/4.9.1/<name>.profile`：

- `r2_nosm`：wininet、`sleep_mask false`、`syscall_method "Direct"`（x86 活测默认）
- `r2_winhttp`：WinHTTP 套筒
- `r2_hostprof`：Host Profiles

重启 TS **会踢掉所有 Headless**。打完套筒再开 agscript，不要先开再打。

底层仍可用旧脚本：`patch_beacon_x86_slot.py`（跑在 TS 上）、`apply_beacon_x86_sleeve.py`、`apply_winhttpb_sleeve.py`。新工作用 `patch_ts.py`。

SSL `-Djavax.net.ssl.keyStore=./cobaltstrike.store` 四个 `-D` 不能少，否则 fingerprint NPE。监听 IP 用 **LAN `192.168.100.98`**，不要 `127.0.0.1`。`mv` 覆盖正在跑的镜像会丢掉 exec bit，脚本里 `chmod +x`。

---

## 5. Headless Aggressor 矩阵

### 5.1 启动

〔2026-12-13 注：现行的台子见 §0.3。下面 jar、JDK、cna 三个路径都已失效：jar 是 TS 仓的 `build/libs/cs-gradle-4.9.1-SNAPSHOT-all.jar`，JDK 在 `Desktop\jdk-21.0.12.1`，cna 是 TS 仓的 `tsboot_run/headless_franken.cna`。（2026-12-14 更正：JDK 21 已删，现用 `C:\Program Files\Java\jdk-25.0.5.1`。）〕

```powershell
$jar  = 'C:\Users\Administrator\Desktop\4.9.1\out\artifacts\4.9.1.jar'
$java = 'C:\Program Files\Java\jdk-21.0.12\bin\java.exe'
$cna  = 'C:\Users\Administrator\Desktop\cobaltstrike\cs-agscript-mcp\scripts\headless_drive.cna'
# CWD 必须是 artifacts，CWD 影子 sleeve/beacon.dll 才能盖住 jar
Set-Location (Split-Path $jar)
& $java -XX:+UseParallelGC -Xms256m -Xmx1g -cp $jar aggressor.headless.Start `
  192.168.100.98 50050 grok-hlXX 123456 $cna
```

先用 **`-XX:+UseParallelGC -Xms256m -Xmx1g`**。不行再 `-XX:+UseParallelGC -XX:+AggressiveHeap`。不要并行再起一份 AggressiveHeap（会把已有 Headless 挤死）。

- 用户名每次换 `grok-hl*`，不要和 GUI 抢同一个。
- CNA 轮询 `scripts\r1_inbox.txt`，一行：`CMD\targ1\targ2...`（真正的 TAB）。
- 日志 `r1.log`：`TIME\tTYPE\tBID\tTEXT`。
- `wait()` 用**字符下标**且 `newline=""`。Windows 日志是 `\r\n`，按行 split 会让 pos 错位。

### 5.2 驱动脚本

Python 写 inbox、读 `r1.log`。可复用：

| 脚本 | 用途 |
|---|---|
| `r1_drive.py` / `r2_drive.py` | 早期 x64 矩阵 |
| `c1_x86_matrix.py` | x86 核心矩阵（改脚本里的 CHILD bid） |
| `c1_x86_cmd117.py` | 新 spawn x86 再跑 cmd 117 |
| `c1_x86_1ffbde2_live.py` | spawn + 扫 TimeDateStamp/ReWolf + store EA（`1ffbde2` 结案） |
| `c1_supplement_live.py` | 无探针套筒：store 117 + hashdump + WinHTTP 尝试 |
| `c1_nostore_retry.py` | store unload 完成后再非 store EA |
| `c1_winhttp_cmd117.py` | `r2_winhttp` 下 spawn `http_wh2`，CHECKIN 须 **290312** |
| `c1_x86_cmd117_child.py` | 已有 x86 子会话只跑 117 |
| `b3_cmd117_live.py` | x64 父会话 cmd 117 对照 |
| `c1_x64_ea_live.py` | Defender 关闭后的 x64 EA 回归 |

inbox 命令（见 `headless_drive.cna` `run_cmd`）：`target` `dump` `pick` `spawn` `pwd` `ls` `shell` `ps` `getuid` `steal_token` `rev2self` `syscall_method` `clipboard` `inline_execute` `data_store_load` `data_store_list` `data_store_unload` `execute_assembly` `hashdump` `mimikatz` `upload` `download` `screenshot` `keylogger` `socks` `sleep` `exit` `listener_create` …

`data_store_load` 的 type：BOF 用文件本身；EA 用 `dotnet` + `ea\hello.exe`。命中 store 后 `execute_assembly` 才走 **cmd 117**（日志 `Executing the .NET program from Data Store`）。未命中则走普通 70/71/87/88。非 store EA 必须等 `Removed` / list 为空再发，否则客户端仍按 store hash 走 117。

WinHTTP 套筒：TS profile 必须 `http-beacon { set library "winhttp"; }`（`r2_winhttp`），spawn CHECKIN **290312**。默认 `r2_nosm` 是 wininet，对 `http_wh2` spawn 会得到 **307208**，那不是 `winhttpb.x64.dll`。测完改回 `r2_nosm`。

### 5.3 判定

```
PASS: 日志里有 OUTPUT/ALT/PS/LS 且含预期针（如 grok-ea-117）
FAIL: 只有 TASKED；或 lastf 从 Ns 变成 Nm 且后续 pwd 无 OUTPUT
```

`ps` 压缩格式分隔符是字面量 `t` / `n`，不是 tab/newline。

Guardrails 字段必须真正的 tab（CNA 里 `URLDecoder.decode("%09")`）。Sleep `replace("|")` 是正则，会拆错字段。

SOCKS 绑在 **TeamServer** `192.168.100.98`，不是 Headless 那台 Windows。UDP ASSOCIATE 的 DST.PORT = 本机 UDP 源端口。

### 5.4 常用环境

〔2026-12-13 注：这是 2026-09 的台子。`.98` 已重装，TS 现在跑在本机；hello.exe 现在位于工作区的 `tools/cs-agscript-mcp/scripts/ea/hello.exe`。〕

| 项 | 值 |
|---|---|
| TS | `192.168.100.98:50050` 密码 `123456`；HTTP 8080 |
| 探针 | `192.168.100.198` `DESKTOP-4CPCB7A` |
| 操作机 / 优先保活的 x64 父 | `DESKTOP-EUEJDE2`；`890778478` pid **17600** `beacon_x64.exe` |
| hello.exe | `cs-agscript-mcp/scripts/ea/hello.exe`（PE32 x86）→ stdout `grok-ea-117` |

生成 x86 payload 时 TS 可能打 `new string table not found` / `setExportName() failed`：MalleablePE 警告，**只要 INITIAL 出来就不是生成失败**。

---

## 6. 改 implant 时不要做的事

排查 cmd 117 已证明无效、且已从树里删除：

- `src/x86trace.h` / HKCU `Software\x86bc`
- `%TEMP%\x86ea.txt` / `Public\x86ea.txt`
- `BeaconOutput` sendNow + `http_flush_post`（GET 后 `connect_h` 不能用；close+init 仍无 OUTPUT）
- x86 挂起进程 skip CRT / RtlCreateUserThread / APC-s
- SetThreadContext 忽略 `lpParameter` 只改 EAX
- job 超时 `TerminateProcess` 代替 `pipe_try`
- `src/cmd117_probe.h`、管道 `'1'/'2'/'3'`、`C:\Users\Public\cmd117_force_x86` / `cmd117force_x86`（`b243338`）

需要面包屑时：用已有 job 回调，或 `post_error_dd` 一次（走下一轮 POST）。不要再开 `http_flush_post`。不要把 `spawn_patsy(TRUE)` / force-x86 当产品修复。

**保留的真修复**：`GargleSleep` 16KB 堆分配（x86 `__chkstk`）；`1050045` guardrails needle 只在 `guard_region`；`1ffbde2` cmd 117 作业参数 = store 余下 assembly + extra。

---

## 7. 文档索引

〔2026-12-13 注：下表的路径已按归档后的位置更新；全仓的文档索引在 `docs/README.md`。〕

| 文件 | 内容 |
|---|---|
| `docs/MATRIX.md` | 2026-09 到 10-02 对官方 TS 的活测矩阵（历史） |
| `docs/LIVE-OPS.md` | 本文件：§0 是现行做法，后面是旧台子的规程 |
| `docs/history/CMD117-X86-HANDOFF.md` | x86 cmd 117 早期注入排查（已结案，勿当实验笔记改） |
| `docs/history/CMD117-X86-FEEDBACK.md` | 排查经过 + 结案活测 |
| `docs/history/CMD117-X86-DELIVERY.md` | spawn 走 client jar，不是 TS 槽 |
| `docs/history/CMD117-X86-DELIVERY-HANDOFF.md` | 交付接手（已结案） |
| `docs/history/CMD117-X86-DELIVERY-FEEDBACK.md` | 交付写回：CWD/jar overlay |
| `docs/LIVE-HTTP-X64.md` | x64 活测原始结论（§9 x86 掉线是过时记录） |
| `docs/BUILD.md` | MSVC/CI 工程 |
| `docs/WIRE-PROTOCOL.md` | 线缆协议 |
| `docs/history/NEXT-HANDOFF.md` | C1 结案后下一会话（mimikatz / WinHTTP 尾巴 / dnsb） |
| `docs/history/NEXT-FEEDBACK.md` | 那个会话写回 |
| `docs/history/SLEEP-MASK-HANDOFF.md` | x64 sleep_mask BOF 卡死接手 |
| `docs/SLEEP-MASK-FEEDBACK.md` | 那个会话写回 |
