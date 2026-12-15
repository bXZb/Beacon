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

1. 推 `main`，等 `.github/workflows/build.yml` 跑完。它有 5 个 job：`dll`、`udrl`、`dll-x86`、`dll-x86-rest`、`tests`。换槽之前 `dll`、`dll-x86`、`dll-x86-rest`、`udrl`、`tests` 都要绿。**job 绿不等于测试跑过**：看 `tests` 日志里的用例计数行。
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

---

# 2026-09 旧台子规程（历史）

旧台子（官方 4.9.1 团队服务器、CrackSleeve、client jar overlay）的规程已归档到 `history/LIVE-OPS-old-2026-09.md`；现行做法只在上面的 §0。
