# 构建指南

> 2026-12-13 补注：复核过“快速开始”“工具链”“测试”三节，仍准。交付和 CI 的描述已按现状更正并标了日期；“体积硬约束”一节是官方容器时代的历史，已加勘误。
> 2026-12-19 补注：干活的这台机器装了 VS 2022 Build Tools（和 CI 同一代的 v143），出货件可以从本机构建取了，见下面“出货件的两个来源”。“工具链”一节按实测重写：原来写的两个默认值（v142、SDK 19041）从第一笔提交起就没生效过。

## 快速开始

```powershell
.\build.ps1                 # 构建全部四个变体（beacon/dnsb/extc2/pivot）的 x64 Release
.\build.ps1 -Project dnsb   # 单独构建某个变体
.\build.ps1 -Project beacon -HttpLibrary winhttp  # CS 4.9 WinHTTP 套筒 winhttpb.x64.dll
.\build.ps1 -Project beacon -Platform Win32       # x86 套筒 beacon.dll（需 lib/tomcrypt.x86.lib）
.\tests\run_tests.ps1       # 编译并运行宿主机侧测试（需 MSVC 环境）
```

要有 MSVC。VS 2022 Build Tools 就够，不必装 IDE：工作负载“使用 C++ 的桌面生成”（`Microsoft.VisualStudio.Workload.VCTools`），带 x64/x86 生成工具（v143）和 Windows 10 SDK。`build.ps1` 自己用 vswhere 找 MSBuild，不用先进 Developer Command Prompt；`tests\run_tests.ps1` 直接调 `cl`，要在那个环境里跑（或者用 `_re/winlab/local_build.py --tests`，见下）。

产物：`x64\Release\<name>.x64.dll` 或 `Win32\Release\<name>.dll` + 同名 `.map`。
`-HttpLibrary winhttp` 时 x64 产物为 `winhttpb.x64.dll`。
（2026-12-13 补注：这里原来还写着“TS 槽明文上限 309248 B”和 x86 槽的“明文上限 247808 / 编码 247840-32”，那是官方容器时代的约束，2026-11-20 起作废——`2f32f2f` 删了 `build.ps1` 里的检查，这份文档当时漏改。DLL 本体现在没有体积上限，我方的 release 构建在 398–659 KB。）
x86 库：`lib/tomcrypt.x86.lib` / `lib/tommath.x86.lib` 已入库（2026-12-16 起，来自 CI run 49454272592 的 `beacon-x86` 工件）；重编配方（原 `thirdparty/`）同日起移出本仓，本机在 `_components/thirdparty/`。（2026-12-13 补注：`dll-x86` 作业从 2026-11-05 起还编 dnsb 的 Win32；`dll-x86-rest` 作业从 2026-12-06 起编 pivot、extc2、winhttpb 的 Win32。）

### 出货件的两个来源

出货件（15 个 DLL 槽的构建、两个加载器对象、宿主 EXE 模板、stager）有两个来源，写进自编译 TS 的 jar 的规程是同一套（`docs/LIVE-OPS.md` 的 §0）：

- **CI**：推 `main`，GitHub Actions（`windows-2022`，MSVC）编，从 run 的 artifact 取回。
- **本机**（2026-12-19 起）：`python -I _re/winlab/local_build.py`（工作区的 `_re/`，不在仓里）。它照 `build.yml` 的出货步骤，在用 `git archive` 导出的一份 HEAD 上编（`--worktree` 编工作树），产物摆成和取回的 run 一样的目录、带同样的清单，换槽和核对的脚本原样能用。约 3 分钟；加 `--tests` 连 CI `tests` job 的三步一起跑。任何一步红了就不留输出目录。它不跑 stager 自测（那个每个用例要在桌面上弹一个记事本窗口）：stager 靠和 CI 同一提交的 blob 逐字节相同来把关。

本机和 CI 的差别（2026-12-19 实测，同一提交 `141ab71`，工具集 v143、SDK 10.0.26100 两边相同；`_re/winlab/local_vs_ci.py`、`diffsets.py`、`map_norm_diff.py`）：

| 件 | 本机对 CI |
|---|---|
| stager（34 个 blob）和两份 stager 清单 | 逐字节相同 |
| 两个加载器对象 | 团队服务器取用的代码节（5873 / 5734 字节）和全部数据节逐字节相同；对象文件整体各大 72 字节（调试信息里带着源码路径，校验和随之不同） |
| 宿主 EXE 模板 | 大小、各节、导入表相同，只差链接时间戳 |
| DLL（13 个） | 同一份构建：大小全同（x64 beacon 607,744）；字节只差 PE 时间戳（3 字节）和它在 `.rdata` 里的副本、`.text` 里由构建戳算出的密钥常量（x64 每份 6–26 个 8 字节）、`.rdata` 里由构建戳派生的加密字符串和表，合计每份 587–1,802 字节——两次 CI 构建之间不同的也是这些位置。映射表里每个符号的地址和大小都相同；表面差异见表下 |

所以在本机装着和 runner 相同的 SDK 时，本机编的每一件都和 CI 的是同一份构建。DLL 的字节不会逐字节相同：每次构建的构建戳不同，由它派生的密钥和加密字符串跟着不同，CI 自己的两次 run 之间也是这样。判“是不是同一份”不要看 sha256，用三份构建比：`python -I _re/winlab/diffsets.py <CI 目录> <本机目录 A> <本机目录 B> <相对路径>…`（A、B 是同一提交在本机编的两次；它只认“只差构建戳及派生数据”，拿别的变体当第三份会红）。SDK 不钉的代价：哪台机器装了更新的 SDK，那一边编出的 DLL 就会变（CRT 随 SDK 走），所以换了 SDK 先比一次；本机编的 DLL 第一次进槽之前跑一遍回归链。

映射表有一处表面差异，不在文件字节里（`_re/winlab/map_norm_diff.py` 把每一行归类）：x64 的映射表里 `.pdata` 展开信息在同一个地址下的若干 `$unwind$` 符号列出顺序不同，符号和地址相同；x86 的五份逐行相同。2026-12-19 下午加 `/utf-8` 之前还有第二处——本机编的 `LIT()` 行号标签比 CI 的小 1，原因见“工具链”表的源码字符集一行。
（2026-12-19 之前这里写着“本机不编”：那时本机没有 MSVC。）
（2026-12-13 补注：这里原来写的 CrackSleeve、client jar overlay、`patch_ts.py`、`Desktop\4.9.1` 是官方镜像时代的路线，已废，那些目录也不在了。）

## 工具链（2026-12-19 按实测重写）

| 项 | 默认 | 说明 |
|---|---|---|
| 工具集 | v143（`toolset.props`） | 和 CI 同一代：`build.yml` 自第一笔提交起每次都显式传 v143，全绿；`windows-2022` runner 的 VCToolsVersion 是 14.44.35207。本机 VS 2022 Build Tools 17.14.47（工具集目录同名 14.44.35207，`cl.exe` 文件版本 19.44.35230）上 x64 / Win32 用 v142、v143 各编一遍（2026-12-19）：零 ICE，告警的条数和编号相同，v143 的 DLL 大 0.4%（x64 +3,584 字节、Win32 +1,536），多出的约四成是 CRT |
| v142 | 备选 | 原作者的实机经验值：当时 v143 触发 winnt.h C1017 / winreg.h C1001 ICE、v141 让 CL.exe 崩，没记 14.3x 的小版本，没能复现。别的环境真遇到编译问题再 `/p:BeaconToolset=v142` 切回 |
| SDK | 不钉 | 没传 `-SDK` 时 MSBuild 取机器上最新的一份：runner 上现在是 10.0.26100.0（run 50439486658 的日志），CI 的出货件都是它编的；本机原有 10.0.19041.0，2026-12-19 加装了 10.0.26100.0（随后卸掉了 19041），不钉时两边用的相同。原作者记的“26100 有回归”在 CI 上没有出现。要钉住用 `/p:BeaconSDK=<版本>`。不钉的代价：哪台机器装了更新的 SDK，那一边编出的 DLL 就会变，换了 SDK 先和 CI 比一次 |
| 源码字符集 | UTF-8（`/utf-8`，`common.props`，2026-12-19 加） | 源文件是不带 BOM 的 UTF-8，注释里有中文。不带这个选项时编译器按系统代码页解码：中文 Windows（GBK）上，一行注释若以 3 字节的汉字结尾，换行符会被当成双字节字符的后半截吃掉，这一行和下一行并成一行。`src/boff.cpp` 就有一行这样的中文注释，本机编出的 `__LINE__`（`LIT()` 的标签）因此比物理行号小 1，映射表和 CI 对不上（runner 是英文代码页，没有这个问题；六行代码就能复现：GBK 下 `__LINE__` 是 6、7，`/utf-8` 下是 7、8）。若那是 `//` 注释、下一行是代码，本机编出的会悄悄少一行代码。字符串里没有非 ASCII 字符，所以这个选项不改变 DLL 的字节（对 CI run 49454272592 用三份构建比过） |
| 编译器架构 | 64 位 cl（HostX64） | `common.props` 已锁 `PreferredToolArchitecture=x64`；32 位 cl 编大模板会 C1060 |
| LTCG | 关 | 保持关闭 |

2026-12-19 之前这张表写着“默认 v142 / SDK 19041”，而 CI 用的是 v143 和 26100。两个默认值都写在 `common.props` 里，那是在 `Microsoft.Cpp.props` 之后导入的，而工程里 `PlatformToolset` 和 `WindowsTargetPlatformVersion` 那两行在它之前就求值了——所以从第一笔提交起就没生效过：不传 `-Toolset` 时 MSBuild 报 `Platform Toolset = 'v100'`，CI 没撞上是因为它每次都显式传。现在工具集的默认值在 `toolset.props`（每个工程在导入微软的默认值之前导入它），SDK 的死默认值删了。

以上默认值集中在 `toolset.props` 和 `common.props`，命令行可用 `/p:BeaconToolset=` `/p:BeaconSDK=` 覆盖；
CI（`build.yml`）继续每次显式以 `-Toolset v143` 运行，不靠默认值——默认值以后再动，CI 编的不会跟着悄悄变；“工具链漂移”也在 CI 上尽早暴露。

## 工程布局

- `toolset.props`、`common.props` —— 四变体共享的构建属性。`toolset.props` 只放工具集的默认值，每个工程在导入微软的默认值（`Microsoft.Cpp.Default.props`）**之前**导入它；`common.props` 放其余的（库路径、64 位 cl、Release 策略、MAP 生成），在 `Microsoft.Cpp.props` 之后导入。
  各 vcxproj 仅保留差异项（预处理宏、目标名）。**不要**把共享设置改回各工程内部，也不要把工具集默认值挪回 `common.props`——那里太晚，不会生效。
- `lib\` —— vendored 预编译依赖（`tomcrypt.x64.lib`/`tommath.x64.lib`/`tomcrypt.x86.lib`/`tommath.x86.lib`），
  版本与验收要求见 `lib\VERSIONS.md`。头文件是上游 LibTomCrypt 1.18.2，与 lib 配对，
  不可单独替换其一（2026-12-13 补注：原写 1.17，那是换库之前的情况，见 `lib\VERSIONS.md` 的“历史取证存档”）。
- 精简重编 LTC/LTM 的配方与脚本（原 `thirdparty\`）2026-12-16 移出本仓，本机在 `_components\thirdparty\`。
- `.github\workflows\build.yml` —— CI（2026-12-16 更正）：5 个 job——`dll`（四个 x64 变体，加 WinHTTP 和 rl0k / kdebug / pause 变体）、`udrl`（加载器对象、stager，两种架构，带自测）、`dll-x86`（beacon、dnsb 的 Win32）、`dll-x86-rest`（pivot、extc2、winhttpb 的 Win32）、`tests`。原写“4 变体构建 + 体积上报 + 测试”；`trimlib.yml` 已随库配方移出。

## 体积硬约束（stageless 部署相关；官方容器时代的历史）

> **2026-12-13 勘误**：本节是官方容器时代的约束（官方的 `artifact64big.exe` 把 DLL 写进它自己的 `.data` 节），2026-11-20 起作废——`2f32f2f` 删了 `build.ps1` 里的检查，这份文档当时漏改。我方的交付不走那个容器，DLL 本体没有体积上限。正文留作历史。


CS 的 stageless 容器 `artifact64big.exe` 把 beacon DLL 写进自身 `.data` 节：
RawSize `0x42600` = 271872 B，扣 20 B 头 → **payload 上限 271852 B**，
超限会覆盖导入表导致 stageless exe 起 `0xC000007B`。
构建产物若需进入该容器，构建后必须核对体积（`build.ps1` 不做此项，
容器侧打包属于部署流程，不在本仓库范围）。

若体积超标，优先走 `thirdparty/` 的库源码级精简，而不是链接期符号桩
（历史方案，脆弱且依赖 lib 二进制细节，新库构建后即无必要）。

## 测试

- `tests\` 下为宿主机侧 console 程序，不涉及注入/网络，MSVC 环境即可编译运行；
- `tests\test_crypto.cpp` 同时是 C2 线缆协议加密层的可执行规格
  （见 `docs\WIRE-PROTOCOL.md`），替换任何依赖库后必须全绿；
- CI 每次推送自动运行。
- 本机（2026-12-19 起）：`python -I _re/winlab/local_build.py --tests` 照 CI 的 `tests` job 跑同样的三步——`tools\probe_side_effects.py`、gate thunk 测试、`run_tests.ps1`（同样跳过在 runner 上会崩的两个 bofwin 窗口测试）。2026-12-19 实测 114/114，三步合计约 10 秒。

构建（CI 或本机）、取回、换槽、活测：见 `docs/LIVE-OPS.md`（§0 是现行做法）。功能完成度：`docs/MATRIX.md` 是 2026-09 到 10-02 对官方 TS 的活测矩阵（历史），现行的兼容状态在 TS 仓的 `docs/OFFICIAL-COMPAT-LEDGER.md`。
