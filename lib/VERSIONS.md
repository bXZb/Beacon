# vendored 预编译依赖库

| 文件 | 来源 | 配对头文件 |
|---|---|---|
| `tomcrypt.x64.lib` | **本仓库自研精简重编**（LTC 1.18.2 + `thirdparty/tomcrypt_custom_min_1182.h`（配方 2026-12-16 移出本仓），clang-cl /O1，`/DARGTYPE=4`，CI trimlib 流水线产物 run 47580106281 @ 47b9e5c；2026-08-29 由 vendored 库替换而来，2026-12-06 换成不带源路径的构建） | `tomcrypt-headers/`（**上游原版 1.18.2 头文件**） |
| `tommath.x64.lib` | **本仓库自研重编**（LTM 1.3.0 原样，clang-cl /O1） | 内建于 lib |
| `tomcrypt.x86.lib` | 同一套精简重编的 Win32 版（CI `dll-x86` 作业现编；2026-12-16 入库，来自 run 49454272592 的 `beacon-x86` 工件） | `tomcrypt-headers/`（同上） |
| `tommath.x86.lib` | 同一套精简重编的 Win32 版（同上） | 内建于 lib |

## 重编库验收结论（2026-08-29，trimlib run 33232506933）

- 28/28 测试通过，**含 keygen 探针**：干净重编的 1.18.2 keygen 路径健康，
  坐实此前 keygen 缺陷为 vendored 库构建产物问题；
- 精简配置下 ECC/DH/DSA/其余密码哈希/内置 PRNG 不参与编译，
  beacon 链接面显著缩小（配合 src/ 下的 CRT 瘦身组件）；
- PRNG 全禁用：运行时由 `src/crypto.cpp` 注册 `processprng`（ProcessPrng →
  CryptGenRandom 回退）。

## ARGTYPE=4 重编（2026-12-06，trimlib run 47580106281 @ 47b9e5c）

- 验收 82/82（跳过 `bofwin_window_roundtrip`、`bofwin_watchdog_restores` 两项，
  与 build.yml 的主机侧单测 job 相同：它们加密测试进程自己的 .text，在 runner 上
  必崩，与链接哪个库无关）。
- 改动只有一处编译参数：`/DARGTYPE=4`。默认的 0 让每个参数检查变成
  `crypt_argchk(#x, __FILE__, __LINE__)`，旧库里留下 104 条
  `D:\a\Beacon\Beacon\thirdparty\_src\libtomcrypt\src\....c`（release 载荷里 56 条），
  检查失败还会 abort。现在检查失败只返回 `CRYPT_INVALID_ARG`，由调用方的
  `sanity()` 接住（`src/security.cpp`）。
- 新库里还有 412 处 `D:\a\`：全是归档成员名（`...\obj\12\aes.obj`），链接器不复制进映像。
- `tommath.x64.lib` 没换：同一次 run 的产物与库里的逐成员比对，除时间戳外
  157/157 相同（LTM 不带 ARGTYPE）。
- x86 库自 201af2c 起同样带 `/DARGTYPE=4`；2026-12-16 起 x86 两个库也入库（来自 run 49454272592 的 `beacon-x86` 工件），CI 不再现编。

## 历史取证存档

**原 vendored `tomcrypt.x64.lib` 实为 LTC 1.18.2 构建**——二进制内嵌版本串
`"1.18.2"` + 1.18 独有符号 `rsa_get_size`；而仓库原有头文件是 1.17，错配导致
`rsa_key` 布局差 8 字节（`size_t qS`）、栈上声明被写穿（/GS 下 0xC0000409）。
该库已被上述自研重编库替换；`tomcrypt-headers/` 为上游 v1.18.2 原版。

## 重要约束

1. **头/库必须成对替换**：换 lib 必须同步审查头文件版本，反之亦然。
2. **链接方式**：`common.props` 已把 `$(ProjectDir)lib` 加入 `LibraryPath`，
   工程经 `#pragma comment(lib, ...)` 或链接器输入解析；x64 构建只链这两个 .lib。
3. **四个库都在 `lib/`**：x64 与 x86 各两个；x86 两个自 2026-12-16 起入库（来自
   run 49454272592 的 `beacon-x86` 工件），CI 的 `dll-x86` / `dll-x86-rest`
   作业不再现编（见 BUILD.md）。`dll-x86` 作业从 2026-11-05 起还编 dnsb 的 Win32；`dll-x86-rest` 作业从 2026-12-06 起编 pivot、extc2、winhttpb 的 Win32（2026-12-13 补注）。
4. **替换 lib 的验收**：任何重新分发/重编的 lib 必须通过 `tests/` 下的协议
   golden 测试（含 keygen 探针），并核对 MAP 文件中 RSA 路径函数存在。

## 已知缺陷（CI 实证 2026-08-29）

**大指数模幂路径触发 0xC0000409 fastfail**：`rsa_exptmod(PK_PRIVATE)`（CRT 分支）
乃至普通 `mp_exptmod(c, d, N)`（1024 位私钥指数）在本库上必崩；公钥运算
（e=65537）与密钥生成正常。beacon 生产路径只导入公钥加密，**不受影响**；
tests 中私钥侧验证因此改为分段验证（编码器结构 + 公钥模幂）。
该缺陷也是精简重编（原 `thirdparty/`，2026-12-16 移出本仓）的直接动机之一：重编库落地后应恢复
完整私钥解密回路测试。

## 重编精简版（P4.16；2026-12-13 更正：标题原写“待源码”，实际已落地——见文首的表和上面的 ARGTYPE=4 一节）

精简重编配置与获取脚本 2026-12-16 移至 `_components/thirdparty/`（README 随之）。
目标：`LTC_NO_ECC` 等宏直接编掉死代码，使链接期符号桩方案成为不必要。
