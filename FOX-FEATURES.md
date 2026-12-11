# OpenSSL · 后量子（ML-KEM）加速与构建加固分支（Foxxo）

> 基于官方 OpenSSL 源码的魔改分支。自研内容集中在 **可选 liboqs ML-KEM 加速后端** 与一套 **Windows/跨平台 CMake 构建体系**；保持原生实现为兜底，随机源始终来自 OpenSSL 自身，liboqs 不进入 FIPS 边界。

## 一、基线与状态

- 主仓远端：`https://github.com/PleaseLoveFoxGirl/openssl-oqs-accel.git`。
- 修改过的 `liboqs`、`oqs-provider` 由本账号仓库存放完整源码；`math/`、`security/`、`PQSeal/` 与 `lib_math_security/` 均登记为锁定提交的子模块。
- 当前交付同时包含可选 ML-KEM 加速、OID 并发修复和 OOA 用户态／双内核公共 ABI。

## 二、自研核心：OQS ML-KEM 加速后端（`crypto/oqs_accel/`）

头文件 `include/crypto/oqs_accel.h` 定义可选 liboqs 后端接口：

- `ossl_oqs_ml_kem_genkey` / `ossl_oqs_ml_kem_encap_seed` / `ossl_oqs_ml_kem_decap`。
- 启用条件：每个变体与操作先通过**确定性互操作检查**；密钥生成还必须通过使用新鲜 OpenSSL 随机数的**独立 PCT**。本地时序对比仅在 `OPENSSL_OQS_ACCEL_BENCH=1` 时启用，避免首次调用的基准延迟。
- 随机源：随机输入始终来自 OpenSSL，即使是“仅种子导入”的密钥场景也不例外。
- FIPS 边界：FIPS provider 构建中只编入桩（stub），把 liboqs 留在 FIPS 边界之外。
- 运行时开关：环境变量 `OPENSSL_OQS_ACCEL=0` 或 `off` 可关闭该后端。
- 算法名只接受精确的 `ML-KEM-512/768/1024` 与 `FIPS203`，不再把 Kyber 别名静默当成标准 ML-KEM。
- 加速失败清除部分密钥及输出；已有种子只有在成功编码后才恢复，随后安全回退原生实现。

配套改动：

- `crypto/ml_kem/ml_kem.c`、`crypto/ml_kem/ml_kem_local.h`：ML-KEM 原生路径与后端门控衔接。
- `crypto/oqs_accel/oqs_accel.c`（约 657 行重写）、`crypto/oqs_accel/build.info`：后端实现、架构探测与构建信息。
- 近期提交要点：oqs_accel 按自身竞态门控密钥生成、修正 liboqs 架构探测；桩变体编入 FIPS provider。

### 可移植 OOA 核心（`ooa/`）

- 从锁定版本 liboqs 的 mlkem-native 与 XKCP 派生，三档均包含 keygen／encap／decap、模检查、私钥哈希检查、隐式拒绝和独立 PCT。
- 统一显式长度、重叠和回调校验；失败清零；32 字节对齐分配带溢出检查；Keccak／ML-KEM 内部符号使用独立命名空间并隐藏。
- Windows 用户态产物为 `ooa.dll`、`ooa_import.lib`、`ooa_static.lib`。用户态导出 10 个公共 C ABI（含默认适配器）；Linux／Windows 内核各导出 11 个公共 ABI（含各自内核适配器）。动态库与驱动的内部实现符号不导出；`ooa_default_platform` 使用 CNG，Linux 用户态使用 `getrandom`，仅在 `ENOSYS` 时回退至经字符设备校验的 `/dev/urandom`；`EAGAIN` 等未就绪或失败状态不会弱化为可能未播种的回退。
- OOA 核心包含全部所需 XKCP 头文件，单独复制 `ooa/` 即可参与内核 built-in 构建，不依赖目录外头文件。
- Linux 内核使用同一套核心和 Kbuild，支持 `CONFIG_OOA=m/y`；默认适配器使用内核 RNG 与 `GFP_KERNEL`，限可睡眠上下文。`linux/build.sh` 只构建并本地化隐藏符号，不安装、不加载、不签名。
- 可选 Windows 内核驱动位于 `win-kernel/`，由 `build-win-kernel.cmd` 在存在 WDK 时构建；不自动安装或加载，也不在 loader-lock 中执行自检。默认 RNG 与分配适配器限制 `PASSIVE_LEVEL`，其他 IRQL 必须显式提供安全的自定义适配器。
- oqs-provider 动态模块只导出 `OSSL_provider_init`；静态模式不带 `.def`。实例 teardown 不再执行全局 `OQS_destroy()` 或释放共享表，避免跨实例 UAF。
- provider 的过滤栈、动态 NID 表及 message API 开关使用 `CRYPTO_ONCE`／读写锁；配置覆盖单次执行，锁失败时关闭发布。补齐 OOM、部分初始化、引用计数失败和 core 返回失败路径，能力空表使用标准哨兵而不依赖零长度数组。

## 三、自研 CMake 构建体系

重写/新增 `cmake/Ossl*.cmake` 模块，替代旧的探测逻辑：

| 模块 | 职责 |
|---|---|
| `OsslOpenSSL.cmake` | OpenSSL 主构建编排 |
| `OsslBuild.cmake` | 编译目标与构件组织 |
| `OsslConfigure.cmake` | configure 阶段参数注入 |
| `OsslDeps.cmake` | 依赖库解析 |
| `OsslFetchNasm.cmake` | NASM 获取/探测 |
| `OsslInstall.cmake` | 安装规则（含 FIPS module 叠加到 `install_sw`） |
| `OsslPlatform.cmake` | 平台/编译器判定（MSVC 等） |
| `OsslTools.cmake` | 工具链封装 |
| `OsslPerlBuild.cmake`（新增） | Perl 构建链路 |
| ~~`OsslProbe.cmake`~~（已删除） | 旧探针，被上述模块取代 |

构建脚本与文档：`build-cmake.ps1`（Windows）、`build-cmake.sh`（POSIX）、`BUILD-CMAKE.md`、根 `CMakeLists.txt`、`Configure`。

构建加固要点（来自近期提交）：

- configure 时清扫残留的 `ossl-run-*.cmd` 包装脚本；
- 错误签名只匹配错误行，覆盖 RC5 / IDEA / SEED；
- 阻止残留 staged headers 与探针重跑循环破坏重建；
- 活动配置前向注入嵌套的 ossl-openssl 构建；
- MSVC 默认保留 `/nologo /debug` ldflags，注入 `/LIBPATH`；MSVC 的 `--with-*-lib` 必须带 `.lib` 后缀；依赖库名按 `.lib` 传入。

## 四、内置第三方组件（vendor / submodule，非自研）

`liboqs`、`oqs-provider`、`brotli`、`cloudflare-quiche`（QUIC）、`gost-engine`、`pkcs11-provider`、`krb5`、`python-ecdsa`、`pyca-cryptography`、`zlib`、`zstd`、`nasm`、`crypto-auditing`、`perl5`、`tlsfuzzer`、`tlslite-ng`、`wycheproof` 等，以及未跟踪的 `math/`、`security/` 参考依赖目录。

## 五、校验

- `build-verify/`：构建验证目录（安装/封装校验产物）。
- 原生测试与 fuzz 套件沿用上游 `test/`、`fuzz/`、`tlsfuzzer`、`tlslite-ng`、`wycheproof`。

## 六、安全说明

- OQS 后端是**可选加速层**，互操作检查或 PCT 失败即回退原生；基准仅在显式启用时影响门控。
- liboqs 被隔离在 FIPS provider 之外；后量子算法的互操作性以实测检查为准。
- 本分支为实验性源码魔改，生产使用前需独立验证。上游 vendor 已锁定完整提交，外部 CI Action 已固定完整 SHA；空目录不会再被误判为父仓检出。MSVC 的 liboqs 优化屏障已有实现与宽度回归，但不构成形式化常数时间证明。测试／fuzz 语料含私钥样例，不应视为生产秘密或部署到运行目录。
