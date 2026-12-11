# GM7

独立实现的 GmSSL 兼容子集。公开头文件与本地 `Release/GmSSL` 基线同步，但**头文件存在不代表对应符号已实现**。本 README 将真正写入源码并完成验证的部分，与进行中或尚未实现的部分严格分开。

## WRITTEN：已实际编写并验证

### 密码算法与模式

- **SM3**：压缩函数、流式摘要；源码 `src/sm3.c`。
- **SM4**：密钥编排、单块/多块、CBC/PKCS#7、CTR/CTR32 与流式接口；源码 `src/sm4.c`、`src/sm4_modes.c`。
- **ZUC/ZUC-256**：密钥流、字节流加解密、EEA/EIA、32/64/128 位 MAC 与流式接口；源码 `src/zuc.c`。
- **SM4-GCM/CCM**：独立 GF(2^128)、GHASH 与认证加密；源码 `src/gf128.c`、`src/ghash.c`、`src/sm4_aead.c`。覆盖 RFC/GB 向量、参数组合、任意分块、空输入和标签篡改。一次性解密在认证成功前不发布明文。

### SM2

- 独立 256 位 Montgomery 算术、Jacobian 点运算、压缩/非压缩点、密钥生成、Z 值、签名验签、ECDH、1–255 字节 C1C3C2/C1C2C3 加解密和严格 DER。
- 私钥标量路径采用固定 256 位轮次；解密在 SM3 标签匹配前不发布明文。
- 主要源码：`src/sm2_core.c`、`src/sm2_z256.c`、`src/sm2.c`、`src/sm2_extra.c`。
- 当前测试：`tests/sm2test.c`。部分预计算、固定长度、密钥交换及完整 PEM/PKCS#8 路径仍未达到同等级覆盖。

### SM9 基础层

- 已写：基域、标量域、Fp2 加减乘除/平方/求逆/Frobenius、40 字节哈希约减、Hash1 与流式辅助。
- Fp2 采用 \(u^2=-2\)，序列化顺序为虚部在前、实部在后。
- 源码 `src/sm9_base.c`；测试位于 `tests/sm9tlstest.c`。
- **这只是已验证数学底层，不是完整 SM9。**

### 证书核心

- 已写：严格外层 DER TLV、SM2-with-SM3 签名封装/解析/验签、SM2 公钥摘要与比较、有效期检查和 DER 证书序列遍历。
- 拒绝截断、非最短长度、错误算法、非零 BIT STRING 未使用位和尾随内部字段。
- 源码 `src/x509_core.c`；测试 `tests/certtest.c`。
- **不含完整 X.509 证书链、名称约束或全部 SubjectPublicKeyInfo 类型。**

### TLS 编解码与基础记录

- 已写：整数/向量两阶段编解码、协议与密码套件名称、套件选择、记录类型/长度、握手封装、告警、应用数据、序号和随机数辅助。
- 明文、密文、完整记录和握手长度均在写入前检查；序号溢出返回失败而不回绕。
- 源码 `src/tls_codec.c`；测试 `tests/sm9tlstest.c`。
- **不含 socket 连接、密钥交换、记录保护和完整 TLS 握手状态机。**

## DOING / NOT DONE：进行中与未实现

以下项目不得视为已完成或可用于完整协议互操作：

1. **SM9**：Fp4/Fp12、BN 曲线与扭曲点、完整配对、主密钥提取、签名、密钥交换和加解密。
2. **SM2 补全**：完整密钥交换、PEM/PKCS#8、全部预计算与固定长度路径的专项测试。
3. **X.509**：完整 TBS/SPKI 解析、扩展语义、BasicConstraints、NameConstraints、信任锚、CRL/OCSP 和链验证策略。
4. **TLS**：密钥交换、记录加密/解密、Finished 验证、密钥更新、重连与完整连接状态机。
5. **全库兼容**：大量已同步公开头中的声明尚无实现；第二阶段新增接口也尚未全部执行参考 DLL 差分。

## ABI 与安全边界

- 固定公开 `SM4_GCM_CTX` 的流式 ABI 只缓冲标签，无法撤回已经输出的历史明文；一次性接口才提供认证失败时的输出原子性。
- 高级数学研究仅用于组织兼容合同、状态机、代数不变量和验证，不改变国密标准输出，也不构成新的密码强度证明。
- 本仓库是明确标注边界的兼容子集，不应宣称已替代完整 GmSSL。

## 本轮安全加固

- 修复 SM2 私钥范围、压缩公钥解析、KDF 上限、最大 DER 缓冲区、预计算一次性消费及快速签名私钥表示域。
- SM2/SM9 字转换不再使用违反严格别名的跨类型指针访问；错误路径清理敏感临时数据。
- Lifox 内核固定使用内核 RNG 和分配器；拒绝损坏的签名状态；Windows 文件输出使用独占同目录临时文件并检查普通文件/重解析点。
- PQSeal 使用跨平台参数解析、UTF-8 Windows 路径、独占发布、私钥受保护 DACL；已有输出不会被覆盖。
- 启用严格警告、栈保护、CFG（MSVC）、RELRO/NOW（ELF）。动态库只导出显式公共 API，`gm7_*` 内部实现和 Lifox 加固核心不导出；静态 `.lib/.a` 保留正常链接符号。

## 构建与验证

Windows 完整构建（需要 OpenSSL ≥3 和 liboqs 0.14.0；可用 `OPENSSL_ROOT_DIR`、`OQS_ROOT` 指定依赖）：

```bat
build-windows.cmd [Visual Studio 根目录]
```

产物安装到 `dist/windows-x64`：`gm7.dll`＋导入库 `gm7.lib`、`gm7_static.lib`，以及依赖完整时的 `pqseal.dll`＋`pqseal.lib`、`pqseal_static.lib`、CLI、公开头和保留目录结构的源码。脚本执行测试并审计实际导出，不安装驱动。

Linux 默认只构建内核模块，不执行 `modules_install`：

```sh
KDIR=/path/to/kernel/build ./build-linux.sh
```

产物复制到 `dist/linux-<架构>/lib/modules/<内核版本>/extra/gm7.ko`。模块通过标准 crypto API 注册 SM3 和 ECB(SM4)，加载时执行自检；`kernel/gm7_exports.c` 仅以 `EXPORT_SYMBOL_GPL` 导出编译进模块的公共 GM7 API，`gm7_*` 内部实现和 Lifox 核心保持私有。为避免与内核既有符号冲突，Linux 内核消费者的 `ghash_update` 在公开头中映射为模块公共别名 `gm7_ghash_update`，用户态 ABI 不变。审计脚本逐项比对预期与实际内核导出。

Linux 用户态需要导入库时使用同一 CMake 工程；`hidden.map` 仅允许公共 GM7/PQSeal 前缀：

```sh
cmake -S . -B build/linux-user -G Ninja -DCMAKE_BUILD_TYPE=Release -DGM7_REQUIRE_PQSEAL=ON
cmake --build build/linux-user
ctest --test-dir build/linux-user --output-on-failure
```

完整构建包含 11 项测试，其中 `gm7_import` 通过导入库真实调用 DLL，PQSeal 执行文件权限、往返、篡改、截断、重排、错误密钥、禁止覆盖和模糊输入回归。`gm7.dll` 审计要求恰好 325 个白名单公共导出，不允许 `gm7_*`、Lifox 或 CRT 意外导出；PQSeal 完整构建必须同时提供 OpenSSL ≥3 和指定版本 liboqs，缺失时 `GM7_REQUIRE_PQSEAL=ON` 会明确失败。

## ABI 限制

动态库与内核模块都采用显式公共 API 白名单，而不是隐藏所有用户接口。内核仅导出实际编入模块的接口；未编入内核的 TLS/X.509 和文件打印接口不会生成虚假导出。SM9、完整 TLS、完整 X.509 等未实现部分仍受上文边界约束。

## 2026-12-11 跨平台加固交付记录

### 发布坐标与源码组织

- 目标仓库：`PleaseLoveFoxGirl/openssl-oqs-accel`。
- 分支：`gm7-cross-platform-hardening-20261211`。
- 标签：`gm7-v0.2.0-hardened-20261211`。
- GM7 作为目标仓库的独立 `GM7/` 目录保存；本次修改后的 PQSeal 与 `lib_math_security` 完整源码一并纳入该目录，避免子模块指针遗漏本地修复。
- `GM7/third_party/` 同时纳入实际验收使用的完整 OpenSSL 与 liboqs 0.14.0 源码（提交 `94b421ebb82405c843dba4e9aa521a56ee5a333d`），包含本次依赖修复，不以补丁或文档代替源码。目标仓库根目录原有 OpenSSL 与 liboqs 保持原样。
- Release 完整源码包包含同一套 GM7、子项目和依赖源码，不依赖下载时浮动到最新版本。

### 本次实际修复与加固

1. **公共 ABI 与内部符号分离**
   - Windows、Linux 用户态继续提供可导入的公共 DLL/SO、导入库和静态库，不再使用“所有动态库零导出”的错误策略。
   - `gm7.dll`/`libgm7.so` 仅导出 325 个白名单公共函数；`pqseal.dll`/`libpqseal.so` 仅导出 4 个公共函数。
   - `.sys` 与 `.ko` 仅导出实际编入的 265 个公共内核 API；`gm7_*` 私有实现和 Lifox 内部实现不导出。静态 `.lib/.a` 仍保留正常链接符号。

2. **Linux 内核正确性与 Lifox 兼容**
   - 目标内核已有 `ghash_update`，因此外部消费者通过公开头映射到公共别名 `gm7_ghash_update`，消除重复符号；用户态 ABI 不变。
   - 实测发现 Lifox 的 `skcipher_walk_virt` 布局会让原 ECB(SM4) 路径访问无效地址。实现改为通过稳定、已导出的 scatterlist 拷贝接口逐块读取和写回，非 16 字节倍数直接返回 `-EINVAL`，临时块使用后清零。
   - 修复后重新构建、签名并在 G001 真实加载测试模块，覆盖 SM2、SM3、SM4、GHASH 公共 ABI 和 Crypto API，再正常卸载。

3. **Windows 内核构建**
   - 使用 WDK 内核链接模型与 `Cng.lib`，修正内核预处理定义和可移植头；严格警告保持 `/W4 /WX`。
   - 真实生成 `gm7.sys`、`gm7_kernel.lib` 和 `gm7_kernel.def`。依赖审计仅见 `ntoskrnl.exe` 与 `cng.sys`，没有用户态 CRT 依赖。

4. **PQSeal/OpenSSL/liboqs 完整集成**
   - 使用仓库实际包含的 OpenSSL、liboqs 源码完成依赖构建，不再把缺少外部安装误报为源码缺失。
   - Windows 增加 UTF-8 原生路径、普通文件与重解析点检查、私钥受保护 DACL、独占同目录临时文件及禁止覆盖发布。
   - 修复 PQSeal CLI 与共享库导入库同名导致的并行链接冲突；POSIX `0600` 断言不再错误套用到 Windows，Windows ACL 检查保持启用。
   - 修正 liboqs 静态 Windows 构建误带 `dllexport` 的问题，避免 PQSeal DLL 泄漏 30 个额外 OQS 导出；MSVC 运行库可由标准 CMake 策略统一选择，GM7 全套使用 `/MD`。
   - `patches/liboqs-0.14.0-windows-static.patch` 用于原始 0.14.0；目标根树当前 liboqs 已包含静态导出修复，只需 `patches/liboqs-msvc-runtime.patch`。两个补丁均在相应源码上执行过适用性检查。

5. **密码实现与通用边界**
   - 保留并验证此前完成的 SM2 私钥范围、压缩公钥、KDF 上限、DER 缓冲区、预计算一次性消费、严格别名和错误路径清理修复。
   - MSVC 与 GCC 均启用严格警告；共享库使用显式导出清单，ELF 使用隐藏可见性、RELRO/NOW，MSVC 使用 CFG、DEP/NX 和高熵 ASLR 链接选项。

### 三机最终验收矩阵

| 机器 | 实际环境与产物 | 最终结果 |
| --- | --- | --- |
| B001 | GNU 14.2；完整 OpenSSL/liboqs；Linux 用户态与目标内核模块 | **11/11 通过**，总测试时间 43.34 秒；真实共享库导入和 PQSeal 集成通过；`.ko` 导出审计通过 |
| E001 | MSVC 19.52.37032.0；WDK 10.0.28000.0；Windows 用户态与内核驱动 | **11/11 通过**；PQSeal 集成测试 22.24 秒；`gm7.dll` 325 项、`pqseal.dll` 4 项、`gm7.sys` 265 项公共导出 |
| G001 | `7.4.0-rc4-lifox-ge08fdcdd1710-dirty`；SHA-512 签名模块 | 最终源码生成的 `.ko` 真实加载；公共 ABI、SM3/SM4 Crypto API 和卸载全部通过；最终日志无新增 Oops |

另在开发机完成 Windows 基线 **10/10** 回归。G001 加载外部树模块后出现的 out-of-tree taint 是预期标记，不作为故障或通过依据；通过依据是实际调用、内核日志和正常卸载。

### Release 产物布局

- Windows：`bin/gm7.dll`、`bin/pqseal.dll`、CLI、公开头、`lib/` 下的导入库和静态库，以及 `driver/gm7.sys`、`gm7_kernel.lib`、`gm7_kernel.def`。
- Linux：`lib/libgm7.so`、`lib/libpqseal.so`、静态库、CLI、公开头，以及 `lib/modules/7.4.0-rc4-lifox-ge08fdcdd1710-dirty/extra/gm7.ko`。
- 完整源码包包含 GM7、两个已修改子项目、OpenSSL 和固定版本 liboqs；Release 的 `SHA256SUMS.txt` 覆盖源码包、安装产物包和实测日志包。

### 复现入口

Windows 完整用户态构建（先安装或构建 OpenSSL ≥3 与受支持 liboqs，并设置两个依赖根目录）：

```bat
set OPENSSL_ROOT_DIR=C:\path\to\openssl
set OQS_ROOT=C:\path\to\oqs
build-windows.cmd "C:\Program Files\Microsoft Visual Studio\18\Community"
build-windows-kernel.cmd "C:\Program Files\Microsoft Visual Studio\18\Community"
```

Linux 用户态：

```sh
cmake -S . -B build/linux-user -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DGM7_REQUIRE_PQSEAL=ON
cmake --build build/linux-user
ctest --test-dir build/linux-user --output-on-failure
```

Linux 内核模块：

```sh
KDIR=/path/to/目标内核/build ./build-linux.sh
```

所有构建脚本默认不安装 `.sys` 或 `.ko`。需要安装时应由使用者在目标环境单独审核签名、安全启动和内核版本条件。

### 明确保留的验证边界

- `.sys` 已真实编译和审计，但未安装、未加载，也没有受信驱动签名；不得据此声称已通过 Windows 内核运行验证。
- `.ko` 针对上述 Lifox 目标内核构建，并用其构建树自动生成的密钥完成 SHA-512 签名；其他内核必须针对各自构建树重新编译。
- 本交付没有扩大功能完成度声明：完整 SM9、完整 TLS 握手、完整 X.509 链验证仍以本文前述 NOT DONE 边界为准。

