# OpenSSL OQS Accel（OOA）

基于 OpenSSL 4.2.0-dev 派生树的兼容性与内部实现改造实验，方向包括 OpenSSL API/ABI 兼容、后量子算法接入和可替换的高性能内部实现。

> **本提交边界：**在远端 `main` 的完整源码树上增量加入本次实际编写的 radix-2^28 源码、测试和构建修复，并整体替换 `README.md`。已有历史和未涉及源码均保留；构建产物、本地凭据及既有子模块异常状态不纳入提交。

## 1. 目标与兼容合同

最终目标是保持 OpenSSL 的使用方式不变，同时允许内部二进制表示和算法实现独立演进：

- 公开函数、函数签名、公开头文件、导出符号及调用语义与对应 OpenSSL 版本保持一致。
- 内部表示可以替换，但导入、导出、失败返回、输入输出别名、符号位、零值、内存释放和 fixed-top 语义必须等价。
- 不通过删除算法、降低安全级别或静默退回弱实现来换取“构建成功”。
- 兼容性必须分别通过源码合同、公开行为、导出表和真实回归验证，不能仅凭函数名称判断。
- “项目最终目标”不等于“当前已经完成全库改造”；具体完成度以第 2、3、7 节为准。

## 2. 状态总览：实际成果与其他工作严格分开

| 项目 | 当前状态 | 证据或边界 |
| --- | --- | --- |
| 通用 `BN_mul` 内部实现 | 已实际编写、包含于本提交并验证 | 通用路径接入 radix-2^28 内核 |
| 通用 `BN_sqr` 内部实现 | 已实际编写、包含于本提交并验证 | 复用同一乘法与进位内核 |
| 新旧乘法内核差分测试 | 已实际编写并通过 | 200 组逐 limb 比较 |
| 公开 API 输入输出别名测试 | 已实际编写并通过 | 覆盖 `r == a`、`r == b` 和原地平方 |
| RSA 分配失败路径 | 已实际修复并回归 | 修复临时 BIGNUM 清理越界；Valgrind 复核通过 |
| Windows 重配置构建修复 | 已实际编写并验证 | 处理 `configdata.pm.new` 替换和有界重试 |
| 公开导出核对 | 已对当前 MSVC DLL 执行 | `BN_mul`、`BN_sqr` 保持导出；新内部符号未导出 |
| Montgomery 专用汇编与特殊曲线内核 | **未改造** | 不把通用 BN 路径的完成扩大到这些路径 |
| 全 OpenSSL 内部二进制表示替换 | **未完成** | 当前仅完成一个纵向切片 |
| 32 位、Debug、完整可选依赖矩阵 | **未完成验证** | 不作为已支持配置宣称 |
| 性能基准与恒定时间专项审计 | **未完成** | 功能正确性结果不代表性能或侧信道结论 |
| 全量外部测试与缺失子模块组合 | **未覆盖** | 外部套件按构建配置跳过 |

## 3. 已实际编写的部分

### 3.1 新增 radix-2^28 通用乘法内核

本提交新增：

- `crypto/bn/bn_radix28.c`

实现流程：

1. 将 OpenSSL 原生小端 `BN_ULONG` 位流导入为基数 \(2^{28}\) 的规范化数字。
2. 每个数字仍占用一个 `BN_ULONG` 存储槽，但只有低 28 位参与运算。
3. 使用逐行乘加和显式进位完成乘法。
4. 将结果导出回调用方要求的原生 OpenSSL limb 格式。
5. 在成功和失败路径上清理临时缓冲区，并按实际分配容量确定清理长度。

若数字、已有结果和进位均小于 \(2^{28}\)，单次中间量满足：

\[
(2^{28}-1)^2 + 2(2^{28}-1) = 2^{56}-1
\]

因此中间值可由 `uint64_t` 容纳。该上界是本次实现的算术安全依据，而不是密码安全性证明。

### 3.2 接入公开 BN 行为，而不改变公开接口

本提交修改：

- `crypto/bn/bn_mul.c`
  - `bn_mul_fixed_top` 的通用路径调用新内核。
  - 增加乘数 `top` 相加的整数溢出检查。
  - 保留外层零值、符号、别名和 fixed-top 处理。
- `crypto/bn/bn_sqr.c`
  - 通用平方复用 radix-2^28 乘法内核，避免维护第二套进位逻辑。
  - 保留原地平方、符号和 fixed-top 语义。
- `crypto/bn/bn_local.h`
  - 仅增加内部函数原型，不增加公开 API。
- `crypto/bn/build.info`
  - 将新源文件纳入 libcrypto 和 FIPS 静态归档的公共源集合。

输入在写输出之前全部导入临时区，因此新内核本身支持输出与任一输入重叠。公开外层原有的临时结果和 `BN_copy` 合同继续保留。

### 3.3 已实际编写的测试

本提交修改：

- `test/bn_internal_test.c`

新增两类测试：

- **200 组新旧内核差分**
  - 输入长度覆盖 1 至 40 个原生 limb，第二操作数使用非对称派生长度。
  - 覆盖全零、全一、交替位、单位置位和确定性随机位。
  - 将新内核结果与保留的旧 `bn_mul_normal` 结果按 `na + nb` 个 limb 逐字节比较。
- **公开 API 别名回归**
  - `BN_mul(out, out, b, ctx)`。
  - `BN_mul(out, a, out, ctx)`。
  - `BN_sqr(out, out, ctx)`。
  - 包含非对称长度和负号行为。

### 3.4 已实际修复的分配失败越界

首次 RSA 分配失败注入发现：当某个 `BN_CTX_get` 或 `bn_wexpand` 失败时，BIGNUM 可能仍持有较小的旧缓冲区；若按本次请求长度执行 `OPENSSL_cleanse`，会越过实际分配边界。

修复方式：

- 不再按请求的 `an`、`bn`、`rn28` 长度清理。
- 改为按对应 BIGNUM 的实际 `dmax` 容量清理。
- 修复后重新执行 RSA 普通、OAEP、全部 mfail 注入和 Valgrind 检查。

该问题说明正常功能测试通过并不足以证明内存安全，失败注入和内存检查是必要验收项。

### 3.5 已实际编写的 MSVC/CMake 构建修复

本提交修改：

- `Configure`
  - Windows 上 `rename()` 可能不能替换已经存在的 `configdata.pm`。
  - 增加复制替换及删除 `.new` 文件的回退，并让失败显式报错。
- `cmake/OsslBuild.cmake`
  - 仅识别 OpenSSL 明确输出的重新配置提示。
  - 对要求“再次执行同一 make 命令”的情况做有界重试。
  - 其他错误仍立即失败，不吞掉编译或链接错误。
  - 在重试和成功后刷新生成文件时间戳，避免反复进入同一重配置分支。

## 4. 验证结果

### 4.1 Linux

验证环境为 Debian 12 x86_64、GCC 12.2、CMake 3.25.1、NASM 2.16.01；内存检查使用 Valgrind。

实际结果：

- BN 内部测试通过，包括 200 组新旧内核差分和公开别名测试。
- 公开 BN recipe 与无参数 API 测试通过。
- RSA、EC 相关 recipe 通过。
- Linux 全量回归：**412 个测试文件、4140 项测试通过**。
- RSA 普通、OAEP 和全部分配失败注入断言通过。
- BN 内部测试 Valgrind：**0 个错误、0 个泄漏**。
- RSA 全测试 Valgrind：**0 个错误、0 个泄漏**。

外部测试是否执行取决于当前构建配置；配置中标记为 skipped 的外部套件不计入“已通过”。

### 4.2 Windows / MSVC

实际使用 Visual Studio 2026 Community 自带 MSVC x64 工具链和 NMAKE。

实际结果：

- libcrypto、libssl、相关应用和测试目标完成真实编译与链接。
- 选定测试汇总为 47 项：公开 BN、RSA、EC 回归通过，内部 BN 测试按下述规则跳过。
- Windows 共享库构建中的内部 BN 测试按上游规则跳过，因此 200 组内部差分的直接执行证据来自 Linux。
- 对生成的 `libcrypto-4-x64.dll` 执行导出检查：`BN_mul`、`BN_sqr` 存在，`ossl_bn_mul_radix28` 未导出。
- `git diff --check` 通过。

Windows 验证构建关闭了当前工作区中缺失的可选压缩/OQS 依赖；该结果不等同于完整可选依赖组合已经验收。

## 5. 当前实现的明确边界

- 当前完成的是**通用 BN 乘法和平方的内部表示纵向切片**，不是全库重写。
- 旧普通乘法函数仍保留，供其他内部调用及独立差分参考使用。
- Montgomery 专用路径、RSAX 汇编、特殊曲线内核和其他密码算法内部表示未被本次切片替换。
- 新通用路径采用直接乘法，算术复杂度为 \(O(an \times bn)\)；当前没有性能优于原 OpenSSL 的结论。
- 功能回归、差分和 Valgrind 不能替代形式化验证、恒定时间审计或侧信道评估。
- 公开头文件和导出清单未修改是兼容性证据之一，但不能单独证明所有 OpenSSL 可观察行为均已等价。

## 6. 复验入口

以下命令适用于本提交源码树；可选依赖、内部测试和外部测试范围仍受具体构建配置影响。

Linux：

```sh
make -j4 test/bn_internal_test test/bntest test/rsa_test test/ectest
HARNESS_JOBS=2 make test TESTS='test_internal_bn test_bn test_rsa test_ec'
HARNESS_JOBS=4 make test
valgrind --leak-check=full --show-leak-kinds=all \
  --error-exitcode=99 ./test/rsa_test
```

Windows（完成 MSVC 配置后）：

```bat
nmake test TESTS="test_internal_bn test_bn test_rsa test_ec"
dumpbin /nologo /exports libcrypto-4-x64.dll
```

## 7. 后续 Doing 清单

以下项目均为后续工作，**不属于已完成成果**：

1. 将内部表示改造扩展到其他确有必要的 BN、Montgomery 和曲线专用路径，并为每条路径建立独立差分。
2. 建立原始 OpenSSL 与 OOA 的公开导出表自动对照，而不只检查代表性符号。
3. 增加 32 位、Debug、共享/静态和不同编译器的构建测试矩阵。
4. 恢复并验证完整可选依赖和外部子模块组合。
5. 增加 sanitizer、模糊测试、长时间随机差分及更大操作数边界测试。
6. 建立性能基线，分别测量导入、乘加、导出和内存分配成本，再决定是否保留或优化该路径。
7. 对涉及秘密指数和密钥的路径开展恒定时间与侧信道专项审计。
8. 后续实现切片继续以独立源码提交交付，并同步更新本 README 状态，避免把 Doing 写成已完成。

## 8. 上游构建、文档与许可

本项目沿用 OpenSSL 的构建和文档体系：

- [INSTALL.md](INSTALL.md)：构建与安装。
- [NOTES-UNIX.md](NOTES-UNIX.md)：类 Unix 平台说明。
- [NOTES-WINDOWS.md](NOTES-WINDOWS.md)：Windows 平台说明。
- [NOTES-VALGRIND.md](NOTES-VALGRIND.md)：Valgrind 说明。
- [README-PROVIDERS.md](README-PROVIDERS.md)：Provider 架构。
- [README-FIPS.md](README-FIPS.md)：FIPS 模块说明。
- [README-QUIC.md](README-QUIC.md)：QUIC 实现说明。
- [OpenSSL 官方文档](https://docs.openssl.org/master/)
- [OpenSSL 上游仓库](https://github.com/openssl/openssl)

OpenSSL 使用 Apache License 2.0；详见 [LICENSE.txt](LICENSE.txt)。上游版权归 OpenSSL Project Authors 及原始作者所有。
