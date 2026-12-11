<div align="center">

# 🦊 OpenSSL OQS Accel

## OOA · OpenSSL 兼容外壳 × radix-2²⁸ 二进制算术内核

**名字不变，ABI 不变，调用方式不变；内部计算路径可以彻底不同。**

[![OpenSSL](https://img.shields.io/badge/OpenSSL-4.2.0--dev-1f6feb?style=for-the-badge)](https://github.com/openssl/openssl)
[![Linux](https://img.shields.io/badge/Linux-412_files_%2F_4140_tests_PASS-2ea043?style=for-the-badge)](#-linux-全量验收)
[![MSVC](https://img.shields.io/badge/MSVC-51_tests_PASS-8250df?style=for-the-badge)](#-windows--msvc-验收)
[![Valgrind](https://img.shields.io/badge/Valgrind-0_errors_%2F_0_leaks-d29922?style=for-the-badge)](#-内存检查)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=for-the-badge)](LICENSE.txt)

</div>

---

> [!IMPORTANT]
> **当前完成度：BN 通用算术及其主要 Montgomery / 模幂 / GF(2^m) / NIST / 命名素数曲线路径已经完成一轮真实改造；OpenSSL 全库“无死角重写”尚未完成。**
>
> 本 README 将**实际编写的代码**、**上游保留内容**、**验证结果**和**后续 Doing** 严格分开。不会用测试数量替代实现范围，也不会把路线图标成已完成。

> [!NOTE]
> 当前版本同时包含 radix-2²⁸ BN 内核、可选 ML-KEM 加速后端、可移植 OOA 核心及 Linux／Windows 双内核实现。两个修改过的核心子包使用本账号仓库并锁定完整提交；请用 `git clone --recursive` 获取全量源码。

---

## 🧭 目录

- [项目目标与不可破坏的合同](#-项目目标与不可破坏的合同)
- [真正编写的部分](#-真正编写的部分)
- [内部架构](#-内部架构)
- [验证结果](#-验证结果)
- [构建与复验](#-构建与复验)
- [其他内容与 Doing](#-其他内容与-doing)
- [文件索引](#-文件索引)

---

## 🚀 当前交付：ML-KEM 与 OOA 双内核

### 全量源码

```sh
git clone --recursive https://github.com/PleaseLoveFoxGirl/openssl-oqs-accel.git
cd openssl-oqs-accel
# 已克隆但未初始化子模块时：
git submodule update --init --recursive
```

- `ooa/`：可独立构建的 ML-KEM-512／768／1024、FIPS 203 自测、随机源与分配适配器。
- `crypto/oqs_accel/`：OpenSSL 原生 ML-KEM 的可选 liboqs 加速层；互操作检查或 PCT 失败时回退原生实现，随机输入始终由 OpenSSL 提供。
- `crypto/objects/obj_dat.c`、`crypto/provider_core.c`：OID 注册事务、严格幂等重试与真实冲突拒绝。
- `liboqs/`、`oqs-provider/`：完整子模块源码，分别锁定到本账号仓库的硬化提交；其余依赖同样锁定完整提交。

### 公开 ABI 与符号边界

| 目标 | 产物 | 公共 C ABI |
| --- | --- | --- |
| Linux／Windows 用户态 | 静态库、共享库 | 10 项，含 `ooa_default_platform` |
| Linux 内核 | `ooa.ko`、 `Module.symvers` | 11 项 `EXPORT_SYMBOL_GPL`，含 `ooa_kernel_platform` |
| Windows 内核 | `ooa.sys`、`ooa_wdk_import.lib` | 11 项，含 `ooa_windows_kernel_platform` |

公共头文件为 `ooa/include/ooa/ooa.h`。Keccak、ML-KEM 和平台内部实现不进入 DLL／驱动的导出表；Linux 构建同时逐项核验模块全局符号与 `Module.symvers`。Windows 消费驱动只从 `ooa.sys` 导入，不会误链接 `ooa.dll`。

### 构建

Windows 主工程需要 MSVC x64、CMake、Ninja、NASM、Perl 及锁定的子模块；先初始化 Visual Studio x64 环境：

```bat
cmake -S . -B build-deep -G Ninja -DCMAKE_BUILD_TYPE=Release -DOSSL_ENABLE_TESTS=ON -DOSSL_WITH_OQS_PROVIDER=ON
cmake --build build-deep --target ossl-openssl --parallel 4
```

OOA 用户态（CMake 支持 MSVC、GCC、Clang）：

```sh
cmake -S ooa -B ooa/build-release -DCMAKE_BUILD_TYPE=Release
cmake --build ooa/build-release --config Release
ctest --test-dir ooa/build-release -C Release --output-on-failure
```

Linux 内核模块需要与目标内核完全匹配的构建树：

```sh
LOCALVERSION= KDIR=/lib/modules/$(uname -r)/build ./ooa/linux/build.sh
```

Windows 内核驱动需要 MSVC 与 WDK；脚本只编译和检查，不自动安装、签名或加载：

```bat
ooa\build-win-kernel.cmd
```

### 当前实测

- Windows 主工程及锁定依赖完整构建、安装成功；ML-KEM 内部与 EVP 测试在 `OPENSSL_OQS_ACCEL=1` 和 `=0` 下均 `PASS`。
- Provider 并发注册／多上下文 KEM 回归连续 100 轮通过，每轮包含顺序重试及 64 次并发往返。
- OOA 静态／DLL 两套测试各连续 100 轮通过。
- G001（`6.12.121+deb13-amd64`）外部消费模块加载／卸载连续 50 轮通过；另提供 B001 当前内核与 lifox `7.4.0-rc4` 目标模块。
- E001 外部消费驱动启动／停止连续 50 轮通过；测试后已删除服务与测试证书，并恢复、重启确认 `testsigning=No`。
- 27 个上游 vendor 锁定及 66 个工作流的外部 Action 完整 SHA 固定检查通过。

### 安全边界

- Windows 驱动使用**自签测试签名**验证，Linux 树外模块**未签名**；均不代表生产信任，部署前必须按目标环境重新构建、签名和验收。
- MSVC 的 liboqs `OQS_MEM_BLACK_BOX` 已补充编译器优化屏障及宽度回归；这不是处理器内存 fence，也不构成所有算法、编译器版本或微架构的形式化常数时间证明。
- OOA 内核默认分配／随机适配器有上下文限制：Linux 使用可睡眠的 `GFP_KERNEL`，Windows 默认适配器限 `PASSIVE_LEVEL`；其他上下文必须提供安全的自定义适配器。
- 下方的 BN 测试数字是既有 radix-2²⁸ 基线，不能替代当前 ML-KEM／OOA 的实机结果。

---

## ✨ 项目目标与不可破坏的合同

OOA 是 OpenSSL 4.2.0-dev 派生树上的内部实现改造实验。目标不是另造一套密码学 API，而是让现有调用方继续以 OpenSSL 的方式工作。

| 合同 | 当前处理方式 |
| --- | --- |
| 公开函数与类 OpenSSL 接口 | 名称、参数、返回类型和公开头文件保持原样 |
| 导出符号 | 保留上游导出清单，并对实际静态库、DLL 做差分 |
| 规范数据格式 | 密钥、密文、签名、点编码及 BIGNUM 导入导出格式不变 |
| 错误与边界行为 | 保留零值、负号、别名、fixed-top、分配失败和空上下文合同 |
| 内部实现 | 在临时工作区转换到 radix-\(2^{28}\)，计算后导出为原生 limb |
| 安全边界 | 功能正确性不等于恒定时间证明，不静默降低算法或安全级别 |

**当前没有性能优于上游的结论。** 28 位数字域的导入、导出和临时分配带来真实成本；合理性与鲁棒性优先于基准数字。

---

## 🛠️ 真正编写的部分

本节只记录已经存在于源码树、能够从公开或内部入口实际到达的实现。这里不列未来设想。

### 1. 新增公共 radix-\(2^{28}\) 内核

**文件：`crypto/bn/bn_radix28.c`**

实际实现：

- 原生 OpenSSL 小端 `BN_ULONG` 位流与 28 位数字域之间的规范转换。
- 通用乘法及平方支撑。
- 无符号加法、减法、模加法和模减法。
- 左移、右移及跨数字边界的补位。
- 固定循环的逐位长除法。
- 单字乘除所需的内部算术。
- Montgomery REDC。
- GF(2^m) 加法、无进位乘法、平方支撑及多项式约减。

每个有效数字小于 \(2^{28}\)。乘法内层中间量满足：

\[
(2^{28}-1)^2+2(2^{28}-1)=2^{56}-1
\]

因此使用 `uint64_t` 保存该中间量。尺寸计算在分配前检查溢出；临时缓冲区按**实际分配长度**清理，避免失败路径越界擦除。

### 2. 通用 BN 算术入口

| 文件 | 已实际接入的入口或路径 |
| --- | --- |
| `crypto/bn/bn_mul.c` | `bn_mul_fixed_top` 通用乘法 |
| `crypto/bn/bn_sqr.c` | 通用平方，复用同一乘法与进位实现 |
| `crypto/bn/bn_add.c` | `BN_uadd`、`BN_usub` |
| `crypto/bn/bn_div.c` | `bn_div_fixed_top` 及相关除法、取模路径 |
| `crypto/bn/bn_mod.c` | `bn_mod_add_fixed_top`、`bn_mod_sub_fixed_top` |
| `crypto/bn/bn_shift.c` | `bn_lshift_fixed_top`、`bn_rshift_fixed_top`；单位移位复用公开路径 |
| `crypto/bn/bn_word.c` | `BN_mul_word`、`BN_div_word`、`BN_mod_word`、`BN_add_word`、`BN_sub_word` |

实现细节：

- 除法采用固定轮数的 28 位逐位恢复商，不用可变时长原生字除法替代 fixed-top 路径。
- 加减的临时存储使用私有受检堆缓冲区，不在 FIPS 内部调用公开 `BN_CTX` 构造函数。
- 支持输出与输入重叠；保留符号、零值、高位补零和 fixed-top 语义。
- 旧实现仅作为内部 reference 用于独立差分，不再承担相应公开入口的生产计算。

### 3. Montgomery 与模幂

**文件：`crypto/bn/bn_mont.c`、`crypto/bn/bn_exp.c`**

- `bn_mul_mont_fixed_top` 不再进入旧原生字或汇编 Montgomery 乘法。
- `ossl_bn_from_mont_radix28` 在 28 位数字域执行 REDC，并做末尾条件约减。
- \(mN\) 的乘加、除以 \(2^{BN\_BITS2}\) 和低字因子计算均进入新数字域。
- `BN_mod_exp_mont_word` 只做 BIGNUM 适配，再进入统一 Montgomery 模幂。
- RSAZ、AVX512/AVX-IFMA 双模幂、MONT5、SPARC T4 不再承载公开模幂计算。
- 恒定时间模幂使用统一的 fixed-top Montgomery fallback。
- 恢复零指数、模 1、零底数等场景允许 `ctx == NULL` 的既有行为。

**边界：**统一路径和固定循环是有意的实现选择，但本仓库尚未给出完整的微架构侧信道安全证明。

### 4. GF(2^m) 与 NIST 素数约减

| 模块 | 实际实现 |
| --- | --- |
| `BN_GF2m_add` | 28 位系数块 XOR |
| `BN_GF2m_mod_mul_arr` | 无进位 28 位卷积后执行约减 |
| `BN_GF2m_mod_sqr_arr` | 复用无进位乘法，再执行约减 |
| `BN_GF2m_mod_arr` | 按多项式指数从高位逐位消元 |
| `BN_nist_mod_192/224/256/384/521` | 使用各自规范素数，经新通用模约减路径计算 |

负数、原地约减、跨原生字边界和零值行为均纳入差分测试。

### 5. 命名素数曲线的专用旁路收编

修改：

- `crypto/ec/ecp_nistp224.c`
- `crypto/ec/ecp_nistp256.c`
- `crypto/ec/ecp_nistp384.c`
- `crypto/ec/ecp_nistp521.c`
- `crypto/ec/ecp_nistz256.c`
- `crypto/ec/ecp_sm2p256.c`
- `crypto/ec/ecp_s390x_nistp.c`

这些命名曲线方法统一返回 Montgomery 方法，使字段运算进入已经重写的 BN/Montgomery 内核，而不是继续走 felem、NISTZ256、SM2 P-256 或平台原生字内核。

**没有改变的：**曲线参数、点编码、密钥格式、ECDSA/SM2 签名格式和公开调用方式。

**没有宣称完成的：**X25519/X448 等独立字段实现，以及其他尚未逐入口收编的密码算法。

### 6. 构建系统修复

- `Configure`
  - 处理 Windows 下 `configdata.pm.new` 无法直接替换已有文件的情况。
  - 回退失败会显式报错，不伪装配置成功。
- `cmake/OsslBuild.cmake`
  - 只识别 OpenSSL 明确的重配置提示。
  - 对指定重配置执行有界重试。
  - 不吞掉其他编译、链接或安装错误。

### 7. 真正新增的测试逻辑

**文件：`test/bn_internal_test.c`**

保留旧实现作为独立 reference，新增或扩展：

- 1–40 个原生 limb 的乘法、进位和确定性随机差分。
- 全零、全一、交替位、单位置位及非对称长度。
- 加、减、除、模加减、移位和单字操作的符号与边界测试。
- `r == a`、`r == b`、原地平方和原地约减。
- fixed-top 下“声明 top 大于模数 top，但高位补零”的 RSA CRT 输入。
- 1–8 个原生字奇模数的 Montgomery 逐 limb 差分与公开往返。
- 固定窗口、恒定时间、单字模幂和零上下文早返回。
- GF(2^m) 跨字边界、零值、原地别名及公开包装路径。
- 五个 NIST 入口的快速区、零、等于模数、负数和原地约减。

---

## 🧬 内部架构

```text
调用方
  │  OpenSSL 原公开 API / ABI
  ▼
OpenSSL 兼容入口
  │  保留签名、错误、符号、别名和 fixed-top 合同
  ▼
原生 BN_ULONG 位流
  │  受检导入
  ▼
┌──────────────────────────────────┐
│      radix-2^28 临时数字域       │
│  乘除 / 加减 / 移位 / REDC       │
│  模幂 / GF(2^m) / NIST 约减      │
└──────────────────────────────────┘
  │  规范导出、清理临时区
  ▼
OpenSSL 原生结果与编码
```

公开表示不因内部数字域变化而变化。新内部辅助符号不加入公开 API。

---

## ✅ 验证结果

所有数字均对应上一源码提交所冻结的同一最终候选树。早期切片或中间候选树的数字不混入本节。

### 🐧 Linux 选定回归

环境：Debian 12 x86_64、GCC 12.2。

| 范围 | 结果 |
| --- | ---: |
| 内部 BN | 13 项通过 |
| 公开 `bntest` | 43 项通过 |
| BN / RSA / EC / 内部 EC / ECDSA / SM2 | 8 个有效 recipe，53 项全部通过 |
| 汇总 | `Result: PASS` |

### 🐧 Linux 全量验收

```text
All tests successful.
Files=412, Tests=4140
Result: PASS
```

- 最终全量：**412 个测试文件、4140 项通过**。
- 按当前配置跳过的外部套件和未启用功能不计入通过数。
- 该结果证明当前配置下的回归状态，不代表所有可选依赖和平台组合均已验收。

### 🪟 Windows / MSVC 验收

工具链：Visual Studio 2026 Community、MSVC x64、NMAKE。

- 冻结源码后的 build、install、libcrypto/libssl 重链接及 FIPS 目标全部成功。
- 公开 BN、RSA、EC、ECDSA、内部 SM2、SM2 生成：**7 个 recipe、51 项通过**。
- 汇总：`Result: PASS`。
- 内部 BN recipe 按上游共享库规则在 Windows 上跳过，**不计为通过**；其直接差分证据来自 Linux。

### 🔎 实际二进制导出对照

| 库 | 上游/当前清单 | 实际定义或导出 | 新增缺失 | 额外导出 |
| --- | ---: | ---: | ---: | ---: |
| Linux libcrypto 静态库 | 5755 | 5711（当前配置） | 0 | 不适用 |
| Linux libssl 静态库 | 629 | 628（当前配置） | 0 | 不适用 |
| MSVC libcrypto DLL | 5710 DEF | 5710 DLL | 0 | 0 |
| MSVC libssl DLL | 628 DEF | 628 DLL | 0 | 0 |

Linux 清单中的条件编译缺项与原始树一致。MSVC 的 DEF 与实际 DLL 导出逐项一致。

### 🧹 内存检查

对最终候选树直接执行 Valgrind：

- `bn_internal_test`：**0 错误、0 泄漏**。
- `bntest`：**0 错误、0 泄漏**。
- `ectest`：**0 错误、0 泄漏**。

---

## 🔁 构建与复验

### Linux

```sh
make -j4
make test TESTS='test_internal_bn test_bn test_rsa test_ec test_internal_ec test_ecdsa test_internal_sm2 test_gensm2'
HARNESS_JOBS=4 make test

valgrind --leak-check=full --show-leak-kinds=all \
  --errors-for-leak-kinds=all --error-exitcode=99 ./test/bn_internal_test
valgrind --leak-check=full --show-leak-kinds=all \
  --errors-for-leak-kinds=all --error-exitcode=99 ./test/bntest
valgrind --leak-check=full --show-leak-kinds=all \
  --errors-for-leak-kinds=all --error-exitcode=99 ./test/ectest
```

### Windows / MSVC

完成 OpenSSL 配置后，在对应构建目录执行：

```bat
nmake test TESTS="test_bn test_rsa test_ec test_ecdsa test_internal_sm2 test_gensm2"
dumpbin /nologo /exports libcrypto-4-x64.dll
dumpbin /nologo /exports libssl-4-x64.dll
```

Windows 共享库构建中的内部测试是否执行取决于上游规则；跳过不能写成通过。

---

## 🗂️ 其他内容与 Doing

### 上游保留内容

以下内容是项目基础或验证设施，**不算作本项目新编写的算法成果**：

- 未修改的 OpenSSL 公共头文件、Provider 框架、协议栈、应用和编码实现。
- OpenSSL 原有构建、测试驱动和文档体系。
- 为独立差分保留的旧内部 reference 实现。
- 第三方依赖、外部测试套件及其各自许可证。

### Doing：尚未完成

1. **全 OpenSSL 无死角重写。** Provider、其余密码算法、协议内部路径和其他专用数值内核仍需逐入口处理。
2. **非 BN 曲线与字段实现。** X25519/X448 等不能因 BN 完成而被标记为完成。
3. **恒定时间与侧信道专项。** 需要针对秘密指数、密钥和内存访问开展独立审计。
4. **平台矩阵。** 32 位、Debug、共享/静态、其他编译器和非 x86 平台仍需补齐。
5. **可选依赖与外部套件。** 当前配置跳过的项目需要恢复后单独验收。
6. **更强健壮性验证。** Sanitizer、模糊测试、长时间随机差分和更大操作数压力测试仍可扩展。
7. **性能工程。** 需要分别测量导入、乘加、REDC、导出和分配成本，再决定优化策略。

---

## 📚 文件索引

### 新内核与 BN

- `crypto/bn/bn_radix28.c`
- `crypto/bn/bn_local.h`
- `crypto/bn/build.info`
- `crypto/bn/bn_add.c`
- `crypto/bn/bn_div.c`
- `crypto/bn/bn_exp.c`
- `crypto/bn/bn_gf2m.c`
- `crypto/bn/bn_mod.c`
- `crypto/bn/bn_mont.c`
- `crypto/bn/bn_mul.c`
- `crypto/bn/bn_nist.c`
- `crypto/bn/bn_shift.c`
- `crypto/bn/bn_sqr.c`
- `crypto/bn/bn_word.c`

### EC 旁路与测试

- `crypto/ec/ecp_nistp224.c`
- `crypto/ec/ecp_nistp256.c`
- `crypto/ec/ecp_nistp384.c`
- `crypto/ec/ecp_nistp521.c`
- `crypto/ec/ecp_nistz256.c`
- `crypto/ec/ecp_sm2p256.c`
- `crypto/ec/ecp_s390x_nistp.c`
- `test/bn_internal_test.c`

### 构建修复

- `Configure`
- `cmake/OsslBuild.cmake`

---

## 📄 上游文档与许可

- [INSTALL.md](INSTALL.md)：构建与安装。
- [NOTES-UNIX.md](NOTES-UNIX.md)：类 Unix 平台说明。
- [NOTES-WINDOWS.md](NOTES-WINDOWS.md)：Windows 平台说明。
- [NOTES-VALGRIND.md](NOTES-VALGRIND.md)：Valgrind 说明。
- [README-PROVIDERS.md](README-PROVIDERS.md)：Provider 架构。
- [README-FIPS.md](README-FIPS.md)：FIPS 模块说明。
- [README-QUIC.md](README-QUIC.md)：QUIC 实现。
- [OpenSSL 官方文档](https://docs.openssl.org/master/)。

OpenSSL 使用 **Apache License 2.0**，详见 [LICENSE.txt](LICENSE.txt)。上游版权归 OpenSSL Project Authors 及原始作者所有。

<div align="center">

**OOA：兼容是合同，正确性是底线，完成度必须可验证。**

</div>
