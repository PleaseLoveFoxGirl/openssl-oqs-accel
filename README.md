# OpenSSL OQS Accel（OOA）

基于 OpenSSL 4.2.0-dev 的兼容改造实验。目标是让公开 API、ABI、导出符号和调用语义保持 OpenSSL 一致，同时将内部二进制算术迁移到独立的 radix-\(2^{28}\) 实现。

> **完成度边界：本提交不是“OpenSSL 全库已经无死角重写完成”。** 本提交包含真实源码增量，完成的是 BN 通用算术、Montgomery、相关模幂、GF(2^m)、NIST 素数约减及命名素数曲线旁路的一轮系统性改造。其他密码算法、协议和专用数值内核仍在 Doing 清单中，不能用 BN 的成果替代全库结论。

## 1. 不变合同

- 公开函数名、参数、返回类型、公开头文件和导出清单不改名、不删减。
- 规范输入输出仍使用 OpenSSL 原生 `BN_ULONG` 位流；28 位数字域只存在于内部临时工作区。
- 保留零值、负号、输入输出别名、fixed-top、分配失败和 `BN_CTX == NULL` 的原有合同。
- 不通过删除公开算法或改变密钥、密文、签名及编码格式来换取通过。
- 正确性优先。当前实现存在显著分配和转换成本，不宣称性能优于上游，也不把功能测试当作侧信道证明。

## 2. 真正编写的部分（非 Doing）

### 2.1 radix-\(2^{28}\) 公共内核

新增 `crypto/bn/bn_radix28.c`，实现：

- 原生 limb 与 28 位小端数字域之间的规范导入、导出。
- 通用乘法、平方支撑、无符号加减、模加减、左右移位。
- 固定循环逐位长除法及单字乘除支撑。
- Montgomery REDC 和 GF(2^m) 系数运算。

每个有效数字小于 \(2^{28}\)。乘法内层以

\[
(2^{28}-1)^2+2(2^{28}-1)=2^{56}-1
\]

为中间量上界，使用 `uint64_t` 保存。所有尺寸计算在分配前检查溢出；临时秘密缓冲区按实际分配长度清理。

### 2.2 通用 BN 公开入口

以下入口名称和签名不变，实际通用计算已接入新内核：

- `BN_mul`、`BN_sqr` 的通用 fixed-top 路径。
- `BN_uadd`、`BN_usub`。
- `bn_div_fixed_top` 及由其服务的除法、取模路径。
- `bn_mod_add_fixed_top`、`bn_mod_sub_fixed_top`。
- `bn_lshift_fixed_top`、`bn_rshift_fixed_top`，以及复用它们的 `BN_lshift1`、`BN_rshift1`。
- `BN_mul_word`、`BN_div_word`、`BN_mod_word`、`BN_add_word`、`BN_sub_word`。

除法采用固定轮数的 28 位逐位恢复商，不用可变时长的原生字除法替代 fixed-top 实现。公开加减不在内部创建公开 `BN_CTX`，避免 FIPS 链接到禁用构造接口；临时存储由私有受检堆缓冲区承担。

### 2.3 Montgomery 与模幂

- `bn_mul_mont_fixed_top` 不再进入旧 `bn_mul_mont` 原生字/汇编内核。
- `ossl_bn_from_mont_radix28` 在 28 位数字域执行 Montgomery REDC；模数轮数固定，末尾条件约减。
- `bn_from_montgomery_word` 旧实现保留为内部差分参照，不再是生产计算路径。
- `BN_mod_exp_mont_word` 改为 BIGNUM 适配后进入统一 Montgomery 模幂，不再执行旧原生 `%` 和字内乘累加。
- RSAZ、AVX512/AVX-IFMA 双模幂、MONT5 和 SPARC T4 专用旁路不再承载公开模幂计算；恒定时间路径使用统一的 fixed-top Montgomery fallback。
- 恢复零指数、模 1、零底数等场景允许 `ctx == NULL` 的原接口行为。

### 2.4 GF(2^m) 与 NIST 素数约减

- `BN_GF2m_add`：28 位系数块 XOR。
- `BN_GF2m_mod_mul_arr`、`BN_GF2m_mod_sqr_arr`：无进位 28 位卷积后约减。
- `BN_GF2m_mod_arr`：按多项式指数从高位逐位消元。
- `BN_nist_mod_192/224/256/384/521`：保留各自规范素数和公开签名，通过新通用模约减路径执行；负数与原地约减语义保持。

旧实现仅以内部 reference 形式用于独立新旧差分，不作为这些公开入口的生产路径。

### 2.5 命名素数曲线旁路

P-224、P-256、P-384、P-521、NISTZ256、SM2 P-256 和 s390x NIST 方法选择统一返回 Montgomery 方法，使命名曲线的字段计算进入已重写的 BN/Montgomery 内核，而不是继续使用 felem、NISTZ256 或平台原生字内核。

这保持曲线、点编码、密钥和签名格式不变；没有宣称已删除所有 EC 专用源文件，也没有把 X25519/X448 等非 BN 实现算作已完成。

### 2.6 构建修复

- `Configure`：处理 Windows 下 `configdata.pm.new` 无法直接覆盖已有文件的情况，失败显式返回。
- `cmake/OsslBuild.cmake`：只对明确的 OpenSSL 重配置提示做有界重试，不吞掉其他构建错误。

## 3. 独立差分与回归测试

扩展 `test/bn_internal_test.c`，保留旧实现作为参照，覆盖：

- 1–40 个原生 limb 的乘法、进位、全零、全一、交替位和确定性随机输入。
- 加、减、除、模加减、移位、单字操作的符号、边界、零值和别名。
- fixed-top 允许“声明 top 大于模数 top、高位补零”的 RSA CRT 输入。
- 1–8 个原生字奇模数的 Montgomery 逐 limb 差分和公开往返。
- 固定窗口、恒定时间、单字模幂及零上下文早返回。
- GF(2^m) 跨字边界、零值、原地别名和公开包装路径。
- 五个 NIST 入口的快速区、零、等于模数、负数和原地约减。

测试不只比较最终 API 值；关键内部内核与独立保留的旧实现逐 limb 比较，以防包装层掩盖错误。

## 4. 当前提交的实际验证记录

### 4.1 Linux

验证机为 Debian 12 x86_64、GCC 12.2。最终候选树的验收结果以本节随提交记录为准；进行中的任务不写成通过。

最终候选树已直接完成：

- 内部 BN 13 项通过。
- 公开 `bntest` 43 项通过。
- BN、RSA、EC、内部 EC、ECDSA、内部 SM2、SM2 生成共 8 个有效 recipe、53 项全部通过；无无效测试名混入汇总。
- 公开清单与原始树逐字一致。静态库实际定义核对：libcrypto 清单 5755 项、libssl 清单 629 项；相对原始树的新增缺失符号均为 0。条件编译未启用项与原始树一致。
- 最终全量：412 个测试文件、4140 项通过，汇总 `Result: PASS`。按配置跳过的外部套件和未启用功能不计入通过数。
- 最终 Valgrind：`bn_internal_test`、`bntest`、`ectest` 均为 0 错误、0 泄漏，进程以成功状态退出。

### 4.2 Windows / MSVC

使用 Visual Studio 2026 Community 的 MSVC x64 工具链真实编译。冻结源码后的 build、install、libcrypto/libssl 重链接和 FIPS 目标全部成功，此前编辑期间混合对象造成的 `BN_nist_mod_192` 未解析已消除。

实际 DLL 与 DEF 逐项对照：libcrypto 5710/5710，libssl 628/628；缺失和额外导出均为 0。最终公开 BN、RSA、EC、ECDSA、内部 SM2、SM2 生成共 7 个 recipe、51 项通过，汇总 `Result: PASS`；内部 BN recipe 按共享库规则跳过，不计为通过，其逐 limb 差分证据来自 Linux。

## 5. 复验入口

Linux：

```sh
make -j4
make test TESTS='test_internal_bn test_bn test_rsa test_ec test_internal_ec test_ecdsa'
HARNESS_JOBS=4 make test
valgrind --leak-check=full --show-leak-kinds=all \
  --error-exitcode=99 ./test/bn_internal_test
```

Windows（完成配置后）：

```bat
nmake test TESTS="test_bn test_rsa test_ec test_ecdsa"
dumpbin /nologo /exports libcrypto-4-x64.dll
```

## 6. Doing：明确未完成

1. **全 OpenSSL 无死角重写尚未完成。** Provider、其余对称/非对称算法、X25519/X448、协议内部路径及其他专用数值内核需要继续逐入口处理。
2. 当前 radix-28 路径的正确性不等于全平台恒定时间保证；需要专门审计、工具检查和侧信道评估。
3. 需要补齐 32 位、Debug、共享/静态、其他编译器及非 x86 平台矩阵。
4. 需要恢复并验证完整可选依赖、外部测试和缺失子模块组合。
5. 需要 sanitizer、模糊测试、更长随机差分和更大操作数压力测试。
6. 需要建立性能基线，分别测量导入、乘加、REDC、导出和分配成本；当前没有性能优越结论。
7. 公开头文件和导出清单未修改只是兼容性证据之一；仍需对最终实际二进制做完整导出表对照。

## 7. 源码范围

本提交保留远端完整源码和历史，只增量修改实际涉及文件并整体替换本 README；不提交构建产物、本地凭据或无关子模块异常。主要文件：

- `crypto/bn/bn_radix28.c`
- `crypto/bn/bn_{add,div,exp,gf2m,mod,mont,mul,nist,shift,sqr,word}.c`
- `crypto/bn/bn_local.h`、`crypto/bn/build.info`
- `crypto/ec/ecp_{nistp224,nistp256,nistp384,nistp521,nistz256,sm2p256,s390x_nistp}.c`
- `test/bn_internal_test.c`
- `Configure`、`cmake/OsslBuild.cmake`

## 8. 上游与许可

构建、Provider、FIPS、QUIC 和平台说明沿用上游文档。OpenSSL 使用 Apache License 2.0，详见 `LICENSE.txt`；上游版权归 OpenSSL Project Authors 及原始作者所有。
