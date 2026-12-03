# Sosetta 共享缓存中的 FIPS seal 保留策略

`cache-translate` 默认继续拒绝消费者 offset 或原 HMAC 不匹配的 `__fips_hmacs`。显式 `--preserve-unsealed-fips` 只允许保留两份已知 Apple 未重封的变体：

- `/usr/lib/system/libcorecrypto_noasm.dylib`
- `/usr/lib/system/libcorecrypto_trace.dylib`

这项策略允许转换它们的已证明指令，同时原样保留 seal、Mach-O header 和 load commands，并验证消费者的 HMAC 比较在输出中仍然不匹配。它不修正 offset，不重封这两份库，不修改自检模式，也不将完整文件目录、签名页校验或 HMAC 状态解释为 FIPS 资格、运行时通过或系统启动。

## 来源与实际形状

固定的 Apple dyld [`CacheDylib::fipsSign`](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/cache_builder/CacheDylib.cpp) 只为精确 install name `/usr/lib/system/libcorecrypto.dylib` 计算缓存中的 seal，其他名字直接返回。这解释了为什么不能把上述两份诊断变体与主库的有效 seal 混为一类。该公开源码是策略依据，不证明封闭系统缓存由同一个公开 commit 构建。

| 来源 | 固定 commit | 原文件 SHA-256 |
| --- | --- | --- |
| `apple-oss-distributions/dyld/cache_builder/CacheDylib.cpp`，148,814 B | `fd8d0c4d52320ebf64db34f3cb280310d905c5ae` | `242740c6a6a42c5363789e35f97fd1d29806160d2998550eb91fdaa211996b76` |
| `apple/corecrypto/cc_fips/src/fipspost_get_hmac.c` | `9612a959abb6eac0aac3ee6a7245c46365c9d81b` | `d8606cf40439811b1ce5d91b21223ab0823d18f2f1f106900f0a345984e07ea2` |

固定的 [`fipspost_get_hmac.c`](https://github.com/apple/corecrypto/blob/9612a959abb6eac0aac3ee6a7245c46365c9d81b/cc_fips/src/fipspost_get_hmac.c) 在用户空间按 `mach_header + section.offset` 寻址，并对 `__text` 长度的字节计算零密钥 HMAC-SHA256。`CC_KERNEL` 分支使用 VM address 的规则不能套到用户空间。此前独立原输入检查的 offset、HMAC 和来源记录见[严格缓存快照](evidence/sosetta-cache-snapshot-20261203.json)；该历史失败记录保持不变。

策略不只检查名字。精确的缓存路径必须与唯一 `LC_ID_DYLIB` 相符；`__text` 必须是非空普通指令节，`__fips_hmacs` 必须是唯一的 32 字节 `__TEXT` 普通数据节。两者均须完整位于指令子缓存，不重叠 header、其他节或另一映像的段。原 `section.offset` 必须分别等于缓存中的实际文件偏移，同时不同于 `__text` 的 header-relative offset。原 seal 必须既不匹配真实 `__text`，也不匹配实际消费者读取的字节。

消费者范围另外必须完整位于同一指令子缓存，并与 seal 分离。写入器完成该文件的所有指令转换和正常重封后，再检查原 seal 和完整 Mach-O header/load commands 未变，且消费者 HMAC 仍不匹配，随后才重签和写出文件。任何未知名字、损坏结构、其他 offset/HMAC 形式或意外从失败变为匹配的结果仍返回错误。

主 `libcorecrypto.dylib` 继续走原有严格路径：消费者须定位真实 `__text`，原 seal 须匹配原文本；转译后为改变的文本重封，然后重签和校验代码页。开启保留选项不会改变这项合同。

## 使用与报告

```sh
sosetta cache-translate --cache "$CACHE_MAIN" \
  --output-dir "$NEW_CACHE_DIRECTORY" --complete-cache --apply-pauth \
  --preserve-unsealed-fips --report "$NEW_REPORT"
```

输出目录必须不存在。此选项只决定上述两份原始未重封变体的处理；代码证明、未证明 PAC 字、闭合检查、跳岛范围和页面签名门禁仍独立执行。它不隐含 `--leave-unproven-pac`。

报告和完整目录 manifest 都记录 `unsealed_fips_policy` 及 `preserved_unsealed_fips`。保留数与 `total_fips_seals`（实际重封数）分开；每个映像另外记录：

| `fips_treatment` | `fips_integrity` | 含义 |
| --- | --- | --- |
| `not_declared` | `not_declared` | 未声明 seal |
| `validated_unchanged` | `hmac_matches` | 原合同有效，seal 无需改变 |
| `resealed` | `hmac_matches` | 原合同有效，为转换后的文本重新计算 seal |
| `preserved_unsealed` | `hmac_mismatch_preserved` | 显式保留已知变体的原 seal 和完整性失败结果 |

`fips_hmac_resealed` 仅在实际重封时为真。`os_boot_verified` 仍为假；这些字段不记录或宣称执行过运行时自检，也不授予模块 FIPS 认证。

## 回归范围

自写缓存测试分别覆盖默认拒绝、两种精确名字的显式保留、主库仍重封、名字或 `LC_ID_DYLIB` 不符、损坏及重叠的节、未选映像的所有权、非预期 offset/HMAC 形式，以及输出消费者的再次检查。最后一例把将来转换后消费者字节的 HMAC 放进原 seal，确认写入器拒绝把原来的失败变成成功。

CLI 回归实际运行完整目录发布，验证默认不发布、显式策略才发布、报告和 manifest 如实计数、seal 不变、文本确实转换，以及输出代码页签名有效。上述合成测试与真实缓存重放分别记录；本文件不把合成输入通过记作真实缓存或设备运行通过。

真实目录可用[独立 Python 验收器](evidence/sosetta-unsealed-fips-20261204-verify.py)检查。它重新哈希全部原文件，按固定历史输入 manifest 的序列化方法核对摘要，再独立验证全部输出文件、CodeDirectory 页、映像全集与三份库的 HMAC 状态。验收器顺序释放整文件映射，避免在验证时同时驻留原缓存和输出缓存。

## 2026-12-04 完整文件目录实跑

[本轮公开回执](evidence/sosetta-cache-fips-preservation-20261204.json)绑定实现 `d34fa44aadeccdffe401ab7a4c067af79fc5d638`。输入为 **iPadOS 27.0.1 / 24A446** 的原始 78 文件、4,654 映像共享缓存；macOS 27 缓存仍需单独取样和验证。本轮转换包含全部映像，完整目录成功发布，并由独立 Python 验收重新读取原输入和输出。

| 项目 | 实测 |
| --- | ---: |
| 输出文件／字节 | 78 / 5,945,524,224 B |
| 转译文件／原样保留文件 | 68 / 10 |
| 独立验证的 CodeDirectory 代码页 | 362,125 |
| 映像内 PAuth 改写／stub island 改写 | 32,403,094 / 10,044 |
| 实际跳岛／pool 占用 | 1,432 / 30,408 B |
| 主库 HMAC 重封／显式保留未重封变体 | 1 / 2 |
| 转换进程退出码／墙钟／峰值 RSS | 0 / 1,083.599 s / 4,555,632 KiB |
| 独立验收退出码／墙钟 | 0 / 298.795 s |

两份变体的 header/load commands 与原 32 字节 seal 均保持不变，真实指令节经过转换；按原消费者 offset 重新计算 HMAC，输入和输出均不匹配原 seal。主库的输入与输出 HMAC 合同均有效，只有主库被重封。原始输入的全部 SHA-256 重新生成的 manifest 摘要与固定历史记录相同。

输入代码证明的 3,631,841 条跨映像边和 539,245 个直接 stub 均闭合。输出仍保留 **1,509,280** 处：`architectural_unlowerable` 1,507,323、`tier1_emulate_only` 1,685、`tier2_jit_eligible` 267、`exclusive_blocked` 5。另有原 `libsystem_m.dylib` 中 1 个未证明的 LDRAB 形状字，按显式 `--leave-unproven-pac` 原样保留并记录。因此本轮资格是完整离线文件目录与逐页校验；运行时、FIPS 自检、Apple 信任、macOS 用户空间及物理平板启动仍未验证。
