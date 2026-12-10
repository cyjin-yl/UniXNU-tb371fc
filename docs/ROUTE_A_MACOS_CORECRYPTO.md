# macOS source CoreCrypto 与平台接入

本入口继续独立 macOS `runtime-link` 候选，接入真实 source CoreCrypto、PRNG、ArmDTPlatform、ArmCpu 和 XNU CPU callback。它使用 macOS 自己的编译配方、SDK、对象清单和运行时对象；既有通用／iPadOS 构建与 pins 保持原样。前置构建见 [macOS 内核说明](ROUTE_A_MACOS_KERNEL.md)。

## 构建行为

`build_route_a_macos_platform.py` 使用本次 macOS 的 `IOPlatformExpert.cpo.json` 编译固定来源的两个平台组件。若原 `cpu.o` 缺少平台 callback，则在外部副本应用既有三 hunk 源码补丁，再用 macOS 自己的 `cpu.o.json` 重编。编译结果检查 NULL guard、睡眠／恢复调用、真实生成代码与宏展开；不添加替代函数。

`build_route_a_macos_corecrypto.py` 首先按原配方重链 runtime 候选，保持输出 basename 并要求整文件字节一致。随后用独立 macOS 的 `prng_random.o.json` 选择 `XNU_SOURCE_CORECRYPTO14=1`，构建固定 CoreCrypto 源码的 529 个 C 单元，核对 56 槽 provider／consumer ABI，保留真实 POST、PRNG 注册和消费者调用。

最终链接只替换有序清单里的 PRNG 对象，以及选用平台时的实际 CPU callback 对象；原 `status`、`sleh`、`locore` 与 Rust archive 保持同一运行时合同。两个平台 archive 强制进入内核，并检查实际构造函数、元类和 callback。随后重新封存 POST HMAC、核对 PACGA 描述符，并执行固定 DarwinBoot parser／装载代码与本次 macOS `assym` 的 ABI 检查。

这些步骤创建新产物。POST、PRNG 和 boot key 是否实际初始化，由后续 QEMU 探针单独记录。

## 实际平台编译

2026-12-04 的独立 macOS 配方已编译出 ArmDTPlatform、ArmCpu 两个 archive 和真实 CPU callback 替换对象。13 条构建／检查命令全部退出 0；两个 provider 分别存在 369、349 个强未定义符号，以及 ArmCpu 的一个弱未定义符号，均在当前 macOS 内核与真实 callback 对象的符号名集合中找到定义。最终链接和运行结果另行验收，详见 [平台编译证据](evidence/route-a-macos-platform-20261204.json)。

实际宏展开均为 `XNU_TARGET_OS_OSX` 和普通 arm64。C++ provider 沿用 `IOPlatformExpert.cpo.json` 的 `XNU_NATIVE_GICV3=0`，CPU callback 沿用自身配方的 `XNU_NATIVE_GICV3=1`；没有把所有编译单元记作同一宏值。callback 生成代码中的 NULL guard、TRUE/FALSE 两次调用以及恢复后的 `arm_init_cpu` 均已核对，此项不代表睡眠／唤醒已实际执行。

## 已观察的正常路径与负例

最终 macOS 候选为 **22,984,856 字节、0 未定义符号**，SHA-256 为 `315677c2c4f4e560caf34e55ff4e9f0a4ca3e443be468dd65db26ad18363b66c`。542 条构建／装载命令全部退出 0，11,194 个输入复核未变化；生产 DarwinBoot parser 装载了 10 段、24,117,248 字节。

2026-12-04 的独立 macOS source-provider 候选已在 TB371FC QEMU 主核中完成正常 POST、provider／PRNG 发布、PACGA `read_random` 调用与返回、boot-key ready 发布、五组消费者向量、真实 kmem callback 及完整 `vm_map_store_crypto_init` 返回。实际 context size 为 240 字节。匹配配置的错误 HMAC 负例也已执行，真实 POST 拒绝且 provider／PRNG／PACGA ready 均未发布。见 [运行回执](evidence/route-a-macos-corecrypto-runtime-20261204.json)；529 个单元、56 槽 ABI、平台合链及生产 loader 的独立构建记录见 [构建回执](evidence/route-a-macos-corecrypto-build-20261204.json)。

原正常运行的 `BRK #0xbffc` 位于 `_PE_init_iokit+576`（`0xfffffff007b4ebf4`）。同一候选的静态 `__assert` 描述符解码为 `pe_init.c:362`、`*delta >= 0`；这里的 delta 是启动进度图偏移。实际 `boot_args` 的 Video 六字段均为零，macOS 默认进度图与 headless 输入不匹配。新运行只显式加入源码已支持的 `-noprogress`，kernel、RAM image、seed、探针源码、instruction-1ns 时钟均未改变，也没有删除断言或放宽成功门槛。

| 实际运行 | 结果与边界 |
| --- | --- |
| `runtime002-positive` | POST 返回 W0=0，随后触发进度图断言；原报告仍为 failed，成功 flags 保持原值 |
| `runtime003-positive-noprogress-8e4e` | `provider_and_consumer_observed`；完整 crypto/PACGA/consumer 门槛通过，之后停在 `image4 interface not available` |
| `runtime002-negative-post` 与 `runtime004-negative-noprogress-8e4e` | 原配置与新 headless 配置均为 `negative_post_rejection_observed`；在 table/PRNG/PACGA 发布之前进入原 POST panic |

这次正常路径没有到达 `bsd_init` 或 Apple 用户空间。`macos_boot_verified`、`apple_userspace_verified`、`physical_device_boot_verified` 和完整板级资格保持 false。`read_random` 返回仅读取 PC/CPSR，未读取 boot key、返回 GPR 或栈。新的具体阻塞是 Image4／trust provider 注册和独立 macOS fileset 集成。

## 执行

在现有开发容器和重型任务资源准入包装中运行。以下路径都应为绝对路径；两个输出目录必须尚不存在。`PLATFORM_SOURCES` 包含固定 clean checkout：ArmDTPlatform `417ff95d6a6e8607ddea9309ec45c3bfd4a67c60` 与 ArmCpu `5f3702697ed80fd2e98594de1af7e32b4b77b08b`。CoreCrypto 源归档和 Apple 派生产物继续保留在源码仓库外。

```sh
python3 scripts/build_route_a_macos_platform.py \
  --build-root "$MACOS_BUILD" \
  --runtime-report "$MACOS_RUNTIME_REPORT" \
  --sources "$PLATFORM_SOURCES" \
  --ar "$LLVM_AR" \
  --output "$MACOS_PLATFORM_OUTPUT"

python3 scripts/build_route_a_macos_corecrypto.py \
  --build-root "$MACOS_BUILD" \
  --runtime-report "$MACOS_RUNTIME_REPORT" \
  --source-archive "$CORECRYPTO_SOURCE_ARCHIVE" \
  --loader-sources "$LOADER_PUBLIC_SOURCES" \
  --ar "$LLVM_AR" --nm "$LLVM_NM" \
  --platform-report "$MACOS_PLATFORM_OUTPUT/report.json" \
  --output "$MACOS_CRYPTO_OUTPUT"
```

OS 选择仍为 `XNU_TARGET_OS_OSX`，编译平台继续沿用已验证的 `arm64-apple-ios27.0`。入口同时检查实际 recipe 和预处理宏，不用平台 triple 推断内核 OS。

`probe_route_a_corecrypto.py` 显式识别新的 `route-a-macos-corecrypto-build-v1` 报告，重新核对原 runtime 候选、基线复链和真实 PRNG 宏输出，再使用新内核自身的符号定位观察点。

本探针没有帧缓冲，macOS 正常运行需要 XNU 已有的 `-noprogress`，native GIC 模式同时使用 `armcpu-skip-gic=1`。运行窗口最多 60 秒。下面保留显式选项以重放本次成功运行。[PR #82](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/82) 把无帧缓冲选项加入统一的 CLI／程序默认值，并保留显式命令行覆盖；本次不重复实现该逻辑。运行回执继续绑定实际使用显式 CLI 的旧驱动摘要。

```sh
python3 scripts/probe_route_a_corecrypto.py \
  --build-report "$MACOS_CRYPTO_OUTPUT/report.json" \
  --machine tb371fc --native-gicv3 \
  --seed-file "$SEED_FILE" \
  --clang "$CLANG" --linker "$LLD" --objcopy "$LLVM_OBJCOPY" \
  --qemu "$TB371FC_QEMU" --mode positive \
  --command-line '-v serial=3 debug=0x14e -noprogress' \
  --output "$MACOS_CRYPTO_POSITIVE"
```

用相同输入、另一个新输出目录及 `--mode negative-post` 运行负例。探针只在新派生映像的存储 HMAC 中翻转一位，保留原内核和全部指令。正例观察 POST 返回、table／PRNG 发布、PACGA 的 `read_random` 调用及 ready 发布、五组消费者向量和 `vm_map_store_crypto_init` 返回；负例要求真实 POST 失败，在发布这些状态前进入原 panic 路径。探针不读取 boot key。

## 在另一台主机上重建

同一 LLVM 提交在不同主机上编出的 Clang 摘要不同，因为 Clang 把源码和构建路径写进了自身。2026-12-04 主机是 `85d220e3…`，Stage 6F 云端是 `cb7e17d7…`，2026-12-10 本容器是 `13a9685f…`。原先平台和 PRNG 步骤把编译器摘要固定为历史主机那一份，换主机后必然失败。

现在编译器身份沿回执链传下来：`build_route_a_macos_runtime.kernel_compiler` 读 runtime 报告绑定的 bootstrap 报告（先核对它的大小和 SHA-256），取其中的编译器；旧报告没有该字段时才回退到 [2026-12-04 bootstrap 证据](evidence/route-a-macos-bootstrap-20261204.json)，并在报告里写明来源。无论哪种来源，版本首行都必须以固定 LLVM 提交结尾且带 `+assertions`。平台和 CoreCrypto 步骤要求实际编译器与这份身份相同。

单个编译单元的 recipe 也带构建路径。`build_route_a_macos_corecrypto.recipe_digest` 先把本次构建根和工具链路径换成 `$BUILD`、`$TOOLCHAIN`（先换较长的那个），再算摘要；startup、stack 和 VM hint 各按 130 补丁与 Stage 6F 131 补丁两份已审核 recipe 固定规范化摘要。为了确认这两份只差构建路径和三个板级宏，2026-12-10 把本机 Stage 6F recipe 去掉 `XNU_ROUTE_A_TB371FC_{I2C,TLMM_PERIPH,BOARD_HW}` 三个定义、换回历史路径后，`stack.o.json`、`OSKext.cpo.json`、`arm_vm_init.o.json` 三份都与历史原始摘要逐字节相同（[本地原生链记录](evidence/route-a-macos27-local-native-chain-20261210.json)）。

## 后续集成

早期 crypto 和两个平台组件的执行不覆盖完整 fileset provider 闭包。已核对本次 macOS 的 `OSKext.cpp` 与既有 source-CoreCrypto startup pin 一致，实际 `OSKext.cpo.json` 选择 OSX，但尚未启用 `XNU_SOURCE_CORECRYPTO14`。下个增量可以保留本轮全部 provider 对象，只从 macOS 自己的 recipe 重编并唯一替换 OSKext 对象；不用重编 529 个 CoreCrypto 单元，也不用修改现有 OSKext 源码。

| 下一增量的实际输入 | SHA-256 |
| --- | --- |
| macOS `OSKext.cpp` | `f9b7b4c488e5399e7e6cf076855f214faeba81891e1eac9a1f25bd67a0c9a371` |
| macOS `OSKext.cpo.json` | `b8cd7280778e882e0e84fe61d5946df6316a39e36e9affd27ec3fa4ec1295089` |
| 当前未启用 startup guard 的 `OSKext.cpo` | `4758f74ce695bb984c4e0acded0ed1d45e2928cb458fb513074ff6d62b35cc15` |

该增量需要保留原 basename 复链未封存候选、验证对象与最终内核中两个真实 helper 的调用，然后重新封存 HMAC 并通过 loader。它解决的是后续 OSKext 重复初始化所有权，具体行为见 [retained CoreCrypto startup](ROUTE_A_RETAINED_CORECRYPTO_STARTUP.md)。fileset 含有原 `com.apple.kec.corecrypto` 时，bootstrap 会选择原 provider 并提前返回，source provider 只是 fallback；因此还须用 fileset lifecycle 探针实际确认 PRNG 只注册一次、后续 start-once 缓存状态复用，不能沿用本轮 source-provider 探针替代验证。

后续还需要匹配的 macOS 系统集合、驱动 ABI、同版本 Apple dyld、launchd、shared cache 和根卷。完整调度器中的 Sosetta 异常返回／线程状态、物理设备入口和桌面仍需实际执行；对应顺序见 [macOS 启动缺口](ROUTE_A_MACOS_BOOT_GAPS.md)。
