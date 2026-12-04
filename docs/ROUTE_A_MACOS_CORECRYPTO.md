# macOS source CoreCrypto 与平台接入

本入口继续独立 macOS `runtime-link` 候选，接入真实 source CoreCrypto、PRNG、ArmDTPlatform、ArmCpu 和 XNU CPU callback。它使用 macOS 自己的编译配方、SDK、对象清单和运行时对象；既有通用／iPadOS 构建与 pins 保持原样。前置构建见 [macOS 内核说明](ROUTE_A_MACOS_KERNEL.md)。

## 构建行为

`build_route_a_macos_platform.py` 使用本次 macOS 的 `IOPlatformExpert.cpo.json` 编译固定来源的两个平台组件。若原 `cpu.o` 缺少平台 callback，则在外部副本应用既有三 hunk 源码补丁，再用 macOS 自己的 `cpu.o.json` 重编。编译结果检查 NULL guard、睡眠／恢复调用、真实生成代码与宏展开；不添加替代函数。

`build_route_a_macos_corecrypto.py` 首先按原配方重链 runtime 候选，保持输出 basename 并要求整文件字节一致。随后用独立 macOS 的 `prng_random.o.json` 选择 `XNU_SOURCE_CORECRYPTO14=1`，构建固定 CoreCrypto 源码的 529 个 C 单元，核对 56 槽 provider／consumer ABI，保留真实 POST、PRNG 注册和消费者调用。

最终链接只替换有序清单里的 PRNG 对象，以及选用平台时的实际 CPU callback 对象；原 `status`、`sleh`、`locore` 与 Rust archive 保持同一运行时合同。两个平台 archive 强制进入内核，并检查实际构造函数、元类和 callback。随后重新封存 POST HMAC、核对 PACGA 描述符，并执行固定 DarwinBoot parser／装载代码与本次 macOS `assym` 的 ABI 检查。

这些步骤创建新产物。POST、PRNG 和 boot key 是否实际初始化，由后续 QEMU 探针单独记录。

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

```sh
python3 scripts/probe_route_a_corecrypto.py \
  --build-report "$MACOS_CRYPTO_OUTPUT/report.json" \
  --machine tb371fc --native-gicv3 \
  --seed-file "$SEED_FILE" \
  --clang "$CLANG" --linker "$LLD" --objcopy "$LLVM_OBJCOPY" \
  --qemu "$TB371FC_QEMU" --mode positive \
  --output "$MACOS_CRYPTO_POSITIVE"
```

用相同输入、另一个新输出目录及 `--mode negative-post` 运行负例。探针只在新派生映像的存储 HMAC 中翻转一位，保留原内核和全部指令。正例观察 POST 返回、table／PRNG 发布、PACGA 的 `read_random` 调用及 ready 发布、五组消费者向量和 `vm_map_store_crypto_init` 返回；负例要求真实 POST 失败，在发布这些状态前进入原 panic 路径。探针不读取 boot key。

## 后续集成

早期 crypto 和两个平台组件的执行不覆盖完整 fileset provider 闭包。后续需要处理 macOS 自身的 OSKext／CoreCrypto 初始化所有权、匹配的系统集合与驱动 ABI，再接入同版本 Apple dyld、launchd、shared cache 和根卷。完整调度器中的 Sosetta 异常返回／线程状态、物理设备入口和桌面仍需实际执行；对应顺序见 [macOS 启动缺口](ROUTE_A_MACOS_BOOT_GAPS.md)。
