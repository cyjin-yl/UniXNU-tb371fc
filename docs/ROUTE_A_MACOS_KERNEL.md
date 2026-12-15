# macOS 27 独立内核准备与 bootstrap 链接

`configs/kernel-route-a-macos27.json` 为 macOS 27.3 / 26C5035r 选择独立源码和内核 OS 目标。它复用普通 arm64 路线的源码准备与构建入口，**不把 iPadOS 的编译、测试 PID1 或 QEMU 证据算作 macOS 启动**。完整 TB371FC 平台闭包、Apple dyld/launchd、图形界面和实机仍需分别验证。

2026-12-04（Asia/Shanghai）已完成本配置的真实源码准备、全新对象编译和 bootstrap 候选链接：**1,107 个对象文件，22,559,808 字节的普通 arm64 Mach-O，实际 `nm -u` 无未定义符号**。这次构建使用 `XNU_TARGET_OS_OSX`，未复用 iPadOS 内核对象。固定输入、两个真实失败、修复后的实际结果都记录在 [`route-a-macos-bootstrap-20261204.json`](evidence/route-a-macos-bootstrap-20261204.json)。随后又独立重编并链接了 PACGA/Rust FFI，候选为 **22,646,008 字节**，通过严格 PACGA 描述符和零未定义符号验证，详见下文及 [`运行时补链证据`](evidence/route-a-macos-runtime-link-20261204.json)。

后续已完成 [source CoreCrypto 与平台接续](ROUTE_A_MACOS_CORECRYPTO.md)：**22,984,856 字节、0 未定义符号**的新候选在 TB371FC QEMU 中完成 POST、PRNG、PACGA boot key 初始化及五组真实消费者向量，错误 HMAC 负例也通过。当前实际停止在后续 `trust_cache_runtime_init` 的 `image4 interface not available`。完整板级 provider／fileset、Apple userspace 和物理启动仍未完成；此处的早期运行不授予完整 macOS 启动资格。

## 实际构建结果

执行基线为仓库 `ad32ba53b89f1409c798f069db95c6013fb1dfc5`，后续只追加下面两项精确摘要的源码修复。该历史构建准备时的 130 补丁库存保持不变；当前 profile 已增加 Stage 6F board hook 与 provider 源码闭包，变为 131 个准备补丁，历史证据不会改写成本轮结果。

| 实际尝试 | 结果 | 处理 |
| --- | --- | --- |
| 初次全新 macOS 编译 | 993 个对象后，两处 `CASA` 报 `instruction requires: lse` | PFZ 内改用有界的单次 LL/SC try-lock |
| PFZ 修复后续构 | 1,107 个对象和完整 `link.filelist`；链接缺少两个 owner-root 状态与可选 exit 观测符号 | 状态默认拒绝，观测改为显式编译选择 |
| owner/trace 修复后续构 | builder 退出 0；两个候选均为 subtype 0 的 `MH_EXECUTE`，两次 `nm -u` 均退出 0 且输出为空 | 仅 `bsd_init.o`、`kern_exit.o` 改变，前两次失败日志和报告摘要不变 |

`mach.development.bcm2837.unstripped` 与 `.unstripped.noctf` 在这次构建中字节相同，SHA-256 均为 `03ea7d003a9e272afc10b9fc3719b3c82d5df168f702ec29be170d194ddc6b37`。整个续构链保持相同的 OS、编译器和构建环境，`XNU_BOOTSTRAP=1`、`XNU_BOOT_PROGRESS=0`，使用 1 个编译 job。编译探针验证了普通 arm64、实际 OS 宏、自定义 XNU builtin 和 generic CPU 的 return-address 代码生成；这些局部探针不构成完整链接内核的 ISA 审核。

## 固定输入和内核目标

| 项目 | 固定值 |
| --- | --- |
| UniXNU | [`8542980d02b4d2cc5c32ee3542de1760b2562aac`](https://github.com/UniXNU/UniXNU/tree/8542980d02b4d2cc5c32ee3542de1760b2562aac) |
| 上游 OS 配置 | `profiles/os/macos-27.3-26C5035r/profile.toml` |
| XNU | [`ac9718fb1af618d5ce8678d0dc6e8a58f252216f`](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f)，12377.121.6 / Darwin 25.5.0，加所选 Darwin 26/macOS 补丁 |
| 内核 OS 选择 | `UNIXNU_XNU_TARGET=macosx` → `XNU_TARGET_OS_OSX` |
| 编译架构和平台 | `arm64-apple-ios27.0`、`-march=armv8-a`、普通指针 ABI |
| 准备结果 | 133 个补丁、15 个固定摘要 overlay、6,135 个源码清单项 |
| 源码清单 SHA-256 | `db2755f97dba9e9ccef5ed54ba64ba96412e0a916a98f0e955e539cf9f695aa1`。旧 native GIC 使用 `8d27a15f…`，b6 使用 `bc3da78d…`，Stage 6F 使用 `86d4883b…`。 |

平台三元组沿用固定上游 [`build-xnu-4k-baseline.sh`](https://github.com/UniXNU/UniXNU/blob/8542980d02b4d2cc5c32ee3542de1760b2562aac/scripts/build-xnu-4k-baseline.sh) 的 iOS-platform kernel 约定；`macosx` 选择实际 macOS KPI、IOKit vtable、容器布局和 OS 条件路径。把三元组任意换成 macOS 会改变另一个维度，不能代替内核 OS 选择。构建器依据独立源码摘要拒绝把旧 iPadOS 准备目录重新命名后当作 macOS。

独立 OS 补丁包含 macOS 机器配置、Darwin 26 KPI、用户地址空间、8 GiB shared region、Data/firmlinks、单卷 union 和 App cryptex 等路径。与上游系列对应的源码变化可在其 [`patches/xnu/series`](https://github.com/UniXNU/UniXNU/blob/8542980d02b4d2cc5c32ee3542de1760b2562aac/profiles/os/macos-27.3-26C5035r/patches/xnu/series) 中逐项查看。这些代码是否满足实际 Apple 输入，仍需运行时证据。

## 准备行为

准备器读取固定 Git commit 的 blob，不采用源仓库未提交工作文件。它排除要求硬件 PAC 密钥的两项补丁，使用既有 context-only PAN 适配，并按固定顺序追加普通指针、fileset intrinsic 修复、PACGA SVC、当前每线程 Sosetta FFI、Stage 6F board-hook、CPU 拓扑 v3 和设备树中断控制器命名补丁。

macOS 的 root/exec 补丁依赖 `zzz-boot-progress.patch` 添加的声明和调用位置，因此不能照搬 iPadOS 的整项 deferral。新适配仅删除围绕不存在的板级 `sheng_pmgr_run()` 的一个观测 hunk，保留其他全部原始字节；准备器同时校验原件摘要、被省略 hunk 的摘要、派生文件摘要和精确差异。`XNU_BOOT_PROGRESS=0` 仍是强制值，没有补造或启用 PMGR/watchdog provider。

准备器还复制下面三个已固定摘要的头文件，并在 `route-a/` 下保存 Stage 6F board provider 的 6 个 translation unit 与 5 个依赖头文件，禁止覆盖已有目标。当前 `machine_thread` 的 `sosetta_virt_pstate` 字段也在本次完整准备的源码内。

| 仓库源码 | 准备树目标 |
| --- | --- |
| `scripts/arm64_lowering/runtime/pacga_qarma5.h` | `osfmk/arm64/route_a_pacga_qarma5.h` |
| `scripts/arm64_lowering/runtime/route_a_pacga_abi.h` | `osfmk/arm64/route_a_pacga_abi.h` |
| `scripts/sosetta_runtime/sosetta_rt_ffi.h` | `osfmk/arm64/sosetta_rt_ffi.h` |

## CPU 拓扑 ABI v3（2026-12-10）

`patches/route-a-cpu-topology-v3-12377.patch` 把 `osfmk/arm/cpu_topology.h` 的 `CPU_TOPOLOGY_VERSION` 从 2 升到 3。为什么：公开的 XNU 12377.121.6 仍是 2，而 26C5035r 的 kext 按 3 编译。vma2 M1 fileset 在 QEMU 上启动时，`AppleARMGIC` 在 `AppleARMGIC.cpp:37` 检查 `ml_get_topology_info()->version` 并 panic（2 ≠ 3）；其他读拓扑的 Apple kext 用的是同一份头文件。

v3 布局取自同一构建 vma2 内核的拓扑解析函数（`ml_get_topology_info` 返回的全局结构及其写入点），没有猜测：

- CPU 记录在 `die_id` 后新增 `soc_die_id`（偏移 0x10，读 ADT 的 `soc-die-id`），记录长度 0x80 → 0x88；`cpu_pset_id` 在 0x80。
- cluster 记录在 `die_id` 后新增 `soc_die_id`（0x1c），`die_cluster_id` 移到 0x20，长度 0x50 → 0x58。
- 总表在 `max_die_id` 后新增 `max_soc_die_id`（0x18），`cpus` 指针移到 0x20，`chip_revision` 在 0x40，`cluster_power_down` 在 0x70。
- 总表的两个按 cluster 类型计数的数组各有 5 格（0x48、0x5c），而 Apple 的解析器和我们的一样只产出 SMP、E、P、M 四种类型。补丁只把这两个数组按 `ML_TOPOLOGY_CPU_TYPES`（5）定长，不扩大内核其余部分用的 `cluster_type_t`。第一次构建正是被 `cluster_power_down` 的断言拦下（实际 0x68），才查出这一格。

补丁用 `_Static_assert` 把这些偏移和长度钉在 `machine_routines.c` 里，所以布局一旦与 Apple 的不同，编译就失败，而不是在运行时由 kext 读错字段。ADT 没有 `soc-die-id` 时取 0，与 Apple 解析器相同。Stage 6F 已发布的 `86d4883b…` 清单仍可由 runtime 步骤按历史报告读取；新构建都用 v3 清单。

## 设备树中断控制器的名字（2026-12-10）

`patches/route-a-dt-interrupt-controller-name-12377.patch` 让 `IOPlatformExpert::platformAdjustService` 为同时带 `interrupt-controller` 和 `AAPL,phandle` 的设备树节点写入 `InterruptControllerName`，值是 `IODTInterruptControllerName()` 生成的 OSSymbol（如 `IOInterruptController00000200`）。为什么：Apple 的 `AppleARMPE::platformAdjustService` 正是这样做的，`AppleARMGIC::start` 和 `AppleVirtualPlatformPCIEMSIController::init` 都用 `OSDynamicCast(OSSymbol, …)` 读这个属性。我们的平台专家是 UniXNU 的 `ArmDTPlatform`，没有这一步，ADT 里的同名属性只会是 OSData：拓扑 v3 内核在 QEMU 上越过 `AppleARMGIC` 的版本检查后，MSI 控制器的 `init` 因转换失败走进断言分支（`.cold.4`，`brk`）。放在基类而不是 `ArmDTPlatform`：后者是逐 blob 固定的上游源码，平台构建没有补丁通道；Apple 自己的平台专家覆盖这个方法，不受影响。

## 非 master GIC 节点的中断控制器（2026-12-10）

`scripts/route_a_gic_spi/source/route_a_gic_spi.cpp` 是一个 `IOInterruptController`，向量号就是 GIC 的 INTID。同一个补丁里，`platformAdjustService` 给节点命名之后，对 `interrupt-controller` 不是 `master`、`compatible` 是 `ARM,gicv3` 的节点调用 `RouteAGicSpiControllerPublish`，把它按这个名字注册到平台专家。

vma2 的 MSI 控制器只需要一个按 `/pv-io/gic` 的名字查得到的控制器：

- 它把 `registerInterrupt`、`enableInterrupt`、`disableInterrupt` 原样转交。
- 它写进设备 specifier 的向量号，是 v2m 帧的 SPI 基址加上序号（反汇编 `addDeviceInterruptProperties`，对照 IOPCIFamily 源码），也就是 SETSPI 写入时触发的 INTID。

为什么不用 Apple 的 `AppleARMGICv3`：它要挂到 `PassthruInterruptController` 下，接管整个 GIC，包括定时器（启动 b6 的 panic）。

### 谁送达中断：native GICv3 的 Group 0 / FIQ

非 master GIC 节点只随半虚拟 PCIe 通道出现，而 ADT 生成器只在 native GICv3 下允许这条通道。这条通道上：

- native XNU 管 Group 0：`pe_init_fiq` 把虚拟定时器（PPI 27）设成 Group 0 FIQ，打开 `GICD_CTLR.EnableGrp0` 和 `ICC_IGRPEN0_EL1`。
- ArmCpu 带 `armcpu-skip-gic=1` 启动，不映射 GIC，也不打开 Group 1。它的 `armcpu_spi_attach` 因此只会返回 `kIOReturnNotReady`。

最初的版本（#127）经 ArmCpu 的 SPI 表挂接，启动 b10 的自检才暴露这一点：`INTID 928 attach failed 0xe00002d8`。ArmCpu 是固定的上游源码，打开它的 Group 1 又会把 PPI 27 改成 Group 1 / IRQ，和 native 定时器冲突。所以现在的做法是：

- 控制器自己管它的 SPI。第一次注册时，在节点的分发器里把这个 SPI 配成 Group 0（`IGROUPR`、`IGRPMODR` 清位）、边沿触发、优先级 `0xa0`，`IROUTER` 指向引导 CPU（拓扑里 boot CPU 的 `phys_id`），先保持屏蔽。
- 构建修复 `native-gicv3-fiq-spi`（[`patches/route-a-native-gicv3-fiq-spi-12377.patch`](../patches/route-a-native-gicv3-fiq-spi-12377.patch)，只用于 macOS，且只在选了 native GICv3 时应用）给 `sleh_fiq` 加了一个分支：读到的 `ICC_IAR0_EL1` 是 32–1019 且 `gic_v3_fiq_spi_handler` 已设置时，交给它；否则照旧走定时器路径。EOI 不变，仍在处理之后写。iPadOS 共用的 native 定时器补丁没有改。
- 控制器在映射分发器之后设置这个 hook，只在它还是空的时候设置。没挂接过的 SPI 进来时，hook 直接把它屏蔽，防止反复触发。
- 板级 TU 不定义 `XNU_NATIVE_GICV3` 时，`RouteAGicSpiControllerPublish` 只记一行日志，不发布控制器，因为那时没有路径能送达 SPI。
- 好处：不碰 ArmCpu，也不新增符号依赖；FIQ 路径原本就读了 IAR0，SPI 只多一次比较和一次间接调用。弱定义和 platform 步骤里检查 ArmCpu 定义的链接 map 校验都随之删除。

### fileset 准入按控制器实际用的后端（2026-12-10，接续 #131）

#131 收紧了 fileset 准入：实际 kernel、link map、platform 归档和 report 的字节都要重新核验。但它合入 main 时仍无条件要求 ArmCpu 的 `_armcpu_spi_attach` / `_armcpu_spi_mask`。而 #130 之后，控制器不再用这两个符号。现在 `scripts/build_route_a_macos_platform.py` 做法如下：

- **后端由控制器决定。** 从链接 map 找到板级归档里的控制器成员 `route_a_gic_spi.cpp.o`，读它的实际目标文件。它引用了哪个后端的符号，就用哪个后端：
  - `native-gicv3-fiq`：`_gic_v3_fiq_spi_handler`。必须是内核自己 `sleh.o` 里唯一的强定义（不能来自任何归档成员），位于数据 section，map 里大小为 8，地址与内核一致。
  - `armcpu`：#130 之前的控制器。沿用 #131 的全部 ArmCpu 强定义、可执行 section、地址和归属检查。
  - `none`：不定义 `XNU_NATIVE_GICV3` 的控制器什么都不引用，也不会发布，所以不要求任何提供者。
  - 同时引用两个后端、或只引用某个后端的一部分，都拒绝。
- **结果记在 `platform_link_verification.spi_backend`**（controller / backend / definitions）。`relink_route_a_fileset.py` 先检查这份记录与后端一致，再用实际产物重算，结果必须完全相同。
- **native relink 内核改用解码后的构造表。** 带 fileset 元数据重链的内核用 format-6 chained rebase 存指针，构造表里的原始字是编码。例如 b11 的 `0x10000000a22ea8`，实际地址是 `0xfffffff007a26ea8`。#131 新增的这一步直接拿原始字和 map 地址比，在真实产物上报 `archive member has no retained constructor: ArmDTPlatform`。现在先用 `route_a_fileset_native.offset_fixups` 解码，要求每个构造槽都是 rebase 位置，只改交给检查的副本。`link_route_a_platform.py` 是 platform report 冻结的输入，没有改动。
- **真实产物核对。** 用 build 029 / b11 的 startup 内核和 native relink 内核，各自配 link map 和 platform report 重跑 `verify_linked_platform`。两者都判定为 `native-gicv3-fiq`，提供者都是 `sleh.o`。这一步只核对准入，没有重新启动。

### 控制器与 hook 绑定到 runtime 记录（2026-12-10，回应 #134 的独立审阅）

#134 合入后，仓库 owner 的独立审阅给出 5 个应拒未拒的合成用例（提交 `a6b5a789`，`tests/test_route_a_macos_spi_backend_review.py`，原作者保留）。上面那节只按文件名和符号名判断，没有把控制器和 hook 绑到已记录的来源上。现在 `verify_linked_platform` 先经 platform report 的 `runtime_report` 身份读出 runtime link report，再做这些检查：

- **控制器字节绑定。** 控制器所在归档必须是 runtime report 记录的 `board_provider_archive`，并且 sha256 和大小与记录一致。只改归档代码字节、保留符号和路径，原 receipt 也会被拒。
- **hook 归属绑定。** native 后端的 `_gic_v3_fiq_spi_handler` 必须定义在 runtime report `objects.sleh` 记录的那个 `sleh.o` 里（路径相同、字节未变）。只看文件名 `sleh.o` 不够：换成别的目录下同名文件也会通过。
- **缺控制器不等于 `none`。** 记录的板级归档里有 `route_a_gic_spi.cpp.o`，link map 里却没有，就拒绝。`none` 只在两种情况下成立：控制器在 map 里但不引用任何后端；或 runtime 根本没有板级归档，map 里也没有控制器。
- **只算引用。** 后端只由控制器的未定义符号决定。控制器自己定义 native hook 会拒绝，否则它会自己满足自己。#130 之前历史控制器对 ArmCpu 后端使用的两个弱 stand-in 保留兼容，但仍要求 retained ArmCpu 与最终 kernel 提供强定义。
- **hook 对齐。** 8 字节 hook 的地址必须 8 字节对齐。

检查顺序是先判后端和定义、最后核对归档字节，这样每个用例都因自己的原因被拒。`platform_link_verification` 的内容不变，v9 startup report 记录的结果仍与重算一致，真实产物上的 `macos_platform_contract` 也通过，所以不用重跑链。

### retained 输入与禁用控制器边界（2026-12-11，接续 #137 审阅）

#137 合入后的独立合成审阅又给出六个边界用例，回归保存在 `tests/test_route_a_macos_spi_retained_review.py`。本次没有改动 linker、构造表或真实产物，只收紧已有准入：

- runtime report 的 `kernel` 必须与 platform report 重算所用的 original kernel 是同一个已校验文件，不能改名后借用另一份候选的身份。
- native hook 除了在最终 kernel/map 中唯一、强、数据 section、8 字节且对齐，还必须在 retained `objects.sleh` 目标文件本身是完整的强数据定义；空 `sleh.o` 不能只靠最终 kernel 的声明取得所有权。
- 控制器成员必须有真实的强 `_RouteAGicSpiControllerPublish` 可执行定义。禁用构建仍保留这个 publication stub，但空目标文件不再被当作有效的 `none` 控制器。
- `N_UNDF` 且 `n_value != 0` 是 common allocation，不是 import；后端符号使用这种形式时明确拒绝。普通 weak import 仍可解析到 retained strong native hook。
- 历史 ArmCpu 弱 stand-in 路径继续可用，但最终 provider、map 和 kernel 的强定义检查不变；native controller 自定义 hook 仍被拒。
- 最终 link argv 必须恰好 `-force_load` 一次实际 map/report 中的控制器归档，不能用仍显示控制器成员的旧 map/kernel 掩盖未消费该归档的最终命令。

这组检查只使用合成 Mach-O/ar/map/receipt，不建立真实设备或启动结论。

### 控制器的其他行为

- 向量都是边沿触发，因为唯一来源是 SETSPI 写入。SPI 第一次注册时配置，之后保持配置；注销只屏蔽它。
- 软禁用期间来的边沿不会丢。`sleh_fiq` 调用处理函数之前已经读过 `ICC_IAR0_EL1`，这个边沿已被确认；只屏蔽 SPI 只能留住之后的边沿。所以处理函数在软禁用时先记下这个向量，再屏蔽 SPI。重新使能时，`enableVector` 先往分发器写 `GICD_ISPENDR`（写 1 置位），再解除屏蔽，这个中断随后照常送达。`causeInterrupt` 也是这样写挂起位。
  - 分发器是节点 `reg` 的第一项，在第一次注册时（线程上下文）映射。节点可能没有匹配任何驱动，地址也就还没解析，所以映射前先调 `getResources`。映射失败、分发器放不下 1019 号 `IROUTER`（小于 `0x7fe0` 字节）或 hook 已被别人占用时，注册失败，不会静默丢中断。
  - 屏蔽、解除屏蔽和写挂起位都只是一次写 1 的存储，可以在 FIQ 上下文里做。
  - 为什么不在重新使能时直接调处理函数：那时不在中断上下文，驱动的处理函数假定自己运行在中断上下文。让 GIC 再送一次，走的就是平常的路径。（这个问题由 #127 的评审指出。）
- 1020 个向量的表只在有这种节点的通道上分配（约 73 KiB），每个向量的锁在第一次注册时才建。真平板没有这种节点，不分配，也没有开销。

MSI 自检（boot-arg `route-a-msi-selftest=1`，默认关闭）：

- 为什么要它：fileset 里没有驱动匹配 QEMU 的 `edu` 测试设备（1234:11e8），没人注册 MSI 向量，所以 v2m → 本控制器 → 处理函数这条路径和上面的重放在运行时都没人走过（启动 b9 / b9l）。自检线程替一个驱动做这些事，并把观察到的结果记进内核日志；它不改变之后的启动。
- 控制器发布成功后，只有带这个 boot-arg 才起一个内核线程，最多等 60 秒找 `pci1234,11e8`。
- 配置器写完 BAR 后，命令寄存器还是 0，Memory Space 本该由 `IOPCIDevice::setMemoryEnable` 打开。它在 IOPCIFamily kext 里，内核代码调不到，所以自检按设备 `reg` 的 bus/device/function，经上方 `pcie,vmapple1` 节点的 ECAM 设置这一位。
- 映射 BAR0，读 `edu` 的标识寄存器（期望 `0x010000ed`）和取反的活性寄存器。
- 注册并使能设备的第一个 MSI 源。IOPCIFamily 的 MSI 控制器在注册时写好 MSI 地址和数据，打开 MSI 和总线主控。
- 写 `0x60` 触发一次中断，处理函数读状态（`0x24`）并确认（`0x64`）。然后在禁用状态下再触发一次。等控制器确实在软禁用状态下收到这个边沿（计数 `gSoftDisabledEdges` 增加）之后才重新使能，再看重放计数 `gReplays` 和送达数。三者都成立，日志才写 `replay proven`。只看送达数不够：如果边沿在禁用期间还没送到，重新使能后它照常送达，送达数一样会加一，但没走重放路径。（这一点由 #130 的评审指出。）这两个计数只在这两条罕见路径上加一。
- 真平板没有 `edu`，也不会带这个 boot-arg；不带时只多一次 boot-arg 查询。

启动 b11（build 029）的自检三项都成立，日志为 `replay proven`；见 [b10/b11 记录](evidence/route-a-macos27-vma2-m1-msi-fiq-boot-20261210.json)。

控制器放在板级归档里，用已有的 `XNU_ROUTE_A_TB371FC_BOARD_HW` 宏开关，不新增编译宏，也不给 platform 步骤加第三个组件。

## 执行

固定上游对象仓库、所有生成目录、Apple 输入和生成镜像应保留在设备仓库外。下列变量都是绝对路径，`MACOS_PREPARED` 和 `MACOS_BUILD` 必须为全新目录；`LLVM_REPOSITORY` 是保留其对象库的固定 LLVM 工作仓库。完整编译需要 [`ROUTE_A_TOOLCHAIN.md`](ROUTE_A_TOOLCHAIN.md) 中已验证的自定义 Clang 和宿主工具。

```sh
python3 scripts/prepare_route_a_kernel.py \
  --config configs/kernel-route-a-macos27.json \
  --unixnu-repository "$UNIXNU_REPOSITORY" \
  --xnu-repository "$XNU_REPOSITORY" \
  --output "$MACOS_PREPARED" \
  --clang "$ROUTE_A_CLANG"

python3 scripts/run_route_a_kernel_build.py stage \
  --profile macos27 \
  --unixnu-repository "$UNIXNU_REPOSITORY" \
  --prepared-kernel "$MACOS_PREPARED" \
  --work-dir "$MACOS_BUILD" \
  --llvm-repository "$LLVM_REPOSITORY" \
  --native-gicv3

python3 scripts/run_route_a_kernel_build.py run \
  --work-dir "$MACOS_BUILD" \
  --toolchain-work "$ROUTE_A_TOOLCHAIN_WORK" \
  --jobs 1
```

两份清单都记录每个文件的权限位，已记录的基线（`86d4883b…` 及其 staged `66054254…`）都在 umask 022 下生成。所以 `prepare_route_a_kernel.py` 和 `run_route_a_kernel_build.py` 的命令行入口都先把 umask 固定为 022（2026-12-10）。为什么：在默认 umask 为 0 的新 Ubuntu 24.04 构建容器里，同一批源码字节得到的文件是 0666／0777，清单摘要变成 `d43319e1…`，`stage` 因此拒绝。只把权限位换成 0644／0755，摘要就正好回到 `86d4883b…`；修正后在 umask 0 下重新准备，也直接得到 `86d4883b…`。

macOS 的 `stage` 会按 `upstream/route-a-macos-build-fixes.json` 应用固定摘要的额外内核链接输入、PFZ try-lock 与可选 owner/trace hook 修复。额外链接修复只修改 XNU `makedefs/MakeInc.kernel`，把 `XNU_EXTRA_KERNEL_LINK_INPUTS` 追加到全部内核链接配方；它不修改 pinned UniXNU 构建脚本，也不改变 macOS 不选择 source corecrypto archive 分支的现状。当前显示驱动的 runtime 需要 `--native-gicv3`，由此依次应用 Group 0 定时器、FIQ SPI、GENI 串口和控制台修复。单独准备源码时仍可省略这个选项。fileset intrinsic 修复已在 133 个准备补丁中，不会重复应用。省略 `--profile` 仍选择原有 iPadOS 71 补丁入口。

在此原生配置下，在 `pe_serial.c` 内根据 `XNU_NATIVE_GICV3` 局部启用 `GENI_UART`，设备树仍决定是否选择 `qcom,geni-debug-uart`。该串口不依赖中断唤醒。发送前和发送后的轮询均受 `GENI_POLL_LIMIT` 限制，首次错误或超时保留在 `route_a_geni_tx_error` 中，丢弃后续字节，完成计数只在硬件报告完成且不忙时递增。其他串口沿用原等待逻辑。运行时按精确清单分别核对旧版和新增 GENI 的应用顺序。新版链接需提供三项 GENI 和两项 XNU 符号，启动器另行检查 Mach-O 节定义。宿主测试用寄存器替身运行选定的 XNU 发送代码，完整内核的编译配方、符号和实际输出仍需独立验证。

`stage` 固定公开头文件和构建输入；`run` 的首轮采用 `XNU_BOOTSTRAP=1`，从本次源码生成 headers、assym、对象和链接清单。macOS profile 还会先用只含链接桩的 archive 完成这次 bootstrap，再按 XNU 自己生成的 compile recipes 编译 当前的 7 个 provider 单元，创建 `libRouteATb371fcBoardHw.a`，通过 `XNU_EXTRA_KERNEL_LINK_INPUTS` 重新链接并检查最终内核符号。7 个 provider 子进程显式接收与主 XNU 构建相同的清洗后环境；每个对象的 `-MF`/`-MJ` sidecar 都重定向到 board archive 目录，原 recipe 在编译前哈希、编译后复核。链接桩不会进入交付内核。它记录实际退出状态、首批编译错误及产物摘要，不能将 linker candidate 自动提升为完整内核或启动成功。包含逗号的 work 路径会被拒绝，避免 make 展开后把 `-Wl,-force_load,<path>` 拆成多个链接参数；其余路径用 `shlex.quote()` 包住完整参数，防止空格、引号或其他 shell 元字符被 make 的链接 shell 拆词或解释，公开 runtime 端仍用 `shlex.split()` 还原为单个参数。

当前 macOS profile 在准备阶段启用 `XNU_ROUTE_A_TB371FC_BOARD_HW=1` 并注入 board provider archive；PACGA/Sosetta runtime 的独立补链仍由下一节描述。Stage 6F 的 `hw.tb371fc.*` sysctl 随 board sysctl translation unit 强制载入，但完整 live boot、SMMU clock on/off 和像素通路仍分别受后续验收约束。2026-12-10 的[真实构建与内核符号记录](evidence/route-a-macos27-stage6f-profile-wiring-20261210.json)绑定本次 131-patch prepared tree、staged build、1,107 个对象和最终内核摘要；完整内核资格与启动状态仍为 false。

## 新显示与输入驱动的链接条件

使用上面的命令重新准备源码，在同一份干净 checkout 下构建内核和运行时。保留构建目录下的 `.route-a/source-inventory.json`、`preparation-report.json` 和构建报告。新清单要求实际启用 native GICv3，按顺序应用五个修复，并验证驱动脚本和修复清单与构建提交一致。补链后的内核中，原有五个板级符号和 `_RouteATb371fcBoardHwReadDisplay` 须各出现一次。

平台、CoreCrypto 和 fileset 必须沿用同一份准备输入。最终 fileset 还要从实际内核、链接映射和归档复核由 `sleh.o` 提供的 FIQ hook。历史材料须保留各自的源码树和冻结文件。旧报告不能证明新驱动已编译、已启动或能供 WindowServer 使用。

## PACGA 与 Rust FFI 的独立补链

`scripts/build_route_a_macos_runtime.py` 读取本次 macOS 构建自己的 compiler recipes、`.LDFLAGS`、`.linkarchives` 和 `link.filelist`，只向新目录写入。历史 130-patch bootstrap 的基线目录共生成 1,107 个 `.o` 文件；实际链接清单含 1,088 项，另有 4 个直接链接对象。补链先使用完全相同输入复链 bootstrap，并要求整个文件的 SHA-256 仍为 `03ea7d00…`，随后才重编 `status.c`、`sleh.c` 和 `locore.s`。Stage 6F 的 131-patch `work-007` 报告使用同一字节一致门禁，但候选摘要为 `4a53c2a9…`；公开入口还会按报告中的 `XNU_EXTRA_KERNEL_LINK_INPUTS` 重放 board archive 的 `-force_load`，核验 archive 摘要及该候选的 board 符号记录，并在最终 runtime 链接后再次要求四个 board 符号各自唯一存在。原 bootstrap 与全部失败记录保留。

前两次复链分别发现遗漏 make 导出的 `RC_ProjectSourceVersion`，以及输出 basename 不同导致的内容 UUID 变化。固定 ld64 源码的 `OutputFile::computeContentUUID` 会把输出文件名加入摘要。修复恢复 `RC_ProjectSourceVersion=12377.121.6`、`RC_DARWIN_KERNEL_VERSION=25.5.0`，并在新目录使用原 basename；没有屏蔽、补写 UUID 或放宽整文件比较。这两次均在 runtime 编译之前拒绝，第三次和新公开入口的第四次执行都通过原 SHA 验证。

运行时编译实际启用 `CONFIG_ROUTE_A_PACGA_SVC=1`、`CONFIG_ROUTE_A_SOSETTA_RUST_FFI=1` 和 `-march=armv8-a`；两个 C 单元另用 `-mgeneral-regs-only`。三次 CPP 输出均确认 `XNU_TARGET_OS_OSX`、普通 arm64 和非 kernel-protect 路径。重新生成的 149 项 assym 定义与本次 macOS 基线逐字节一致，实际依赖包含当前 thread 字段、异常入口和相应 runtime 头文件。

Rust 归档绑定仓库 `212aab580c1f8f50c62fce6bbf7daf63c1b64d8d` 的真实构建：74,304 字节、8,935 条指令、零 FP/SIMD，五个 C ABI 导出齐全，归档外部依赖仅 `_bzero`、`_memcpy`。其两个普通 arm64 成员声明 iOS 10.0 最低平台版本，与本内核刻意保留的 iOS 27 链接平台相容；macOS OS 选择仍由 `XNU_TARGET_OS_OSX` 完成。链接 map 证明普通 archive 查找实际载入 `sosetta_rt.o` 与 `sosetta_core.o`。

PACGA 描述符使用 `pacga.implementation()` 的复合摘要 **`bed008530e4f96999ee8a9440011fe7c726a2cda6c15acdf8baf2e4e72bb680d`**，绑定 ABI 合同、XNU commit 和三个实现来源；QARMA5 头文件本身的 `402aabd6…` 摘要不能替代它。最终调用 `pacga.runtime_kernel()` 对唯一、不可执行、file-backed 的 `__DATA_CONST,__unixnu_pacga` 节做完整字节验证。

| 独立运行 | Runner SHA-256 | 候选 SHA-256 |
| --- | --- | --- |
| 003：修复后的首次完整补链 | `310dd51cc73ff611f05154456cf521a0c76cfa65dea597f95a392dbcff710d71` | `4adb7658251050b1129d582afa76116277e57daafe0e8b132134dcf336e4fffa` |
| 004：显式冻结来源的公开入口回放 | `575076a34f967ad74641975d0629a8c23ecea80499c0e2dc97468e9b5f54787b` | `f61a9755120175ce57169923f105d3c9b1765fc02383604a734e0f724c35109c` |

两次候选均为 22,646,008 字节，`nm -u` 为空；五个 Rust 导出及 PACGA 描述符、ready 状态各有唯一符号，严格描述符检查通过。它们使用不同输出目录，分别绑定各自产物与报告摘要，不合并身份。全部 retained 输入在执行前后保持相同。

已发布的两组早期 macOS 输入仍可使用。历史 `fa3f24f1…` inventory 对应 `owner-repair002/report.json` 与合同 checkout `ad32ba53b89f1409c798f069db95c6013fb1dfc5`；当时的 `86d4883b…` inventory 对应 Stage 6F `work-007/.route-a/build-report.json` 与合同 checkout `ca24347947311a10cd3e8693dd55b8dc274c84af`。`BOOTSTRAP_CONTRACT_REPOSITORY` 必须与报告的固定合同 commit 一致：历史输入为 `ad32ba53b89f1409c798f069db95c6013fb1dfc5`，已发布的 `work-007` 为 `ca24347947311a10cd3e8693dd55b8dc274c84af`，新 driver 报告则使用其记录的 `repository_base_commit`。工具从该目录加载并逐字节核对合同和验证器，允许 runner 本身位于新 main。历史报告必须保留 `linked_candidates_have_no_undefined_symbols=true`；`work-007` 的旧报告没有该字段，因此公开入口先核验 board archive／候选符号绑定，再对候选实际执行 `nm -u` 并要求输出为空，之后仍须通过整文件 byte-identical baseline relink。`MACOS_BOOTSTRAP_LINK_REPORT` 不再是任意文件，`SOSETTA_RUNTIME_REPORT` 必须与实际归档匹配；输入不是任意旧 iPadOS build。新 driver 生成的报告会直接记录项目仓库的 `repository_base_commit`、`linked_candidates_have_no_undefined_symbols` 及逐候选证据；该字段与上游 `unixnu_commit` 分开，不能把构建器源码 commit 当作 runtime 合同 checkout。

```sh
python3 scripts/build_route_a_macos_runtime.py \
  --build-root "$MACOS_BUILD" \
  --bootstrap-report "$MACOS_BOOTSTRAP_LINK_REPORT" \
  --contract-source-root "$BOOTSTRAP_CONTRACT_REPOSITORY" \
  --runtime-archive "$SOSETTA_RUNTIME_ARCHIVE" \
  --runtime-report "$SOSETTA_RUNTIME_REPORT" \
  --nm "$ROUTE_A_NM" \
  --output "$MACOS_RUNTIME_OUTPUT"
```

这一步证明 runtime hooks 已在 macOS 候选中编译、链接且身份一致。Stage 6F 输入只证明既有 board archive 被同一链接配方重放，`board_provider_archive_linked=true` 不等于 `complete_board_archive_closure=true`。实际 CPP 的 `XNU_SOURCE_CORECRYPTO14` 仍为 0；PACGA boot key 需要 provider POST、PRNG 注册及后续 `read_random` 初始化，本轮没有验证这些运行条件。独立的 [source CoreCrypto 与平台接续入口](ROUTE_A_MACOS_CORECRYPTO.md)从这个候选继续编译、链接和执行初始化验证。完整 provider 闭包、内核 ISA、Apple dyld/launchd 与设备启动仍分别取得实际证据。

## macOS PFZ 的普通 Armv8-A 修复

首次真实 macOS 构建在 993 个编译对象文件后停在 `osfmk/arm/commpage/commpage_asm.s` 的两条 `CASA`：汇编器报告 `instruction requires: lse`。macOS 机器配置启用了 `CONFIG_ARM_PFZ`，因此编译到了此前 iPadOS 候选没有启用的 commpage FIFO 代码。

`patches/route-a-macos-pfz-armv8-trylock.patch` 把两个内部 try-lock 改为**单次** `LDAXR` / `STXR` 尝试。读取到已占锁或 exclusive store 失败时清除 reservation，并返回原有失败路径；公开 enqueue/dequeue 函数在 PFZ 外处理延迟抢占、retry 和 backoff。PFZ 内没有新循环，原有 release `STLR`、NZCV 和内核使用的 `x15` 保持不变，公开跳表入口位置也保持不变。

这项修复针对内部 try-lock 的完整调用关系，不是一般 strong-CAS 指令替换：把 STXR 重试循环放进 PFZ 会违反该区域不能有后向分支的约束；强行启用更高 `-march` 则不能满足本候选的普通 Armv8-A 编译合同。修复作为独立 build-fix 记录，原 130 补丁的 prepared 库存以及首次失败证据均保留。

独立的 [`PFZ 实际执行证据`](evidence/route-a-macos-pfz-20261204.json) 在 QEMU 中运行完整 commpage 函数：原 CASA 版 / Cortex-A76 与修复版 / 无 LSE 的 Cortex-A57 各通过 2,620 项检查；强制丢失 exclusive reservation 并注入 delayed-preemption 标记的 A57 版本通过 2,635 项检查。覆盖 FIFO 顺序、非零 link offset、已占锁、失败路径、NZCV、`x15` 和 reservation 清理。测试以计数器代替 preemption syscall，因此不声称验证了 XNU 调度器或并发内核执行。

## 未选择 provider 时的授权与观测边界

PFZ 修复后的真实构建生成了 1,107 个编译对象文件和 `link.filelist`，随后链接报告 `_native_owner_root_accepted`、`_native_owner_root_mount_device` 与 `_native_exit_trace` 三个缺失符号。VFS 对 owner-root 状态的读取是 macOS 通用代码，但上游只给 `bsd_init.o` 传递 AUDIT/TRUST 选项；两项状态的定义又被 AUDIT 条件包住。另一个符号是尚未选择的板级 exit 观测函数。

`patches/route-a-macos-optional-owner-hooks.patch` 把两项真实授权状态的定义移到 AUDIT 条件外，保持初值为 **0 / NODEV**。原挂载验签、状态写入、AUDIT/TRUST 条件和 VFS 函数都保持原样。无 owner verifier 时，authenticated-open 仍返回 `EAUTH`；有真实 provider 时，原授权路径仍能更新这些状态。没有加入接受根卷的桩函数或默认成功值。

可选观测调用由传给 `kern_exit.c` 的 C 编译参数 `-DXNU_NATIVE_EXIT_TRACE=1` 显式选择；同名 shell 变量不会自动启用它。默认没有该调用，选用时必须链接真实函数定义。回归从实际准备源码抽取完整 VFS fallback 和公开 open wrapper，在 AUDIT/TRUST 的四种组合下执行初始拒绝、只读根设备匹配、NODEV、错误设备和可写卷等情况；同时检查 exit 观测默认关闭、缺失 provider 时链接失败、真实测试 provider 被调用。四种组合只覆盖抽取后的状态定义和 VFS consumer，**不是四种配置的整核构建**；上游构建器本身拒绝 TRUST=1 / AUDIT=0。该 host C 检查不替代 APFS、块验签或 XNU 实际进程启动。

## 可复现验证范围

以下回归会从真实固定上游新建临时 XNU 树，实际应用全部 133 个补丁和 15 个 overlay，对照独立库存摘要，并应用、核验 macOS native GIC 修复。还检查错误 OS 选择、路径越界、缺失 macOS 关键补丁、额外 progress 语义变动、旧 iOS 库存重命名、overlay 摘要变更、provider 源码闭包和重复覆盖的拒绝行为。

```sh
ROUTE_A_UNIXNU_REPOSITORY="$UNIXNU_REPOSITORY" \
ROUTE_A_XNU_REPOSITORY="$XNU_REPOSITORY" \
  python3 -m unittest discover -s tests -p 'test_route_a_macos_kernel.py' -v
```

未提供对象仓库时，真实源码集成项明确跳过。完整集成项会调用 host C 编译器并执行上述授权与观测回归，但不运行内核，也不使用 Apple 系统文件。本轮连同既有 prepare/build/native-GIC/build-fix 测试共 63 项通过、0 跳过。准备入口另行记录普通 arm64 编译探针与自定义 XNU builtin 能力；实际 bootstrap 链接及后续平台、root、真实 dyld/launchd、物理设备证据分别保存。
