# TB371FC QEMU 的 XNU 主核启动路径

`probe_route_a_corecrypto.py --machine tb371fc` 与 `probe_route_a_qemu_entry.py --machine tb371fc` 使用同一个 `route_a_qemu_platform.py`，选择自有 QEMU board 的内存、GENI UART、GICv3 和计时器布局，运行各自已经验证的普通 ARM64 XNU 候选。默认 `--machine virt` 保持原行为。

专用入口消费真实 CoreCrypto/PACGA build report、Mach-O、内存映像及 seed；通用入口仍只消费固定原平台候选和 loader report。它们不重新编译内核，也不把普通 ARM64 的 XNU 12377 候选换称为目标恢复包的 XNU 13432 或已经启动的 iPadOS 27。PR38 验证的是 board 主核上的 CoreCrypto/PACGA 初始化路径，未完成整机迁移。

## 启动配置

| 项目 | TB371FC 诊断配置 |
| --- | --- |
| Machine | `tb371fc,kernel-load-base=0x80000000` |
| RAM | `0x80000000` 起，512 MiB，末端 `0xa0000000` |
| CPU | board 的 8 核异构模型；CPU0 Cortex-A55 启动，其余七核保持关闭 |
| Trampoline | `0x80080000`，64 KiB 上限 |
| 内核物理基址 | `0x90004000`；入口由实际 Mach-O 符号与段布局计算 |
| boot_args | 最低 `0x92000000`；通用入口根据完整映像末端向上对齐到 2 MiB，缓冲区仍为 16 KiB |
| ADT | 缓冲区内偏移 `0x1000`，最多 12 KiB |
| GENI debug UART | `0x00a90000` |
| GIC distributor / redistributor | `0x17a00000` / `0x17a60000` |
| Counter / ADT timebase | 19.2 MHz |

512 MiB 配置位于 board 保留内存洞之下。原内核物理/虚拟基址的低 21 位一致约束、完整段装载与补零核对、保守初始映射范围检查继续执行。QEMU 自动生成的 Linux FDT 位于 `0x88000000`；XNU 使用单独的 Apple 格式 ADT。

通用入口禁止 TB371FC 的 `--cpu` 覆盖，以及与 board 不符的 `--adt qemu-virt`。TB371FC 的内核基址固定为上表；通用入口先验证实际 loader 输入，再核对由完整 `memory_span` 推导的 boot_args 地址；默认 `virt` 的 CPU 和地址参数继续保留。共享 profile、实际使用的 ADT/NVRAM helper、trampoline manifest 和生成输入均纳入复核。

## Trampoline 与 ADT

独立的 `scripts/route_a_tb371fc_entry/` 保留固定上游来源、原始摘要及许可证；原 `route_a_qemu_entry/` 不变。Trampoline 处理 QEMU 的 EL2 入口，配置计时器、FP/SIMD、GIC 系统寄存器访问，切换到 EL1h，再以 `x0=boot_args` 跳入未修改的 XNU 入口。GENI 串口使用真实命令/FIFO 寄存器及有界完成轮询。

ADT 使用非零 `arm-io` 物理基址 `0x00100000`，设备寄存器保存相对偏移。这样既得到实际 GIC/UART 地址，也满足 XNU `pe_identify_machine` 继续读取 timebase 的前提。只向 XNU 描述启动的 CPU0，报告分别记录 modeled CPUs=8 和 boot CPUs=1。

`/options` 和 `/chosen` 的 NVRAM 属性提供固定上游的空 8 KiB CHRP v1 银行，供现有 IODTNVRAM 格式读取路径使用。该银行在内存中，每轮启动重新生成，没有安全变量，也没有跨轮持久化承诺。`/chosen/crypto-hash-method` 以 9 字节 `sha2-384\0` 声明 Image4 使用的 SHA-384 算法。该字段对应实际 provider 的字符串选择分支，未改变摘要或签名验证。当前完整 ADT 为 10,312 字节，仍位于原有 12 KiB 缓冲区内；PR40 的旧 ADT 为 10,264 字节。

当前 XNU 串口实现尚无 GENI 驱动，因此 ADT 没有设置 `defaults/serial-device`。Trampoline 的 GENI 输出与 GDB 观察可以证明主核执行；它们不代表 XNU 已有可交互串口控制台。

## 真实运行

使用包含 `tb371fc` machine 的 QEMU 可执行文件，以及既有已验证 build report 和 256 字节 seed。QEMU 的动态库应在独立运行环境中可解析；不需要存储镜像或网络设备。

```sh
"$ROUTE_A_PYTHON" scripts/probe_route_a_corecrypto.py \
  --machine tb371fc \
  --mode positive \
  --build-report "$ROUTE_A_BUILD_REPORT" \
  --seed-file "$ROUTE_A_SEED" \
  --clang "$ROUTE_A_CLANG" \
  --qemu "$ROUTE_A_QEMU" \
  --output "$ROUTE_A_OUTPUT" \
  --timeout 50
```

`--mode negative-post` 在另一个新输出目录中运行负例，仅翻转保存的 POST HMAC 的一个位，继续要求真正的失败分支与 panic，以及未发布的 provider/PACGA 状态。

运行报告保存实际 QEMU/编译命令、内核与源码摘要、入口硬断点及单步、BootEL/CurrentEL/CNTFRQ、CoreCrypto POST、真实消费者返回、后续停点及清理结果。新版 QEMU 的 CPSR flags XML 只作为有限的显示元数据解析；核心寄存器的名称、编号、宽度仍逐项验证，外部资源与实体引用继续拒绝。

`tb371fc_primary_entry_verified` 仅表示该 board 的主核入口通过。`tb371fc_kernel_qualified`、`os_boot_verified`、Darwin userland、完整 SMP 和物理平板资格仍按各自证据记录。实际结果见[本轮证据](evidence/route-a-tb371fc-qemu-20261129.json)。

## 共享 profile 的真实回归

2026-11-29 在同一只读源码快照下完成五条实际路径，见[新证据摘要](evidence/route-a-shared-board-profile-20261129.json)：

| 实际入口／配置 | 已观察结果 | 保留的后续边界 |
| --- | --- | --- |
| 通用入口／TB371FC | 原固定候选 `0x90511488 → 0x9051305c`，EL2 → EL1h、19.2 MHz | 后续 Data Abort，VA `0xfffffff007a06264` |
| 通用入口／virt 默认 | 原固定候选 `0x50511488 → 0x5051305c`，EL1h、62.5 MHz | 相同 Data Abort，未补上原候选 provider |
| CoreCrypto／TB371FC 正例 | POST=0、五组消费者、完整初始化返回、PACGA key 初始化 | `image4 interface not available` |
| CoreCrypto／TB371FC 负例 | 一个保存的 POST HMAC 位改变，POST=-2074，provider／PRNG／PACGA ready 为零 | 真正 POST 失败 panic；未修改 guest 指令 |
| CoreCrypto／virt 默认正例 | 与 board 正例相同的已验证 kernel，POST／消费者／PACGA 初始化通过 | 同一 Image4 缺失 panic |

98 项定向回归通过、0 跳过。所有成功报告的源码绑定与输入复核通过，QEMU 直接子进程均回收；三个 CoreCrypto 进程组确认不存在。TB371FC 自有 QEMU 11.1.3 只编入该 board；首次误用于 virt 的两次启动前失败保留，随后使用 Debian QEMU 10.0.13 在新目录补跑。virt 对照省略机器／CPU／ADT／地址覆盖，验证默认配置。旧 PR38 正负例、第一批失败报告及运行源码快照都保持原摘要。

## 完整 fileset 的板级运行

[2026-11-29 的独立 fileset 实验](evidence/route-a-fileset-tb371fc-20261129.json)使用 PR39 的 attempt021 候选：95,010,816 字节，保留 native kernel 和 12 个 provider。外部 fileset adapter 继续核对生产 C loader 的原始内存映像、段复制与补零、完整几何和候选摘要，再复用本仓库共享 profile。通用入口对其固定原平台候选的身份检查保持有效；fileset adapter 的独立来源、路径与摘要见证据。

原 boot_args 地址会落入这个大映像中。现在内核仍在 `0x90004000`，由完整 span 推导 boot_args 为 `0x95c00000`；实际入口为 `0x93eea488`。低 21 位一致、完整映像不重叠及保守初始映射末端 `0x9fe00000` 的限制继续执行。

三次新 `tb371fc` 运行均观察到 EL2→EL1、19.2 MHz 和真实主核执行，使用与 PR40 相同的 QEMU 11.1.3 二进制。board001 复用空 CHRP bank 后到达 Image4 的哈希方法名称检查；board002 只增加上述算法属性，到达 `amfi interface not available`。board003 增加只读生命周期观察，确认 Image4 接口已经发布，AMFI 的真实 kmod start 进入并返回 0，但 native AMFI 接口仍为 NULL。该返回值不等于 AMFI 初始化完成。

后续检查在原始 sandbox provider 的 GOT 中找到指向 AMFI 初始化 wrapper 的引用。把 sandbox 加为根后，依赖闭包另加入 sandbox 与 AppleMatch；严格转换通过，但一处 sandbox→native 引用尚未解析，因此新尝试未输出候选、未运行 board004。原 attempt021 与三份运行报告保留不变。

这些结果未完成 trust cache、BSD/userland 启动、存储、桌面、SMP 或物理平板验收。board001 与外部旧 virt 运行并非单变量对照；它仅证明这次新板运行未复现旧 CHRP panic。所有已启动的 QEMU 子进程均由观察器终止并回收。

## 迁移审计：执行入口与未完成项

PR38 之后复查发现，专用 CoreCrypto 入口已经接入 board，而通用 XNU entry probe 仍固定 `virt`。现在两者共享同一 profile，通用入口也具备相同板级参数；各自的候选身份、输入合同和运行证据继续分别记录。通用入口使用方法见 [QEMU entry 文档](ROUTE_A_QEMU_ENTRY.md)。

其它出现 `virt` 或 ARM64 执行的脚本承担不同验证任务，不能替换机器名后称为目标内核运行：

| 入口 | 实际执行范围 | 与 board 迁移的关系 |
| --- | --- | --- |
| `probe_route_a_qemu_entry.py` | 固定原平台 XNU 的真实入口和有限 debugger 观察 | 使用共享 `virt`／`tb371fc` profile；继续验证原候选身份 |
| `probe_route_a_corecrypto.py` | CoreCrypto/PACGA 候选的真实 POST、消费者和初始化 | 使用同一 profile；正负对照证据独立 |
| `route_a_pacga_probe/run.py` | 自包含 QARMA5 硬件 oracle 与提取的 EL0 SVC fixture | 保留 `virt` 的 `max` 原生 PAC 和 Cortex-A57 对照，未启动 XNU |
| `probe_route_a_clang_authnull.py` | 编译器原生 PAC 正例／伪造零值负例 | 保留原生 PAC oracle，不代表 A55 上的 XNU |
| `probe_route_a_nontpro_fragments.py` | dyld 片段、合成 EL0 与显式 ENOTSUP syscall fixture | 未进入真实 XNU syscall 或 Darwin 进程 |
| `route_a_native_probe.py` | Linux AArch64 用户态中的普通 ARM64 微探针 | 无 QEMU machine，也不启动目标系统 |
| loader／allocation／fileset probes、reference build runners | 宿主侧装载合同、布局、格式与构建 | 不构成 guest 启动或硬件验收 |

当前仍需要独立推进的实际缺口如下；增加 ADT 节点不会自动完成驱动验证：

| 项目 | 已具备 | 尚未完成 |
| --- | --- | --- |
| CPU／入口 | 8 核 board 模型中的 CPU0、真实 EL2 → EL1、Mach-O 入口单步 | 七个 secondary CPU 的 ADT、PSCI CPU_ON、启动握手及 SMP 测试 |
| 串口 | Trampoline 使用 GENI 命令/FIFO 完成诊断输出 | XNU `pe_serial.c` 的 GENI driver 和原生控制台；当前没有 `serial-device` phandle |
| GIC／计时器 | 正确的 GIC MMIO、redistributor stride、19.2 MHz ADT 与实际计数器检查 | ArmCpu 驱动真实执行、IRQ／timer／IPI 收发的 board 证据 |
| NVRAM／平台树 | 空 CHRP v1 bank 和 ArmDTPlatform 所需基本属性 | IODTNVRAM／ArmDTPlatform 的真实运行观察及持久化语义 |
| 内核后续初始化 | CoreCrypto/PACGA 正负例；新 fileset 已观察 Image4 接口发布 | AMFI 接口注册与 trust cache 初始化；真实 PACGA SVC 往返 |
| 存储／用户态／设备 | 保留独立验收边界 | XNU 的目标存储驱动、rootfs、Darwin 进程、图形与物理平板验收 |

驱动约束来自固定的 [ArmDTPlatform](https://github.com/UniXNU/ArmDTPlatform/blob/417ff95d6a6e8607ddea9309ec45c3bfd4a67c60/ArmDTPlatform.cpp)（`configure`）、[ArmCpu](https://github.com/UniXNU/ArmCpu/blob/5f3702697ed80fd2e98594de1af7e32b4b77b08b/ArmCpu.cpp)（`mapGic`、`psciConduit`、`startCPU`）及 [XNU serial 实现](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/pexpert/arm/pe_serial.c)。当前 ADT 只声明 CPU0，也没有 `/psci`；不能把 board 模拟八核解释成 XNU 已经使用八核。后续需要对实际 driver 和启动链逐项取得运行证据，不能由本轮入口迁移推导为整机完成。

## 后续：正常 sandbox 路径完成 AMFI 注册

共享板 ADT 增加 `/chosen/amfi-only-platform-code`，值为 4 字节小端整数 1（`01 00 00 00`）。实际 AMFI 消费者要求 OSData 长度恰为 4，并将“值等于零”写入反向开关；1 保持该开关关闭。[官方 QEMU fixture](https://github.com/UniXNU/UniXNU/blob/fdf81eaa832ce5c850d3c53c698407aa722a4653/scripts/qemu-entry/make-dt.py) 的显式 `--amfi-platform-only` 选项使用相同编码。这是参考板的严格策略输入，来源不是实机固件测量。完整 ADT 为 10,352 字节；两个受影响的既有精确断言通过。

两次运行使用相同的 95,010,816 字节候选 `f7fb6f1b439ebc7d2e8898f82abe65ebe23c9ef1efc5abcc181e7b1ad5f57fa0`。新增 sandbox 根后保留 14 个 provider；fresh map 禁用 pure-leaf fallback，只增加已核实的原生 `vnode_getparent` 身份。sandbox 自身已有 chained callback，正常 kmod start 经 AMFI import 进入原始初始化代码；`early_security_init` 为空。

| 实际运行 | 观察结果 | 原报告 SHA256 |
| --- | --- | --- |
| board004 | AMFI 初始化报缺少该属性，接口尚未注册 | `2b8b12a1ed569d8acf752972176a2ce5b0562d104e01b32a2d85021d05f47ade` |
| board005 | 实际命中 `amfi_interface_register`；随后 trust-cache 初始化读到非空 AMFI/Image4 接口 | `d1cf244f05223d5bd85ea10873e39216fc04cbe5440552dba22884ae46f8a320` |

原收据为既有工作目录 `fileset-tb371fc-cf805-001/board004/report.json` 和 `board005/report.json`。执行 adapter 快照 SHA 为 `5fb327d1519df7cfa3f41116b81fa62cef5adae481fbd00fd5df6b62cae77ee8`。005 的注册参数为 `0xfffffff008130f48`；trust-cache 入口的 `_amfi = 0xfffffff007e4dab0`、`_img4if = 0xfffffff0080d4b50`。两次输入复核均未变、临时断点均移除，采集后回收自有 QEMU（SIGTERM，exit 0）。

005 最终停在 `arm_vm_page_granular_helper` 的活动映射 contiguous-hint 差异断言（冻结 `osfmk/arm64/arm_vm_init.c:1107`）。保存的 PC 为 `0xfffffff00aee28dc`、LR 为 `0xfffffff00aee2810`，实际指令 `brk #0xbffc`、ESR `0xf200bffc`；此前 trace 中第一个可处理 Data Abort 是另一事件。旧 PTE 的完整值未捕获，BRK 的 FAR 不作致命访存地址；这份记录尚未独立证明完整布局根因。Darwin 用户空间和 OS 启动仍未观察到。

[PR39 的 `5abdf43`](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/5abdf43dd1b4b97db6a249d6c753d8159ab6ae38) 已独立公开相同原函数身份及 collection pipeline，直接复用其公开实现。本页保留 board004/005 实际使用的较早独立快照，不把其 fixture、正常 sandbox 路径或板级运行替换成该后续公开版本的输入与运行配置。
