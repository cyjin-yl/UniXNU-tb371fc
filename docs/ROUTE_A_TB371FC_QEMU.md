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
| boot_args | `0x92000000`，16 KiB 缓冲区 |
| ADT | 缓冲区内偏移 `0x1000`，最多 12 KiB |
| GENI debug UART | `0x00a90000` |
| GIC distributor / redistributor | `0x17a00000` / `0x17a60000` |
| Counter / ADT timebase | 19.2 MHz |

512 MiB 配置位于 board 保留内存洞之下。原内核物理/虚拟基址的低 21 位一致约束、完整段装载与补零核对、保守初始映射范围检查继续执行。QEMU 自动生成的 Linux FDT 位于 `0x88000000`；XNU 使用单独的 Apple 格式 ADT。

通用入口禁止 TB371FC 的 `--cpu` 覆盖，以及与 board 不符的 `--adt qemu-virt`。TB371FC 的物理布局固定为上表，不接受未验证的重定位地址；默认 `virt` 的 CPU 和地址参数继续保留。共享 profile、实际使用的 ADT/NVRAM helper、trampoline manifest 和生成输入均纳入复核。

## Trampoline 与 ADT

独立的 `scripts/route_a_tb371fc_entry/` 保留固定上游来源、原始摘要及许可证；原 `route_a_qemu_entry/` 不变。Trampoline 处理 QEMU 的 EL2 入口，配置计时器、FP/SIMD、GIC 系统寄存器访问，切换到 EL1h，再以 `x0=boot_args` 跳入未修改的 XNU 入口。GENI 串口使用真实命令/FIFO 寄存器及有界完成轮询。

ADT 使用非零 `arm-io` 物理基址 `0x00100000`，设备寄存器保存相对偏移。这样既得到实际 GIC/UART 地址，也满足 XNU `pe_identify_machine` 继续读取 timebase 的前提。只向 XNU 描述启动的 CPU0，报告分别记录 modeled CPUs=8 和 boot CPUs=1。

`/options` 和 `/chosen` 的 NVRAM 属性提供固定上游的空 8 KiB CHRP v1 银行，供现有 IODTNVRAM 格式读取路径使用。该银行在内存中，每轮启动重新生成，没有安全变量，也没有跨轮持久化承诺。完整 ADT 为 10,264 字节，仍位于原有 12 KiB 缓冲区内。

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
| 内核后续初始化 | CoreCrypto 正例、负例与 PACGA key 初始化已有真实 board 证据 | 当前 `image4 interface not available` panic 后的启动链；真实 PACGA SVC 往返 |
| 存储／用户态／设备 | 保留独立验收边界 | XNU 的目标存储驱动、rootfs、Darwin 进程、图形与物理平板验收 |

驱动约束来自固定的 [ArmDTPlatform](https://github.com/UniXNU/ArmDTPlatform/blob/417ff95d6a6e8607ddea9309ec45c3bfd4a67c60/ArmDTPlatform.cpp)（`configure`）、[ArmCpu](https://github.com/UniXNU/ArmCpu/blob/5f3702697ed80fd2e98594de1af7e32b4b77b08b/ArmCpu.cpp)（`mapGic`、`psciConduit`、`startCPU`）及 [XNU serial 实现](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/pexpert/arm/pe_serial.c)。当前 ADT 只声明 CPU0，也没有 `/psci`；不能把 board 模拟八核解释成 XNU 已经使用八核。后续需要对实际 driver 和启动链逐项取得运行证据，不能由本轮入口迁移推导为整机完成。
