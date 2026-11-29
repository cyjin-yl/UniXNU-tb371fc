# TB371FC QEMU 的 XNU 主核启动路径

`probe_route_a_corecrypto.py --machine tb371fc` 使用自有 QEMU board 的内存、GENI UART、GICv3 和计时器布局，运行已经构建的普通 ARM64 XNU 候选。默认 `--machine virt` 保持原行为。

该入口消费真实 CoreCrypto/PACGA build report、Mach-O、内存映像及 seed。它不重新编译内核，也不把普通 ARM64 的 XNU 12377 候选换称为目标恢复包的 XNU 13432 或已经启动的 iPadOS 27。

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
