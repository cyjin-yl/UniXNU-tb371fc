# Sosetta 每线程 `machine_thread` + `status.c` / `sleh.c` Rust FFI 异常往返验证（2026-12-04）

本页对应 [`docs/SOSETTA.md`](SOSETTA.md) 2026-12-04 待交接项第 2 条的后续验证：在不入库任何 Apple 原始源文件或二进制映像的前提下，从 SHA-256 锁定的公开 XNU `12377.121.6`（`ac9718fb1af618d5ce8678d0dc6e8a58f252216f`）与当前 [`patches/route-a-pacga-svc-12377.patch`](../patches/route-a-pacga-svc-12377.patch)、[`patches/route-a-sosetta-rust-ffi-12377.patch`](../patches/route-a-sosetta-rust-ffi-12377.patch) 实时提取生产级 `struct machine_thread`、`status.c` 生命周期函数与 `sleh.c` 异常入口胶水，同 `#![no_std]` 软浮点 [`libsosetta_rt.a`](https://github.com/cyjin-yl/sosetta/tree/v0.3.0/crates/sosetta-rt) 静态链接，在 `cyjin-yl/qemu-tb371fc` `11.1.3`（`-cpu cortex-a77`）及上游 QEMU（`-cpu cortex-a76`、`-cpu cortex-a55`）上实跑 **22 / 22 项 EL0t↔EL1 异常往返与 65 碰撞线程生命周期检查**，并补充物理 `TB371FC`（骁龙 870）三簇 EL0 `DIT` / `SSBS` 实机 `SIGILL` 取证。

公开证据与全部输入/片段摘要见 [`docs/evidence/sosetta-xnu-mthread-sleh-probe-20261204.json`](evidence/sosetta-xnu-mthread-sleh-probe-20261204.json)。

## 1. 为什么静态 PID 1 回放与旧 15 项探针不能替代本轮取证

1. **[增量重链回执](sosetta-xnu-thread-refresh-20261204.md)中的自写静态 PID 1** 只执行了普通 ARM64 指令与 54 例 PACGA `SVC` 心跳，未触发 `ESR_EC_UNCATEGORIZED` (`0x00`)、`ESR_EC_MSR_TRAP` (`0x18`)、`handle_alignment_fault_from_user` (`0x21`) 下的 Rust FFI 路径，也未执行跨线程 `DIT` / `SSBS` 保存恢复、`fork` (`machine_thread_dup`) 两位掩码复制或 `exec` (`machine_thread_state_initialize`) 清零。
2. **早期 [`sosetta-el1-probe`](https://github.com/cyjin-yl/sosetta/tree/v0.3.0/crates/sosetta-el1-probe) 的 15 项探针** 仍使用全局原子变量 `G_VIRT_PSTATE` 模拟虚拟 PSTATE，既没有走 `TPIDR_EL1` 每线程结构体偏移，也没有编译真实的 XNU `status.c` / `sleh.c` C 代码。
3. **物理 `TB371FC` 三簇实机取证（24 / 24 `SIGILL`）**：在 `TB371FC` 原厂 Android Linux `4.19.157-perf+` 上绑定 Silver `cpu0`（`MIDR_EL1 = 0x51df805e`）、Gold `cpu4`（`0x411fd0d0`）、Prime `cpu7`（`0x411fd0d0`），使用 `clang` 原生汇编指令编码实测 8 条 EL0 指令（`MRS X0, DIT` `0xd53b42a0`、`MSR DIT, #1` `0xd503415f`、`MSR DIT, X0` `0xd51b42a0`、`MRS X0, SSBS` `0xd53b42c0`、`MSR SSBS, #1` `0xd503413f`、`MSR SSBS, X0` `0xd51b42c0`、`MRS X0, CNTVCTSS_EL0` `0xd53be0c0`、`CFINV` `0xd500401f`），三簇共 **24 / 24 次全部同步触发 `SIGILL`（`si_code = ILL_ILLOPC`）**。这证明在真实骁龙 870 硅片上，EL0 读写 `DIT` 与 `SSBS` 均会陷入内核异常，无法依赖硬件原生 `SPSR_EL1` 位保存，必须由每线程 `machine_thread.sosetta_virt_pstate` 承载。

## 2. 逐字提取的真实 XNU 代码与静态门禁

复跑入口 [`scripts/route_a_sosetta_mthread_probe/run.py`](../scripts/route_a_sosetta_mthread_probe/run.py) 先核对 5 份原始公开 XNU `12377.121.6` 源文件（`osfmk/arm/thread.h`、`osfmk/arm64/status.c`、`osfmk/arm64/sleh.c`、`osfmk/arm64/locore.s`、`osfmk/arm64/exception_asm.h`）的字节数与 SHA-256，按顺序应用 `route-a-pacga-svc-12377.patch` 与 `route-a-sosetta-rust-ffi-12377.patch`，再从打补丁后的源码逐字提取以下生产代码并入独立编译单元（无手写替身）：

- **`osfmk/arm/thread.h`**：`ARM_THREAD_SOSETTA_PSTATE_MASK` 与完整 `struct machine_thread` 定义；编译期 `_Static_assert` 逐项锁死 `ordinary-arm64 release` 全部关键偏移（`sizeof == 256`、`alignof == 8`、`arm_machine_flags == 12`、`contextData == 16`、`upcb == 24`、`uNeon == 32`、`DebugData == 64`、`cthread_self == 72`、`kstackptr == 88`、`CpuDatap == 184`、`preemption_count == 192`、`reserved14 == 240`、`reserved15 == 248`、`sosetta_virt_pstate == 252`）及 `struct thread` 内嵌偏移（与 149 项 `assym.s` 完全一致）。
- **`osfmk/arm64/status.c`**：完整 `machine_thread_state_initialize`、`machine_thread_dup` 与 `get_user_regs`。
- **`osfmk/arm64/sleh.c`**：完整 `#if CONFIG_ROUTE_A_SOSETTA_RUST_FFI ... #endif` FFI 桥接块（`route_a_sosetta_load_state`、`route_a_sosetta_store_state`、`route_a_sosetta_copyin`、`route_a_sosetta_copyout`、`route_a_sosetta_read_cntvct`、`route_a_sosetta_cas_lock`、`route_a_sosetta_cas_unlock`、`route_a_sosetta_handle_undef`）、完整 `handle_alignment_fault_from_user`，以及 `sleh_synchronous` 中的 `ESR_EC_MSR_TRAP` 与 `ESR_EC_UNCATEGORIZED` 分发分支。

链接产出的裸机 ELF 经 `audit_elf_zero_fp_and_symbols` 静态核查：

- EL1 C + Rust `.text` 共 **3,465 条指令**，其中 **FP/SIMD 指令数为 0**（且异常入口在调用 C/Rust 分发前硬件写 `CPACR_EL1 = 0` 关闭 EL1/EL0 浮点单元，任何意外浮点指令都会立即触发 EL1 异常终止）；
- `.symtab` 中历史全局表符号 `_route_a_sosetta_vstate` 与 `G_VIRT_PSTATE` 计数均为 **0**。

## 3. QEMU 三核模型执行结果（22 / 22 全部通过）

同一份 `sosetta-xnu-mthread-sleh-probe.elf`（`99,200 B`，SHA-256 `ef10bf97c437b637619a9fa3615685d9d80e0a7e649f359029354531c616eb3c`）在三款 CPU 模型上开启 4 KiB VMSAv8-64 Stage-1 页表隔离（`SCTLR_EL1.M = 1`，`AT S1E0R` / `AT S1E0W` 硬件权限校验 `copyin` / `copyout`）实跑结果：

| CPU 模型 | 模拟器 | `MIDR_EL1` | 通过项 | `EC=0x00` 陷阱 | `EC=0x18` 陷阱 | `EC=0x24/0x21` 对齐 | Stage-1 `EFAULT` | `TPIDR_EL1` 切换 | 65 碰撞线程 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cortex-a77` | `cyjin-yl/qemu-tb371fc` `11.1.3` (`-M virt,gic-version=3`) | `0x411fd0d0` | **22 / 22** | 185 | 2（1 仿真 + 1 回退） | 5（4 仿真 + 1 `EFAULT`） | 4 | 145 | 65 / 65 无驱逐 |
| `cortex-a76` | QEMU `10.0.2` (`-M virt`) | `0x414fd0b1` | **22 / 22** | 185 | 2（1 仿真 + 1 回退） | 5（4 仿真 + 1 `EFAULT`） | 4 | 145 | 65 / 65 无驱逐 |
| `cortex-a55` | QEMU `10.0.2` (`-M virt`) | `0x412fd050` | **22 / 22** | 185 | 2（1 仿真 + 1 回退） | 5（4 仿真 + 1 `EFAULT`） | 4 | 145 | 65 / 65 无驱逐 |

22 项检查完整覆盖：

1. **编号 0–12（全部经真实 `sleh.c` ↔ `libsosetta_rt.a` FFI 往返）**：`FEAT_LRCPC2`（负偏移未对齐 `STLUR`/`LDAPUR`/`LDAPURSB`）、`FEAT_JSCVT`（精确值、`-0.0`、模 $2^{32}$ `IOC`、非整数 `IXC`）、`FEAT_FlagM`（`CFINV`/`RMIF`/`SETF8`）、`FEAT_FlagM2`（`XAFLAG`/`AXFLAG`）、`FEAT_SHA3`（`EOR3`/`XAR`）、`FEAT_SHA512`（`SHA512SU0`/`SHA512H2`）、`FEAT_FRINTTS`（标量与向量）、`FEAT_SB`、`FEAT_ECV`（`CNTVCTSS_EL0`/`CNTPCTSS_EL0` 单调性）、`FEAT_DIT`（立即数与寄存器形式）、`FEAT_SSBS`（立即数与寄存器形式）、`FEAT_CSSC`（`CTZ`/`CNT`/`ABS`/`SMAX` 及跨陷阱 `Q0` 寄存器无损保持）、`FEAT_LSE2`（经真实 `handle_alignment_fault_from_user` 与 `route_a_sosetta_cas_mtx` 互斥锁完成未对齐 `STLR`/`LDAR`/`CASAL`，锁获取/释放 `2/2`、最终深度 `0`）。
2. **编号 13–14（`EC=0x18`、Stage-1 MMU 隔离与未支持指令回退）**：`MRS CNTPCT_EL0` 陷阱仿真成功，未仿真的 `MRS CNTP_CTL_EL0` 准确回退至 `handle_msr_trap`；`copyin` 读取 EL1 私密页、`copyout` 写入只读代码页、未映射警戒页上的未对齐 `CASAL`、EL0 `BLR` 跳入 UXN 内核页共 4 类权限/映射故障全部被拦截且 `EL1_SECRET_CANARY` 完好，未定义指令 `UDF #0xdead` 准确回退至 `handle_uncategorized`。
3. **编号 15–21（真实 `status.c` 每线程生命周期与 65 碰撞线程压力）**：
   - `machine_thread_state_initialize` 将预设 `0xFFFFFFFF` 的脏 `sosetta_virt_pstate` 清零；
   - 3 个独立 `TPIDR_EL1` 线程交叉切换 `DIT`/`SSBS` 组合（`(1,1)`、`(0,1)`、`(1,0)`）零串扰；
   - 向父线程注入全部 30 个非掩码脏位 `0xFEFFEFFF` 后调用真实 `machine_thread_dup`，子线程严格只继承 `ARM_THREAD_SOSETTA_PSTATE_MASK` 内的 `DIT|SSBS` 位；
   - `dup` 后修改子线程 `DIT`/`SSBS` 不影响父线程；
   - `exec` 路径对单线程调用 `machine_thread_state_initialize` 只重置目标线程，其余兄弟/子线程状态保持不变；
   - **65 个按 4 KiB 页对齐分配的 `struct thread` 实例**全部落在旧 64 槽哈希索引 `((uintptr_t)t >> 6) & 63` 的同一个桶内，逐线程在 EL0 写入并读回不同 `DIT`/`SSBS` 位型 **65 / 65 零驱逐通过**，并核验相邻 `reserved15` 与尾部金丝雀零越界。

同步升级了纯 Rust 裸机探针 [`crates/sosetta-el1-probe/src/main.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.3.0/crates/sosetta-el1-probe/src/main.rs)，彻底移除旧静态 `G_VIRT_PSTATE`，改为硬件 `TPIDR_EL1` 驱动的 65 个页对齐 `ProbeThread`（`MachineThread` 256 字节布局、`sosetta_virt_pstate` 偏移 252）及 `SVC #0x505C` 上下文切换，在 `cortex-a77`、`cortex-a76`、`cortex-a55` 上均 **15 / 15 通过（132 次 `TPIDR_EL1` 切换）**。

## 4. 复现命令与验证边界

```sh
cargo rustc --manifest-path "$SOSETTA_ROOT/Cargo.toml" --release -p sosetta-rt   --target aarch64-unknown-none-softfloat --features require-mem-ops,c-staticlib   --crate-type staticlib

python3 -m unittest discover -s tests -p test_route_a_sosetta_mthread_probe.py -v

python3 scripts/route_a_sosetta_mthread_probe/run.py   --xnu-dir /path/to/pinned-xnu-12377.121.6   --clang clang-18 --lld ld.lld-18 --qemu qemu-system-aarch64   --cpus cortex-a55,cortex-a76   --output /tmp/mthread-probe-out
```

**验证边界声明**：本轮验证的是从锁定 XNU `12377.121.6` 源码逐字提取的 `struct machine_thread`、`status.c`、`sleh.c` C 代码与零浮点 `libsosetta_rt.a` 在真实 Stage-1 MMU 裸机 EL0t↔EL1 环境下的异常往返与生命周期语义，以及物理 `TB371FC` Linux 用户态下的指令陷阱观测。它**不等于**完整 XNU 内核调度器下的多进程用户态启动或 Apple `dyld`/`launchd` 执行，因此报告中 `full_xnu_scheduler_boot_verified`、`os_boot_verified`、`apple_userspace_verified` 与 `physical_xnu_boot_verified` 均严格保持 `false`。
