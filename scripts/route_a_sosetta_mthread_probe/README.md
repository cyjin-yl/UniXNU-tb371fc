# XNU 12377 每线程 `machine_thread` + `sleh.c` + `status.c` + Rust FFI 裸机执行探针

该探针针对公开固定 Apple XNU `12377.121.6`（`ac9718fb1af618d5ce8678d0dc6e8a58f252216f`）的五份原始文件校验字节长度与 SHA-256，在隔离临时目录依次应用 `patches/route-a-pacga-svc-12377.patch` 与 `patches/route-a-sosetta-rust-ffi-12377.patch`，逐字符原样提取以下生产 C 定义与函数（不编写简化替身函数）：

- `osfmk/arm/thread.h`：`ARM_THREAD_SOSETTA_PSTATE_MASK` 与 `struct machine_thread`（编译期核验 `release` 布局 `sizeof == 256`、`sosetta_virt_pstate` 偏移 `252` 及 `TH_ARM_MACHINE_FLAGS`/`TH_UPCB`/`ACT_DEBUGDATA`/`TH_CTH_SELF`/`TH_KSTACKPTR` 与 `assym.s` 一致）；
- `osfmk/arm64/status.c`：`machine_thread_state_initialize`、`machine_thread_dup`、`get_user_regs`；
- `osfmk/arm64/sleh.c`：`route_a_sosetta_get_vpstate`、`route_a_sosetta_set_vpstate`、`route_a_sosetta_copyin`、`route_a_sosetta_copyout`、`route_a_sosetta_read_cntvct`、`route_a_sosetta_cas_lock`、`route_a_sosetta_cas_unlock`、`route_a_sosetta_ops`、`route_a_sosetta_init_locks`、`route_a_sosetta_stripe`、`route_a_sosetta_load_int`、`route_a_sosetta_store_int`、`route_a_sosetta_handle_fp`、`route_a_sosetta_load_state`、`route_a_sosetta_store_state`、`route_a_sosetta_handle_undef`、`handle_alignment_fault_from_user`，以及 `sleh_synchronous` 中的 `ESR_EC_MSR_TRAP`（`0x18`）与 `ESR_EC_UNCATEGORIZED`（`0x00`）分发分支。

提取出的 C 编译单元以 `-mgeneral-regs-only -DCONFIG_ROUTE_A_SOSETTA_RUST_FFI=1` 编译，并与 `#![no_std]` 软浮点 `libsosetta_rt.a`（`aarch64-unknown-none-softfloat`）链接为带 VMSAv8-64 4 KiB Stage-1 页表（`SCTLR_EL1.M=1`、硬件 `AT S1E0R`/`AT S1E0W` `copyin`/`copyout`）和 `CPACR_EL1.FPEN=0` 门禁的小型裸机 ELF，在 QEMU（`cortex-a77`、`cortex-a55`、`cortex-a76`）上实测 22 项检查：覆盖 15 类 EL0t↔EL1 指令/对齐异常/权限隔离/未处理回退，以及 7 项 `TPIDR_EL1` 多线程切换、`machine_thread_dup` 两位掩码收敛、`exec` 重置与 65 个同桶页对齐线程零驱逐回归。

这不是完整 XNU 调度器启动、Apple `dyld`/`launchd` 用户态或物理平板 XNU 启动验收（报告固定 `os_boot_verified=false`、`apple_userspace_verified=false`、`full_xnu_scheduler_boot_verified=false`、`physical_xnu_boot_verified=false`）。
