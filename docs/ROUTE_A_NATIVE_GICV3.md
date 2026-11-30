# TB371FC native GICv3 与 architectural timer

此功能为普通 ARM64 XNU 12377 的 TB371FC 主核实验提供显式、可追溯的源码与运行入口。原有 71 项 prepared source 基线不变；`stage --native-gicv3` 在其后应用固定源码补丁，并记录对应编译参数。运行入口也必须显式选择 `--native-gicv3`，才能生成 native GIC 所需的 ADT。

**已完成 3 TU 增量编译、完整 fileset 重新生成、生产 loader 装载和真实 `-M tb371fc` 运行。新的公开 `--native-gicv3` pipeline 尚未从干净源码完成全量构建。** 主机源码／接口检查与真实运行的证明范围分别列在下文；这里不声明完整 OS、EL0、SMP 或物理平板启动成功。

## 固定源码与补丁

| 输入 | 身份 |
| --- | --- |
| 本次集成基础 | `cyjin-yl/UniXNU-tb371fc@6a8f57942445ec9efd410d327aaca259af47532e` |
| 固定 UniXNU 构建器 | `8542980d02b4d2cc5c32ee3542de1760b2562aac` |
| Apple XNU 源码 | `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`，12377.121.6 |
| 71 项 prepared source inventory | SHA-256 `16aed427ee21f60f7e8697dbd21f1fce75db653749e677a787c4844c44a438b8`，6,119 条 |
| Native GIC 补丁 | `patches/route-a-native-gicv3-timer.patch`，SHA-256 `488604fa5a7983f54cc8c2e6da6495115459a957f3176da38214ecda9529bb43` |

补丁在 `upstream/route-a-build-fixes.json` 中登记为可选 `native-gicv3` feature。它为 BCM2837 增加 `XNU_NATIVE_GICV3=1` 门控、共享并导出 GICv3 寄存器头，让 `sleh.c` 按 `HAS_GIC_V3` 执行 IAR/EOIR，并让 architectural timer 使用系统寄存器路径。`pe_fiq.c` 的既有实现通过新编译开关启用，源码本身没有修改。

新增的 `gic_v3.h` 使用 schema 2 的明确 absent-input 合同：`before_sha256: null`、固定 after SHA 和十进制 mode `420`（八进制 `0644`）。应用前若路径已存在，包括目录或悬空符号链接，检查失败；应用后验证普通文件、权限、摘要和精确 touched-file 集合。已有文件仍必须匹配原 SHA 并保持权限。schema 1 的既有文件修复继续被支持。

`sleh.c` 的源补丁身份来自真实 prepared baseline：

| 阶段 | SHA-256 |
| --- | --- |
| Prepared、应用 GIC 前 | `4eeb208fb2510bfdc0338d1a1d7d2d702fe9eb65d332eea388720ef6574375d1` |
| 应用 GIC 后、PACGA 前 | `0b51a694114807b421d916cb737c50627df13fd092bc7d368928f7b0054eda91` |
| GIC 与 PACGA 组合后 | `c05fffc6d9ce3a64837d09170120a94cadc0fa6bac73d06e179ad33b05ee894e` |

已精确检查 GIC→PACGA 与 PACGA→GIC 两个顺序，所有组合文件逐字节一致；组合后的 `sleh.c` 与此次已运行的增量候选完全相同。PACGA、fileset VM finalization、完整 provider/archive 和重链接仍各自使用已有明确输入与验收流程。

## 从公开源码选择功能

先按[内核源码准备](ROUTE_A_KERNEL_BUILD.md)生成受校验的 prepared tree，再为 native GIC 新建独立构建目录：

```sh
python3 scripts/run_route_a_kernel_build.py stage \
  --unixnu-repository /absolute/path/to/pinned-unixnu \
  --prepared-kernel /absolute/path/to/verified-kernel-prepared \
  --work-dir /absolute/path/to/new-native-gic-build \
  --native-gicv3

python3 scripts/run_route_a_kernel_build.py run \
  --work-dir /absolute/path/to/new-native-gic-build \
  --toolchain-work /absolute/path/to/verified-toolchain \
  --jobs 2
```

这些命令是后续完整构建入口，本次源码集成验证没有执行它们。功能只在 `stage` 选择；`run` 重新核验 staged source、补丁 manifest 和 `source_environment`，再读取同一布尔选项。不能在 `run` 时单独切换模式。

固定上游 `scripts/build-xnu-4k-baseline.sh` 通过 `XNU_EXTRA_CFLAGS` 接收额外选项，最后传入 `MACHINE_CONFIGS=BCM2837` 的 `CFLAGS_EXTRA`。此环境变量会替换其默认值，因此 wrapper 显式保留全部固定 warning defaults，再追加 `-DXNU_NATIVE_GICV3=1`。继承自外部 shell 的 `XNU_*`、`CFLAGS`、`MAKEFLAGS` 等仍被过滤。未选择 native GIC 时保持原编译环境与原 build-fix 选择。

## 运行模式与 ArmCpu 的 GIC 所有权

| 模式 | ADT | GIC 初始化 | 启动参数 |
| --- | --- | --- | --- |
| 默认 legacy | `/arm-io/intc` | 保留原有 ArmCpu 路径 | 原字符串保持不变 |
| 显式 native GIC | `/arm-io/gic`，`interrupt-controller = "master"` | native XNU 的 Group 0 / FIQ virtual timer，PPI 27 | 自动补入 `armcpu-skip-gic=1` |

两种 ADT 使用相同真实 GICD/GICR 地址、512 MiB RAM 和 8 modeled / 1 boot CPU；默认 ADT 与上述固定主线逐字节一致。native 模式只支持 `--machine tb371fc`，保留 `-M tb371fc,kernel-load-base=0x80000000 -smp 8`。

**`armcpu-skip-gic=1` 是 GIC 初始化所有权的必要协同，不跳过 CPU 注册。** 保留的 ArmCpu provider 使用 legacy `/arm-io/intc`，其 GIC 初始化会把 PPI 27 配成 Group 1 / IRQ；native XNU 使用 `/gic` 的 Group 0 / FIQ。只改 ADT 名称而不指定该参数，会使旧 ArmCpu 启动失败，CPU 最大数量发布无法完成，进而阻塞 BSD 前的等待。supported 参数让 ArmCpu 继续完成 CPU 发布，同时跳过其 GIC 初始化；没有修改固定上游 ArmCpu 源码或伪造 CPU 状态。

`probe_route_a_qemu_entry.py` 和 `probe_route_a_corecrypto.py` 都接受 `--native-gicv3`，共享 `route_a_qemu_platform.boot_command_line()`。已有且唯一的 `armcpu-skip-gic=1` 被保留；值为 `0`、裸参数、带前缀的歧义写法或重复参数均被拒绝。实际生效的 command line 写入运行报告。

```sh
python3 scripts/probe_route_a_qemu_entry.py \
  --kernel /absolute/path/to/kernel.macho \
  --loaded-image /absolute/path/to/kernel.load.bin \
  --loader-report /absolute/path/to/loader-report.json \
  --seed-file /absolute/path/to/random-seed.bin \
  --output /absolute/path/to/new-native-gic-probe \
  --machine tb371fc --native-gicv3 --clock-mode instruction-1ns \
  --command-line '-v serial=3 debug=0x14e' \
  --qemu /absolute/path/to/qemu-system-aarch64 --timeout 55
```

该示例要求输入已由对应生产 loader 验证。公开 fileset adapter 也接受 `--machine tb371fc --native-gicv3`，同时透传共享平台选择、有效 command line 和 RAMDisk／TrustCache 的 ADT memory-map；完整命令见[用户态与 fileset 入口](ROUTE_A_QEMU_USERSPACE.md#public-fileset-entry-on-tb371fc)。内核本身仍须包含已验证的 GIC／PAN 构建选择，运行开关不替代编译或 provider 验证。

## 验证与实际运行边界

[本次源码与主机验证记录](evidence/route-a-native-gicv3-source-20261129.json)包含真实 prepared 文件身份、71 份补丁摘要核验、双顺序 PACGA 组合、默认／native 两种 `apply_build_fixes` 实际执行、固定 warning defaults 核对和 **118 项主机测试通过**：原 kernel-build 9 项、原 TB371FC 13 项、原 entry 72 项、原 CoreCrypto probe 9 项，以及新增 native GIC 15 项。这些检查没有执行 XNU 编译、链接或 QEMU。
另在完整发布 worktree 中运行原有 build-fix 合同测试，7 项全部通过；本次相关单元测试合计 **125 项**。仓库内容检查验证 236 个源码／许可证文件一致，设备目录检查的 13 个结构化区域通过。运行摘录同时保存这批追加检查的日志摘要。


独立的增量运行使用保留 PACGA 与已修复 VM finalization 的 native 输入，重新编译 `pe_fiq`、`pe_identify_machine`、`sleh` 三个 TU，再重新生成 mapping、完整 fileset、封印数据和生产 loader 输出。该输入不是新的公开 source flag pipeline 全量构建结果。

| 留存产物／运行记录 | SHA-256 |
| --- | --- |
| 增量 native `kernel.fileset-input.macho` | `af32def76a95800a81d37deb1c9d9d155bceb6d671162f0a0f5d659ea27e4414` |
| 新完整 `kernelcache.plain.macho` | `75a524a8f3ecfc2db84101cb40593b602b4dff416aceaf6f5e4317361fab8f8a` |
| 新 `kernel.load.bin` | `42a1195bb15c410791f576dfccc2d8d1680c3ea93fc7d3f74c8d912fa3c5467b` |
| `gic-boot001` 原始运行记录 | `ddbdd685a615dc95ecdb12d4cb597c030f7289d2918a9a05e4f3a1acc7a29084` |
| `gic-boot004` 原始运行记录 | `1a34a6139ac2549a36ce50d4dfcf584e81771669e7eb7ea1dd7afe2c8d130f24` |

`gic-boot004` 在真实 TB371FC 上观测到完整六个 timer 事件、3,544 页 VM finalization 核对，以及 `ml_wait_max_cpus` 等待、`ml_set_max_cpus(1)`、等待返回、`bsd_init`、`IOKitInitializeTime` 的实际顺序。该运行验证 supported 参数恢复了 CPU 发布，尚未证明 `IOKitInitializeTime` 返回、IORTC provider 存在、Darwin 用户态或完整系统启动。

## 后续被动运行：时钟约束与 BSD 新停点

[真实运行摘录](evidence/route-a-native-gicv3-runtime-20261129.json)保存原始报告摘要、完整 timer 事件位置、CPU 发布顺序、修正后的 CPU 字段读取和被动停止现场。旧 boot004 observer 的 `machine_info_max_cpus` 字段误读了 `+16`，不能作为 CPU 数量证据；该摘录明确排除它。boot005/006 在最终 KC 的 `ldr w0, [x8, #8]` 指令核对后，从正确 `+8` 地址读取数量。

`gic-boot005` 使用 `host-virtual`，不安装 FIQ、timer、VM 或 BSD 热路径断点。仍在首次 timer handler 的耗时检查内自然 panic，参数为 `3539 us >= 625 us`。只保留原 panic 断点，未发送 Ctrl-C，因此不能将该检查失败仅归因于热断点。现有现场未分解宿主调度与 TCG 执行开销的贡献。

`gic-boot006` 使用已验证通路的 `instruction-1ns`，没有增加内核 timeout/guard 参数。为覆盖实际 30 秒 guest 等待，仅在私有观察器中将单次运行上限扩展至 300 秒；实际预算为 240 秒自然运行、260 秒 QEMU deadline。此调整没有进入公开 probe 的 60 秒上限。QEMU 在 145.758745 秒后捕获真实 panic 并回收，未耗尽预算，也未发送 Ctrl-C。

日志显示 `30.255414` 秒进入日历时钟初始化，随后 `30.257510` 秒加载 APFS 模块，并完成 mbuf、AIO 初始化；这些后续 BSD 日志证明已越过 IORTC 的等待阶段。停止时 CPU 发布状态与正确的最大 CPU 数量均为 1。新的失败是 `pthread kernel extension not loaded (function table is NULL)`，源码行 `pthread_shims.c:319`。这是后续 pthread provider 启动/注册问题的排查入口，尚未证明 APFS 根挂载、EL0 或 launchd 运行。
