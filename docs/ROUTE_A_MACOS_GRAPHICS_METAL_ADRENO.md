# Route A macOS 27.3 图形：Adreno 650 上的 Metal 驱动设计

日期：2026-12-09，2026-12-10 修订为直路（见[改走直路](#改走直路2026-12-10-决定)）。状态：设计与里程碑计划，尚未有图形代码运行在 macOS 27.3 上。

目标：在 macOS 27.3（`26C5035r`）里让 WindowServer 合成桌面，先在 QEMU `tb371fc` 机型上，最终在实机 TB371FC 的 Adreno 650 上。Metal 走直路：AIR → NIR → IR3 → PM4，直接交给 Adreno 内核驱动，不经过 metal2vulkan、Vulkan 和 Turnip。2026-12-09 的版本走 metal2vulkan（AIR→SPIR-V）再到 Mesa Turnip，下文保留其记录。

## 证据标记

- **[公开]**：引用的公开来源可查。
- **[第三方自述]**：reims-vgpu 仓库文档自称测得或读到，本项目未复现。
- **[本仓库]**：在本仓库或 qemu-tb371fc 源码中读到，本次未运行。
- **[推断]**：设计推断，需里程碑验证。

## 现状

- Stage 6C/6D 已在 QEMU 中加载 `IOGraphicsFamily`、`IOMobileGraphicsFamily`、`IOSurface`，翻译并运行 `IOMobileFramebuffer.framework`。显示只有 XNU 的 `PE_Video` 线性帧缓冲（`2944x1840x32`，`vc-text=1` 控制台），没有 WindowServer [本仓库]。
- `drivers/AdrenoMetal/` 是 UniXNU-sheng 在 iPadOS 17 / Adreno 740 上做成的 Metal 插件：`NativeAdrenoMetalPlugin.mm` 走 iOS 发现路径（`IOAcceleratorES` → `MetalPluginName` → 主类 `initWithAcceleratorPort:`，子类化 `_MTLDevice`），`NativeBridgeMetalFrontend.mm` 和 `bridge/` 把 Metal 对象接到 metal2vulkan，`NativeTurnipSmoke.h` 在进程内加载 Turnip（`libvulkan_freedreno.dylib`，带 Darwin 内核后端 `tu_knl_darwin.cc`）[本仓库]。
- **Turnip 本体和 Mesa 不在本仓库**（`docs/UPSTREAM.md`：“本仓库不包含完整 Mesa”），插件只调用它。Darwin 内核后端的源码需要另行固定来源后才能为 macOS 27 重建 [本仓库]。
- `package/Tb371fcGpu/GpuProbe.cpp` 有 A650 上电阶段 1–11（电源/时钟、GMU 冷启动、SQE、ring、zap shader、IRQ、用户客户端自检）。实机状态本次未核实 [本仓库]。
- qemu-tb371fc 已有 A650 模型（SQE/AFUC、IR3 解释器、软件光栅）和 SM8250 PCIe 主机 [本仓库]。2026-12-10 细读：
  - `/machine/adreno-a650` 总是创建，映射在板上的地址，中断接 GIC 输入 300；GMU 接 304、305。
  - SQE 执行客户机自己加载的固件，环和内存事务都经 GPU SMMU；GMU 模型执行真实的 `a650_gmu.bin`（Cortex-M3）。
  - 3D 管线按切片默认关闭（`adreno-3d-g1` 到 `g5`）：IR3 的 SFU、纹理、深度模板、混合、`TILE6_3` 和 UBWC v3、`KILL`、mipmap、bindless。
  - 可选的 `qcom-adreno-vulkan` 只把客户机 IR3 的整数 ALU 前缀交给宿主 Vulkan 设备执行，内存和控制指令仍按 IR3/SMMU 语义模拟。它执行的仍是客户机的 IR3，不是转发 Metal [本仓库]。
- UniXNU/NativeMetal（`e6fc480`）是 sheng（Adreno 740，macOS 27.3 `26C5035r`）上的直路 Metal 驱动：AIR→NIR→IR3 前端、平台无关的规划器、A740 的 PM4 发射器、XNU 后端（`NativeAdrenoABI` v2）和 macOS 的 Metal 捆绑包。许可证是 MIT（Cargo 工作区声明和逐文件 SPDX 头），仓库没有单独的 LICENSE 文本。它在 sheng 上跑起 WindowServer 是第三方的说法 [公开，第三方自述]。
- 本仓库的 `drivers/Adreno650` 内核驱动导出的也是 `NativeAdrenoAbiVersion = 2` [本仓库]。两边是否逐项相同还没比对。

## macOS 与 iOS 的发现路径差异

- macOS 的 GPU 服务是 `IOAccelerator`，属性 `MetalPluginName` / `MetalPluginClassName` 指向 Metal 捆绑包和设备类；缺失时 Metal 记录 `Zero Metal services found` [公开]。
- `IOGPU.framework` 的 `+[IOGPUMetalDevice registerAcceleratorService:]` 在 `IOAccelerator` 发布时加载捆绑包；设备类应子类化 `IOGPUMetalDevice`，它提供限值表，限值为零时 CoreImage 拒绝该设备 [第三方自述]。
- WindowServer 打开 IOGPU 用户客户端类型 5 [第三方自述]。
- arm64 WindowServer 不驱动 `IOFramebuffer`，而是 `IOMobileFramebuffer`；Apple 虚拟显示 `AppleParavirtDisplay` 是 `IOMobileFramebufferLegacy` 子类，27.0.1 上 vtable 484 槽 [第三方自述]。
- 有加速器但捆绑包加载失败时，WindowServer 在 CoreDisplay 中中止并循环重启；无加速器时 x86-64 26.x 的 WindowServer 启用内置“Software compositor” [第三方自述]。
- **arm64 27.3 不会这样回退（2026-12-09 静态读码）。** arm64e SkyLight 里有一个只运行一次的函数（`0x1828dfd58`，由 `dispatch_once` 块 `0x1e224a6b0` 调用）：
  - 它向 Metal.framework 取设备列表并注册观察者。列表为空时记录 “Metal device initially absent.”，再等 30 秒。
  - 仍无设备时记录 “No suitable Metal devices present after 30 seconds.”，然后调用 `abort()`。
  - 有设备时它把设备标志 `0x1eb1b7638` 置 1，这是该标志唯一的写入点。
  - 启动时的软件合成标志 `0x1eb1b6fb0` 只在设备标志为 0 时置 1，所以这条路径走不到。
  
  “Software compositor activated.” 的函数另有一个调用点，在类型 `0x800000fe` 的通知处理中，含义未定，可能是运行中失去设备后的切换。证据与复现脚本见 [SkyLight Metal 门](evidence/route-a-macos27-skylight-metal-gate-20261209.json) 和 `scripts/probe_route_a_skylight_metal_gate.py`。这是读码结论，进程没有运行。

## 改走直路（2026-12-10 决定）

用户决定：Metal 不绕路，不经过 metal2vulkan 和 Turnip；QEMU 里要模拟高通 GPU 本身的行为，再接上我们的驱动，而不是把命令转发给宿主 Vulkan。不还原板上 GPU 的行为，模拟就验证不了驱动。

1. **生产路径：AIR → NIR → IR3 → PM4 → Adreno 内核驱动。**
   - 为什么：metal2vulkan 加 Turnip 中间多两层，每层都有自己的状态和缓存，性能分析和定位问题都要多穿两层；它只是复用 sheng 旧路径的折中。直路少两层运行时，也更符合上文的性能原则。
   - 复用 NativeMetal：AIR→NIR→IR3 前端与芯片基本无关，Mesa 的 ir3 本来支持 A650；规划器和 FFI 是平台无关的 Rust；XNU 后端和我们的 `drivers/Adreno650` 是同一代 ABI。复用时保留文件的 SPDX 头，记下固定 commit 和摘要。
   - 必须重写：PM4 发射器。A650 是 a6xx 第三代，A740 是 a7xx，寄存器、包、GMEM 和 UBWC 都不同，不是换数值。新的发射器用 Rust 写，寄存器取自 Mesa 的 a6xx XML（固定版本）。
     - 第一步已在 [`drivers/a650-pm4`](../drivers/a650-pm4)（`no_std` Rust，不分配，写入调用方给的缓冲区，包放不下时原样拒绝）。
       - 包头编码与 Mesa 自己的 `pm4_pkt4_hdr`/`pm4_pkt7_hdr` 输出的 60 组向量逐字相同。
       - 有 `CP_MEM_WRITE` 和 a6xx 的时间戳（`CP_EVENT_WRITE` + `CACHE_FLUSH_TS`，a7xx 才用 `CP_EVENT_WRITE7`），形式与 Mesa Turnip 的 a6xx 分支相同。
       - 操作码、事件和寄存器偏移由 [`gen_a650_pm4_tables.py`](../scripts/gen_a650_pm4_tables.py) 从 Mesa 26.3.1 的 XML 生成，只取对 A6XX 有效的值，`--check` 可对照 Mesa 源码复核。
       - 还没在 QEMU 的 A650 模型上执行：那需要客户机加载的 SQE 固件，下一步接上。
   - 规划器的 tile 和 GMEM 假设换成 A650 的参数，以 Mesa 设备表为准：3 个 CCU，tile 对齐 96×16，最大 1024×1024，32 个 VSC pipe，计算共享内存 32 KiB。
2. **QEMU 参考：tb371fc 机型上已有的原生 A650 模型，不再是 reims-vgpu。**
   - reims-vgpu 把客户机的 Metal 转给宿主 Vulkan，验证不了我们的内核驱动和 PM4。已经合并的移植和 PCIe/MSI 通道保留，只当可选的逐帧参照，不再是里程碑。
   - 驱动在 QEMU 里跑的是和平板一样的路径：GMU 固件、SQE 固件、SMMU、环、PM4、IR3。模型缺的切片按驱动实际发出的命令补。
3. **中断走 native 的 Group 0 FIQ 路径。** macOS 的 native GICv3 通道上 ArmCpu 不初始化 GIC（`armcpu-skip-gic=1`），所以 GPU 的 SPI 和 PCIe 通道上的 MSI 一样，要走 #130 给 `sleh_fiq` 加的分支（见 [`ROUTE_A_MACOS_KERNEL.md`](ROUTE_A_MACOS_KERNEL.md#谁送达中断native-gicv3-的-group-0--fiq)）。那个控制器现在只管非 master GIC 节点，主 GIC 上的 SPI 要扩到同一机制。
4. **系统着色器的预编译改走直路。** 下面 metal2vulkan 的 AOT 探针结果保留作记录，原则 2 的做法改为在镜像构建时直接产出 IR3。

### 第一次实测：系统 metallib 直接编到 A650 的 IR3（2026-12-10）

[`scripts/probe_route_a_air_direct.py`](../scripts/probe_route_a_air_direct.py) 用 NativeMetal 的前端（`e6fc480`，加 [`nativemetal-a650.patch`](../scripts/route_a_air_direct_probe/nativemetal-a650.patch)）链接本机 Mesa 26.3.1 的编译器库。每个入口函数在单独的子进程里编译：Mesa 的 ir3 遇到某些计算着色器会直接 `exit(1)`，不能让一个函数结束整次运行。[记录](evidence/route-a-macos27-metallib-air-direct-20261210.json)只留计数、拒绝原因、函数名和文件摘要。输入是 metal2vulkan 探针用过的那批 metallib：原记录列了 22 项，其中 2 项重复，不同的库共 20 个。

- 补丁只有两处：加 A650 目标（芯片号 `0x06050002`，要求 Mesa 判为第 6 代）；Mesa 26.3 把 `store_global_ir3` 改名为 `store_global_offset`，跟着改。NativeMetal 固定的 Mesa 是 `85fda3b3`，这里用的是本机已有的 26.3.1。
- **A650：427 个入口，290 个编到 IR3**（共 573 KiB）：SkyLight 33/33、CoreDisplay 4/4、CoreImage `default.metallib` 60/60、QuartzCore 193/240。同样的输入换 A740 编，每一项计数都相同。
- 拒绝的都给出原因：
  - QuartzCore 44 个用 Apple TBDR 的 imageblock，A650 没有 tile 内存。
  - QuartzCore 2 个要求编号 69 的函数常量，探针只补 64 个零常量。
  - `ci_ubershader` 90 个需要运行时绑定 visible function table，CoreImage 在运行时链接，离线编不了属正常。
  - 3 个 `*_bin` 归档不是 AIR 的 MTLB；其余 CoreImage 库只有可见函数，没有入口。
- **1 个函数让 Mesa 退出：** QuartzCore 的 `compute_apl_fast`，A650 和 A740 都是。Mesa 26.3.1 的 `ir3_get_reg_independent_max_waves` 判断这个带 barrier 的计算着色器凑不够同时驻留的 wave，然后 `exit(1)`。NativeMetal 自述在它固定的 Mesa 上 QuartzCore 194/194 通过。对照两版源码（固定的 `85fda3b3` 是 26.2.0-devel，比 26.3.1 旧）：
  - 旧版按 `local_size` 的乘积算每个工作组的 wave 数。Metal 的计算函数线程组大小到 dispatch 才定（`local_size_variable`），这个乘积为 0，所以检查等于没做。
  - 26.3.1 的 `ir3_get_waves_per_wg` 对可变大小的计算着色器按最坏情况算（`max_variable_workgroup_size`）。这个函数带 barrier，分支栈又限制了 wave 数，最坏情况下一个工作组的 wave 不能全部同时驻留，于是退出。
  - 所以这不是新版的退步，而是旧版没检查：线程组开到最大时，这个内核在硬件上会因 barrier 等不到其余 wave 而挂住。
  - 处理：这类计算管线按能保证全部驻留的线程数编译（前端请求里有 `local_size_override`），并如实报告管线的 `maxTotalThreadsPerThreadgroup`。Metal 要求应用按这个值 dispatch。离线探针要在子进程里先试出这个上限，再记录。
- **`inplace_copy_lpf/lph` 编过了。** metal2vulkan 路径因为 raster order group 拒绝它们；直路前端读到 `air.raster_order_group` 但不生成排序保证，A650 也没有 pixel interlock。驱动仍须回答 `areRasterOrderGroupsSupported = NO`；如果 QuartzCore 照样使用这两个函数，结果是否正确要等运行时核对。
- 编译耗时（构建机，每个通过的函数，含子进程开销）：中位数 6.2 ms，最长 130 ms，290 个合计 3.6 秒。metal2vulkan 那次只统计了 AIR→SPIR-V 一步（合计 18 秒，范围也不同），两者不能直接相比，只说明直路的编译开销在同一量级以下。

## 设计决定

下面是 2026-12-09 的决定。1、2、5 已被上一节取代，保留原文作记录；3、4 仍然有效。

1. **生产路径用方案 B：进程内 metal2vulkan → Turnip → 原生 Adreno 内核驱动。** 这是 sheng 已在 A740 上证明可行的结构，实机唯一可行（平板上没有“宿主”可以转发）。插件从 iOS 发现路径移植到 macOS 发现路径。
   - 为什么进程内：sheng 的先例就是进程内，少一次拷贝；拆成守护进程能隔离崩溃，但多拷贝，且没有先例。等出现需要隔离的证据再改。
2. **QEMU 上先用 reims-vgpu 作快速参考通道。** steelbrain/reims-vgpu 是开源（GPL-2.0+ 或 LGPL-3.0+）的 arm64 macOS 14–27 Metal 驱动：自有 kext（含 `IOMobileFramebufferLegacy` 显示和 `IOAccelerator`）、Metal 捆绑包，PCI 设备 `1234:5247` 把 Metal 调用交给宿主 metal2vulkan 和任意 Vulkan 驱动 [公开，第三方自述]。
   - 为什么：它给出 QEMU 里能工作的加速桌面和一份 WindowServer 所需 SPI 的详细记录（`docs/graphics-kext/design.md`），也给生产驱动一个逐帧对比的参考。
   - 许可证：作为独立许可的组件引入，不并入 MIT 部分。
   - 引入时固定到具体提交并重新核实其声明；它的说法是 2026-11/12 的自述，有一处第三方页面与其 README 矛盾。
3. **不做 Apple ParavirtualizedGraphics。** 宿主端是闭源 macOS 框架，协议无公开文档，Linux 宿主无法运行；reims 已删除其 Apple 通道 [公开，第三方自述]。
4. **不移植 OCLP 非 Metal 补丁。** 它们是 Mojave 时代 x86-64 的 SkyLight/CoreDisplay/OpenGL 替换件，没有 arm64 版本 [公开]。
5. **着色器只走 AIR→SPIR-V（metal2vulkan）→ `spirv_to_nir` → ir3。** 没有已知的 AIR→NIR 前端，自写也没有优势。冷启动编译开销大（sheng 在 A740 上每次启动约 40–43 秒），沿用其管线缓存导出 [本仓库，公开]。

## 性能原则：Rust 与零运行时开销

2026-12-09 用户要求：尽量用 Rust 和无开销的方法，因为平板性能确实不好。M2、M3 这条实机路径按下面的规则设计和验收。M1 的 reims 通道只在 QEMU 里帮助开发，不上平板。

1. **新代码用 Rust，必要的外壳保持最薄。**
   - Metal 是 Objective-C 接口，所以设备类和对象只做转发，逻辑放在 Rust 的 C ABI 后面。现有的 `bridge/NativeMetalBridge.rs` 和 `NativeMetalObjects.rs` 已经这样做；`NativeBridgeMetalFrontend.mm`（约 3,000 行）要往这个方向收缩。
   - IOKit 内核类必须是 C++。它们只做注册和回调，状态机、命令编码、内存记账放在 `no_std` Rust 核心里。
   - Turnip 是 Mesa 的 C 代码，按上游使用，不重写。（2026-12-10 起直路不再用 Turnip，只把 Mesa 的 NIR 和 ir3 编译器库按上游使用。）
2. **预先翻译，不在运行时编译。**
   - 系统自带的着色器库（WindowServer、QuartzCore、CoreImage 等的 metallib）在镜像构建时就走完 AIR → SPIR-V → ir3，生成管线缓存和一份可校验的清单，和 Sosetta 的 AOT 代码翻译同一思路。
   - 运行时只在缓存缺失时才编译，并记录缺失。sheng 在 A740 上冷启动要编译 40–43 秒，AOT 要消除的就是这部分。
3. **进程内，不走 IPC。** metal2vulkan 和 Turnip 在调用进程内运行，不设转发守护进程。只有出现需要隔离的证据时才重新评估。
4. **零拷贝。**
   - SM8250 是统一内存：IOSurface 后备页直接导入为 GPU 内存（自测里的 import 路径已经验证了无拷贝导入）。
   - 显示走 DPU 图层翻页扫描输出 IOSurface，不做 CPU 拷贝。M0 的 CPU 拷贝只用于 QEMU 上的早期显示。
5. **热路径不分配、不加锁。** 每次绘制的状态转换使用预先构建、按描述符哈希缓存的管线对象。命令编码写入预先分配的环。
6. **用数字验收。** 每个里程碑在实机上记录合成帧时间、冷启动与热启动的着色器缓存命中率、WindowServer 常驻内存和 GPU 功耗。原则 2–5 以这些数字为准，不以“看起来流畅”为准。

## 系统着色器的预翻译探针：2026-12-09

这一节是 metal2vulkan 路径的记录。直路的对应结果见[第一次实测](#第一次实测系统-metallib-直接编到-a650-的-ir32026-12-10)。

原则 2 的第一步：WindowServer 依赖的系统着色器能否在镜像构建时翻译给 A650。[探针](../scripts/route_a_metallib_aot_probe)是 Rust，链接 metal2vulkan（`110f60b4`），读 Mesa Turnip 在 drm-shim 下以 `FD_GPU_ID=650` 导出的设备描述，不需要真 GPU。[记录](evidence/route-a-macos27-metallib-aot-probe-20261209.json)只保留计数、函数名和文件哈希。

| 库 | 管线函数 | 通过 | 拒绝 |
| --- | ---: | ---: | ---: |
| SkyLight `SkyLightShaders.air64.metallib` | 33 | 33 | 0 |
| CoreDisplay `default.metallib` | 4 | 4 | 0 |
| QuartzCore `default.metallib`（每份） | 240 | 225 | 15 |
| CoreImage `ci_ubershader`、`default` | 150 | 150 | 0 |

- 拒绝只有两类，都在 QuartzCore：
  - 13 个 tile 函数（`tile_downsample_*`、`tile_simd_blur_*`、`tile_average_luma*`）通过描述符绑定资源，metal2vulkan 的 tile 管线还没有实现（`IdentityDomains`）。
  - `inplace_copy_lpf`/`lph` 用 raster order groups，需要 fragment shader pixel interlock，Turnip 在 A650 上不提供。
- 三个 `*_bin.metallib` 是 fat Mach-O 二进制归档，每个切片都是 Apple GPU 机器码（CPU 类型 `0x1000013`），不含 AIR。非 Apple 设备跳过它们，从 AIR 库编译。
- CoreImage 的 3,682 个 visible/extern/exported 函数不是独立管线，CoreImage 在运行时把它们链接进内核。这条路径不能在构建时穷举，需要运行时的缓存缺失记录（原则 2）。
- 函数常量用默认值。运行时实际用到的常量组合要等 M1 的运行回执记录后再预编译。
- 构建机上每个函数的 AIR→SPIR-V 中位数 3 ms，最长 312 ms，全部合计 18 秒，不含 Turnip 的 NIR→ir3。

决定：

1. **能力如实回答。** `areRasterOrderGroupsSupported` 回答 NO，与 reims 在无 pixel interlock 的设备上的回答相同。`supportsTileShaders` 先回答 NO：Turnip 不暴露 tile 内存，模拟 tile 函数要额外的整面计算，不符合原则 4、5。M1 的运行回执若显示 QuartzCore 在 arm64 上没有非 tile 路径，再给 metal2vulkan 的 tile 管线补上描述符绑定。
2. **下一步把 SPIR-V 编到 ir3。** 见下一节。

### 第二步：经运行时和 Turnip 建管线

同一个探针加 `--vulkan CACHE_DIR` 后，把翻译器接受的描述符交给 metal2vulkan-runtime，在 drm-shim 下的 Turnip A650 上建管线状态和主管线，和驱动运行时的做法一致。2026-12-10 用修正后的探针、原始 22 个 metallib，在一个新目录上先冷跑再热跑，并关闭 Mesa 自己的磁盘缓存：[本轮记录](evidence/route-a-macos27-metallib-aot-vulkan-20261210.json)。运行时一次只建一个函数，每行记下该函数引起的 lowering 次数，汇总器核对各行之和等于运行时总数。12-09 的[历史记录](evidence/route-a-macos27-metallib-aot-vulkan-20261209.json)计时已被审阅判定失效，保留原样。

- **A650 低于运行时的门槛。** 未改的运行时拒绝 Turnip A650，缺两项，在 Mesa 26.3 里都只对 a7xx 打开（sheng 的 A740 正是 a7xx）：
  - `storageBuffer8BitAccess`：翻译器在设备没有这项时已经改用整字读写，上面 637 个管线正是这样译出的。[补丁](../patches/route-a-metal2vulkan-runtime-a650-floor.patch)只去掉门槛里这一项。
  - `VK_EXT_calibrated_timestamps`：Turnip 只在常开计数器跨 GPU 断电不归零时提供。我们自己的内核后端负责让计数器单调（断电前记下偏移量），Darwin 后端随之报告 `has_persistent_counter`。本次用 `FD_DEV_FEATURES=has_persistent_counter=1` 代替。
- **建成与拒绝。** 翻译器接受的 637 个管线，运行时经 Turnip 全部建成。运行时拒绝了 4 个片元函数：QuartzCore 库两份副本里的 `inplace_copy_lpf/lph`，要 RasterOrderGroups，a6xx 上的 Turnip 没有 `fragmentShaderPixelInterlock`。另有 26 个 tile 内核被探针跳过：运行时没有 tile 管线状态的构造函数。
- **冷与热。** 驱动建管线 3,746 ms 降到 19 ms；运行时新做的 lowering 从 1,220 次降到 208 次，从目录读入的从 5,487 次升到 6,499 次。目录内 lowering 22.7 MB，管线缓存 3.7 MB。
- **热跑的 208 次 lowering 全落在没建成管线的函数上。** 4 个被拒的片元函数各 39 次：每个试 39 个描述符，前 38 个被拒后才报告最后一个。26 个 tile 内核各 2 次：计算构造函数先 lowering，再因要 tile 附件拒绝。637 个建成的管线热跑时 lowering 为 0。被拒的描述符不留 lowering，所以每次请求都重新 lowering。探针每次运行都会再请求，应用见到拒绝后不会反复请求。
- **637 个管线状态只建了 326 个 `VkPipeline`。** 一部分是重复库共用内容；另一部分是内核，线程组大小要到 dispatch 才知道，运行时在第一次 dispatch 时才建。

由此修订原则 2 的做法：

1. **降低结果在镜像构建时生成。** 它按设备描述指纹和翻译器版本存放，与驱动二进制无关。构建机上用与平板同版本、同特性的 Turnip（drm-shim）生成，随镜像发布。前提是 Darwin 版 Turnip 的设备描述指纹与 drm-shim 下的相同，M2 第一次运行时核对。
2. **`VkPipelineCache` 在首次开机时生成。** 它按驱动的 32 字节缓存头存放，构建机上的 x86 Turnip 生成不了平板的那份。首次开机、WindowServer 启动前，用同一探针的 Darwin 版跑一次，写入数据卷。之后每次启动只付热路径的开销。
3. **在第一次 dispatch 才建的内核要靠记录来预热。** M1 的运行回执记录每个内核实际用到的线程组大小，首次开机时一并预建。
4. 门槛的两项进入 M2：运行时补丁随 metal2vulkan 固定；计数器偏移在 `Tb371fcGpu`/NativeAdreno 内核服务里实现。

## 里程碑

### M0：QEMU 中的显示与 WindowServer 前提

原计划是不注册加速器，验证 arm64 WindowServer 能否软件合成。2026-12-09 的静态读码已经回答：不能。没有 Metal 设备时，SkyLight 等 30 秒后 `abort()`（见上文）。因此 M0 只保留与加速无关的部分，任何桌面都需要 M1 或 M2 提供的 Metal 设备。

- 写 `Tb371fcMobileFramebuffer`（`IOMobileFramebufferLegacy` 子类），参照 reims 记录的 AppleParavirtDisplay 行为：单一模式（先用小分辨率，再到 `2944x1840`），swap 层 0 由 CPU 拷贝到现有 `PE_Video` 帧缓冲，启动时 `hotPlug_notify`，光标在层 1。
- 翻译并加入 WindowServer、SkyLight、CoreDisplay、QuartzCore、CoreGraphics、Metal、IOGPU、CoreImage、loginwindow。
- 先在无加速器时运行一次，留下运行回执，核对读码结论：日志应出现 “Metal device initially absent.”，约 30 秒后 abort。
- 通过：WindowServer 找到 IOMobileFramebuffer 并走到 Metal 设备等待，不在更早的显示路径上失败。

### M1：QEMU 中的加速桌面（2026-12-10 起：原生 A650 模型上的直路驱动）

- 目标改为：我们自己的内核驱动和直路 Metal 驱动，在 tb371fc 机型的原生 A650 模型上让 WindowServer 合成。
- 依次要做的：
  1. ADT 给出 GPU、GMU、SMMU 节点，`drivers/Adreno650` 在 QEMU 里走完 GMU 冷启动、SQE、环、IRQ（经 native FIQ 路径）。
  2. A650 的 PM4 发射器（Rust）和规划器参数，先用 QEMU 模型和 Mesa 的 `cffdump` 逐包核对。
  3. NativeMetal 的 Metal 捆绑包按 Route A 的普通指针 ABI 重建，接上 A650 后端。
  4. 系统 metallib 在镜像构建时直接编成 IR3。
- 通过：Metal 列出这个设备，WindowServer 在其上合成，帧经 QEMU 模型真实执行后出现在显示上。
- **CACHE_FLUSH_TS 前的节流循环：指令序列已从固件读出，模型按假设定了策略，实机取值用来核对（2026-12-10 提出，2026-12-11 修订）。** 我们的驱动在 A6XX 上每个围栏都是 CACHE_FLUSH_TS。QEMU 的 A650 模型原先用真 SQE 跑到这个事件前的循环就停了（qemu-tb371fc #144 的 `test_adreno_a650_native_ring_fence.py`）：
  - 循环读 SQE 控制寄存器 0x03b 和 `CP_SQE_STAT` 第 0x2a 项，`((stat >> 12) & 0xf) + ctrl[0x3b]` 不小于 4 就重复，否则写控制寄存器 0x033 后退出。
  - 0x033/0x03b 正好排在 Mesa 记录的挂起计数器 0x030–0x032 / 0x038–0x03a 之后，看起来是第四对“增量/计数”。但谁让它减少不知道。2026-10-24 平板上模式 9–12 的围栏连续完成（含 Metal 的帧）。这是当时的推断依据：循环在实机上没有卡住。它不能单独证明是哪个计数器回落、怎样回落。
  - 当时（2026-12-10）的做法是模型不编这些值，遇到就停：编出来的值直接决定 GPU 能不能发出围栏。现在的模型策略见下一条，它是策略，不是这些值的来源。
  - **2026-12-11：固件的指令序列给出了可用的协议假设，模型据此定了策略**（qemu-tb371fc #169，`tb371fc/docs/a650-sqe-event-ts-throttle.md`；公开 `a650_sqe.fw` 0x016dd112，SHA-256 `c863ceac…`）。三层分开记：
    - **观察到的指令序列：** 在以 `$00` 为基址的控制寄存器访问里，只有一处写 0x033（PC 0x16e）、一处读 0x03b（PC 0x161），都在这个例程里；例程只有一个直接调用者，调用者紧接着发出的 EVENT_CMD 是取立即数的 EVENT_CMD 写入中唯一带 TS_WRITE 的。经基址寄存器的控制访问（123 处）和取寄存器值的 EVENT_CMD 写入（PC 0x185、0x1ca2、0x1ca8）静态上定不了，检查脚本把它们列为未判定；例程返回指令的延迟槽（PC 0x170）给 EVENT_CMD 置第 4 位。所以 CACHE_FLUSH_TS 的 EVENT_CMD 是 0x1d，不是 0xd。
    - **它支持的假设：** 与 Mesa 已记录的第三对同构（写 0x032 后置 EVENT_CMD 第 3 位，事件发生时 0x03a 减一），0x033/0x03b 是限制时间戳写入的第四对计数，由第 4 位请求递减。
    - **模型的策略，不是测量：** 两个值复位为 0；`CP_SQE_STAT[0x2a]` 对 SQE 读作 0；带第 4 位的事件把时间戳写成功后才减一，写失败不减。序列本身不能证明 15:12 位是哪一个硬件队列的占用、硬件在哪一点递减、复位值是多少。SQE 拿到的是整个字，其余 28 位没有任何依据，公开固件只用 15:12 位。
    - qemu-tb371fc 固定提交 `16c03139da90adc6fd85069b22ca149084fd8dfe`（#169）带上了时间戳事件执行（沿用 qemu-tb371fc #143 的路径）。以下是该提交作者在云端容器里自报的一次运行，范围只到这个提交加公开固件；它不是其他组合分支的资格，也不是 macOS 启动的结果。用公开固件跑了三条路径：
      - 本仓库驱动自己的环字：环全部消费，向 IOVA 0x20004 写入围栏值 `1`，该页别处不变，只置 RBBM 第 20 位并拉起中断线。
      - 驱动的 `CP_ME_INIT` 加 Rust `a650-pm4` 生成的流：同样全部消费，向 IOVA 0x20004 写入围栏值 `2`，其余同上。
      - 围栏页不映射：没有围栏写入，计数不减，不发围栏完成中断（RBBM 第 20 位不置）。CP 停在这次写入上并记一次 DMA 错误；模型在 CP 错误时置 `CP_HW_ERROR`（第 9 位），所以中断线仍可能因错误被拉高，“没有围栏中断”不等于“中断线为低”。测试只断言了前者。
      - 这是模型加这份固件文件的结果，不是平板 GPU 的结果。
    - 平板自己的 SQE 镜像是另一个文件，这次没有拿到；`inspect_a650_sqe_event_ts.py` 按指令形状核对任意镜像，用于它之前要先跑一遍。它的结论同样只覆盖 `$00` 基址的控制访问和取立即数的 EVENT_CMD（含 `TS_WRITE`），其余形式报为未判定。
  - `GpuProbe.cpp` 加了默认关闭的 `tb371fc-gpu-sqe=1`（模式 9 及以上）。`NativeAdrenoRing` 的每个 `CP_RB_WPTR` 提交与探针共用同一把 `IOLock`；探针在锁内完成 CP 空闲检查（RPTR = WPTR，RBBM_STATUS 只剩第 0 位）、selector 写入和全部 data 读取，因此提交不能推进 SQE 共用的自动递增索引端口。读法与 Linux v6.12 的 `a6xx_get_indexed_registers` 相同：
    - 启动后、CP_ME_INIT 后、首个 CP_MEM_WRITE 后、secure/CP_NOP 后读第 0x2a 项、PC，以及采样前后 RPTR/WPTR/RBBM；模式 11 及以上每 2 s 再采一次，即使值未变化也记录。非稳定样本标为 `raced`，不作为有效时间序列点；忙时已识别的 0x03b 标为 `unsampled`，不误报为 `unmapped`。
    - 模式 9 在 CP_ME_INIT 后读全部 0x33 项（crashdec：第 0 项是 PC，1–0x20 是 GPR）；模式 10 及以上在 IRQ 初始化后再读一次。模式 9 不承诺第二次转储或 live 采样。
    - 模式 9 在 CP_ME_INIT 后读 `CP_SQE_UCODE_DBG` 第 1、2、3、5、6、7 段的前 0x80 项。只有当唯一一段的第 1、0x10、0x11 项分别匹配同一转储的 RPTR 和 IB1 基址时，才把它登记为控制寄存器镜像；后续样本在锁内读该段偏移 0x3b。否则时间序列明确写 `ctrl3b unmapped`，不把“六个前缀未匹配”写成已证明 A650 不可读。第 0、4 段是微码和跳转表，不读。
  - 为什么这样取：一次平板运行要拿到一组值，而不是一个空闲点，才能分清 0x03b 是常 0、随事件增减，还是尚未建立映射。
  - 还没做：平板运行本身。它现在用来核对上面的假设和策略：空闲时两个值是否为 0、围栏之间是否回落。这些采样都在启动、初始化或提交之后，此前的活动可能已经改过寄存器。所以空闲时若读到非零值，要核对采样前的状态变化和模型在相同阶段的预期，不能直接说复位值错了；空闲读到 0 也只是与策略不矛盾。无论空闲值是否为 0，复位值仍待独立验证。仍待独立验证的有：平板自己的 SQE 镜像里是否是同一序列、控制寄存器镜像的映射、15:12 位属于哪个队列、硬件实际在哪一点递减。

以下是 reims 参考通道的历史记录。reims 与宿主 Vulkan 等转发通道已停用，不再用于新实验，也不作可选对照（所有者的现行要求：QEMU 的硬件都模拟自身行为，见 qemu-tb371fc 的 `tb371fc/docs/cross-project-hardware-contract.md`）。这里保留的 PCIe/MSI 结果仍然有效（中断送达机制见上文第 3 条），其中关于 reims 的描述只说明当时的依据。

- **PCIe 主机与 MSI：用 Apple 自己的 VirtualMac 驱动，不写主机桥（2026-12-10 决定）。** reims 的 kext 只用 MSI/MSI-X，没有 INTx 路径（它在不给 MSI 的 13.6 上失败）。
  - SM8250 的 PCIe0 模型保持忠实，仍是没有端点的 RC0。
  - QEMU 的 GICv3 没有基于消息的 SPI（`GICD_TYPER.MBIS == 0`），tb371fc 也没有开 LPI，所以不能走 ITS。
  - QEMU `vmapple`（即 Virtualization.framework 的布局）用 GPEX ECAM 主机加一个 GICv2m 帧：设备写 `MSI_SETSPI_NS`，GIC 上对应的 SPI 就挂起。
  - macOS 27.3 的 VirtualMac2,1 kernelcache（`kernelcache.release.vma2`，同一 IPSW）已有整套驱动（[静态读码](evidence/route-a-macos27-vma2-pcie-msi-20261210.json)，`scripts/probe_route_a_vma2_pcie.py`）：
    - `AppleARMGICv3` 匹配名为 `ARM,gicv3` 的 `AppleARMIODevice`，并按提供者的 `InterruptControllerName` 注册为中断控制器。这个属性必须是 OSSymbol：Apple 的平台专家从 `interrupt-controller` 和 phandle 生成它，ADT 里直接写的同名数据过不了 `OSDynamicCast`（2026-12-10 启动时发现，见下文）。
    - `AppleVirtualPlatformPCIE` 匹配名为 `pcie,vmapple1` 的 `AppleARMIODevice`。它映射 ECAM，代码读取 ADT 属性 `device-interrupt-parent`、`msi-frame-index`、`ranges`。
    - `AppleVirtualPlatformPCIEMSIController` 按名字找父中断控制器，在一个由类型寄存器（即 v2m 的 `MSI_TYPER`）给出的 `[base, base + count)` 范围里分配向量。
  - 所以 M1 不写自己的主机桥：把 `AppleARMGIC`、`AppleVirtualPlatform`、`IOPCIFamily` 三个 kext 按 Route A 已有的去 PAC 流程加入 fileset，ADT 里照 vmapple 的样子声明 GIC、PCIe 和 v2m 节点。
  - 为什么：写主机桥要自己实现 IOPCIBridge、配置空间访问和 MSI 分配，而 Apple 的这一套正是为这种主机写的，reims 在 vmapple 上就靠它运行；本仓库 macOS 内核的中断入口本来也和 VMAPPLE 一样走 XNU 自带的 GICv3。
  - 反汇编定下的确切约定（同一证据的 `register_and_adt_contract`，每条都是固定指令序列，脚本找不到就失败）：
    - MSI 控制器映射**中断父节点** `reg` 的第 `msi-frame-index` 项，所以 v2m 帧是 GIC 节点 `reg` 里的一项，PCIe 节点用 `msi-frame-index` 指过去；没有这个属性就不建 MSI 控制器。
    - 它在帧 +8 读 `MSI_TYPER`，**断言第 31 位为 1**，再从 28:16 位取第一个向量、12:0 位取个数；每个向量的 MSI 地址都是帧地址 +0x40（`MSI_SETSPI_NS`）。QEMU 的 arm-gicv2m 从不置第 31 位，所以 qemu-tb371fc #141 给 arm-gicv2m 加了 `x-macos-compat` 并在这条通道上打开（Linux 只取低 10 位，不受影响）。Mohamed Mediouni 的 vmapple RFC 系列 v7 因同样原因加了同样的开关。
    - PCIe 节点要 `#address-cells` 3、`#size-cells` 2；`ranges` 按 28 字节一项读，每项只用 PCI 地址和长度，**从不读 CPU 地址**，所以窗口必须 1:1（#141 正是 1:1），也不能放 I/O 空间的项。
    - `device-interrupt-parent` 是 4 字节值，驱动用它等到中断父服务；ECAM 由 PCIe 节点自己的 `reg` 映射。
  - **谁发布这些 `AppleARMIODevice`：** 不需要 Apple 的平台专家。`AppleVirtualPlatformIO`（`AppleARMIO` 子类，`IONameMatch` 为 `arm-io,vmapple1`，提供者 `IOPlatformDevice`）的 `start` 只调用 `AppleARMIO::start` 再发布子节点。`AppleARMIO::start` 也只保存提供者并注册。静态读码没有找到 `AppleARMIO` 自身方法直接引用 `AppleARMPE`，但经导入桩的调用没有解析，运行时是否需要它要等启动时核对。我们的 `ArmDTPlatform`（固定提交 `417ff95`）先调用 XNU 的 `IODTPlatformExpert::configure`，由它为排除列表之外的每个顶层节点建 `IOPlatformDevice`；它自己的 `createDeviceNubs` 再为 `/arm-io` 的每个子节点建一个。所以顶层的 `/pv-io` 会有提供者。
  - **ADT：`route_a_macos_adt.py` 的 `paravirt_pcie`（`build-adt --paravirt-pcie`，默认关闭）。** 加一个独立的根子节点 `/pv-io`，不动 `/arm-io` 和 SM8250 的驱动（不开时 ADT 逐字节不变）：
    - `/pv-io`：`compatible` 为 `arm-io,vmapple1`，2/2 个 cell，`ranges` 1:1 覆盖低 4 GiB。
    - `/pv-io/gic`：`ARM,gicv3`，`AAPL,phandle` 0x200，`interrupt-controller` 为 `pv-msi`（不是 `master`，master 是原生内核的 `/arm-io/gic`），`reg` 依次为 GICD、GICR、v2m 帧。`InterruptControllerName` 由平台专家生成（XNU 补丁 `route-a-dt-interrupt-controller-name-12377.patch`），ADT 里不写。它描述的是 XNU 原生 GICv3 已在用的同一个 GIC；VirtualMac 上 XNU 和 `AppleARMGICv3` 也是这样并存。
    - `/pv-io/pcie`：`pcie,vmapple1`，`reg` 为 ECAM，3/2 个 cell，两个 1:1 内存窗口，`device-interrupt-parent` 指向 gic，`msi-frame-index` 为 2。没有声明 INTx（`interrupt-base`），因为 reims 的 kext 只用 MSI。
    - 校验器逐项核对上面的约定，并拒绝非 1:1 的窗口、与 RAM 重叠的窗口，以及超过 1 GiB 的 RAM。
  - 依赖闭包：`AppleARMGIC` 和 `AppleVirtualPlatform` 按 `OSBundleLibraries` 递归一共拉进 36 个 kext（证据的 `dependency_closure`），包括 VirtIO、USB、HID、网络、串口、SMC 等族。其中 `AppleSMC` 和 `AppleOnboardSerial` 是 stage 4 根列表里排除的两个；它们只作为库被链接，没有对应 ADT 节点就不会匹配，不会启动。
  - **M1 的 fileset 从 vma2 产出，而不是 mac17j（2026-12-10 决定）。** 现有发射器（`build_route_a_fileset.emit`）只转换**一个**源 collection，用符号名把它的内核和我们独立构建的内核配对，各 kext 也只链接到同一 collection 的内核。vma2 保留了符号（内核 6,934 个，高于配对要求的 4,000；AppleVirtualPlatform 3,012 个），stage 1–3 的根全部都有，stage 4 只缺 `AppleARMWatchdogTimer`、`ApplePMGR`、`AppleUSBXDCI` 这三个 Apple SoC 驱动（SM8250 上本来也没有对应硬件）。同一构建 26C5035r、同一 XNU 源，所以内核 KPI 相同。
    - 为什么不混用两个 collection：要让发射器同时重定位两个 collection，并把 vma2 的 kext 改链到 mac17j 的内核，改动大，也绕开了现有的单源证明。
    - 实机平板没有这条通道，仍用 mac17j。QEMU 的 M1 通道加 vma2 作为第二个固定源：`build_route_a_macos_fileset.py` 要接受 vma2 的 SHA-256，`IOStorageFamily` 的 provider-imports 约定（现在绑定 mac17j 的 SHA-256）要对 vma2 重新审核。这两步仍待在获准的 Crater/云 CI 接续；#120 已证明 Crater 完整内核构建可行，但尚非 M1 原生重链接成功，不能据此把该通道记为已验证。
    - **vma2 的 `IOStorageFamily` 与审核过的 mac17j 成员是同一份编译产物（2026-12-10，[静态比对](evidence/route-a-macos27-vma2-iostorage-identity-20261210.json)，`scripts/probe_route_a_vma2_iostorage_identity.py`）。** 所以重新审核只需换地址，不必重新审 ABI：
      - 两边各段、各节大小相同，每段整体平移一个常数。850 个代码单元按序号一一对应，长度相同：849 个函数，再加没有函数起点的 `__auth_stubs`。
      - 字节不同的指令都编码地址：B/BL 的目标，ADRP 及其 ADD 和立即数偏移加载/存储用处。探针沿函数内的直接分支做前向数据流来跟踪 ADRP 的值。每个地址在两边都落到同一成员、同一段、同一偏移，或内核里的同一符号；除此之外指令逐字节相同。
      - `__TEXT`、`__DATA`、`__DATA_CONST` 里 4,905 个链式指针位置相同，认证键、多样化值和地址多样化也相同；目标是同一成员偏移或同一内核符号。其余字节也相同，只有两处编码成员自己的装载地址：Mach-O 头和 `kmod_info.address`。
      - 因此把约定搬到 vma2，就是把每个 mac17j 地址按段的平移换成 vma2 地址，并重算含地址的函数体的摘要。符号名、槽位、认证和源码 ABI 都保持审核时的样子。新的约定摘要仍待在获准的 Crater/云 CI 接续原生重链接后产出，再加进 `APPROVED_CONTRACTS`。
      - 为什么先做这一步：它不需要原生产物，静态比对已经成立。证明成立以后，下一步就只是机械换算，不必重新审核。若两份不同，下一步就得重新做完整的 ABI 审核；比对结果排除了这种情况。
    - **fileset 构建器已接受 vma2（2026-12-10，[成员比对](evidence/route-a-macos27-vma2-member-identity-20261210.json)）。** `build_route_a_macos_fileset.py` 用 SHA-256 固定 mac17j 和 vma2 两个源，报告里写明用的是哪一个。`--early-amfi` 按所选源取对应的 AMFI 初始化器。
      - AMFI 早期安全初始化的 ABI 已审核过，绑定在 mac17j 上（`build_route_a_fileset.py` 的 `MACOS_AMFI_*`）。同一探针证明 vma2 的 AMFI 也是同一份编译产物：1,044 个代码单元，4,144 个指针，其中 37 个指向 CoreTrust、corecrypto、Image4 等 kext，在两边都落在同一偏移。
      - `VMA2_AMFI_*` 从 vma2 自己的符号和字节读出。探针还核对它们恰好是审核过的三个函数和四处注册调用，按 `__TEXT_EXEC` 的平移搬过去：大小相同；32 字节的包装函数不含地址，摘要也相同。`review_early_security` 已在两份真实输入上通过；把 vma2 的初始化器用在 mac17j 的字节上会失败。
      - 还没做的：vma2 的 `IOStorageFamily` 约定。原生镜像带着 provider 导入时，`prepare` 要求一份绑定所选源的已批准约定，所以在这份约定加入之前，vma2 的发射会直接失败。约定的摘要仍待在获准的 Crater/云 CI 接续原生重链接后产出。
      - 为什么这样分：源的选择和 AMFI 的 ABI 不需要原生产物，静态结果已在真实输入上核对；约定摘要依赖原生产物，统一在获准的 Crater/云 CI 接续。
    - **M1 要加的 kext 在 vma2 上全部通过去 PAC 转换证明（2026-12-10，[转换证明](evidence/route-a-macos27-vma2-m1-conversion-20261210.json)，`scripts/probe_route_a_vma2_m1_conversion.py`）。** `emit` 在用到原生内核之前，先用 `conversion_edits` 把选中的每个 kext 转成普通指针 ABI。这一步只需要原始 collection 和打过本仓库补丁的固定 XnuPrelink；以下是静态转换证明，不代表客户机 runtime 已验证。探针调用的就是 `emit` 的那两步：
      - stage 4 的根（已记录的 stage 4 闭包里非 KPI 的成员）在 mac17j 和 vma2 上都得到已记录的 25 个闭包成员。25 是依赖闭包成员总数，不是实际转换的 kext 数；实际 `members_converted` 为 18，其余为 KPI 等非转换成员。两边都完整转换，结果也一致：791,826 条指令被证明，改写 22,231 条，按 kext、按指令种类的计数都相同。只有 188 条指令的来源记法不同：在 vma2 上它们先从一个指针根到达，在 mac17j 上先从链接器声明的函数起点到达。这只记录怎样走到这条指令，不影响证明了什么。所以 QEMU 通道换成 vma2，前面几个 stage 启动的那些 kext 不受影响。
      - 再加 `AppleARMGIC` 和 `AppleVirtualPlatform` 两个根，闭包正好是 stage 4 闭包并上 PCIe/MSI 证据里的依赖闭包，共 53 个闭包成员，新增 28 个（含 `IOPCIFamily`、VirtIO、USB、HID、网络等族）。53 同样是依赖闭包成员总数，实际 `members_converted` 为 45/53，其余为 KPI 等非转换成员。整个闭包完整转换：改写 131,937 条，没有被拒的改写候选、不支持的指令或未绑定的内核出边。约 25 秒，内存约 1.1 GiB。
      - 还不能说明的：原生重链接和 vma2 的 `IOStorageFamily` 约定摘要；新增成员对原生内核的名字映射（要原生产物）；新增 kext 在客户机里能否启动。这些仍待在获准的 Crater/云 CI 接续，runtime 状态保持未验证。
      - 为什么现在做：这样在获准的 Crater/云 CI 接续时，M1 的 fileset 只剩原生这一侧，不会再在转换上卡住。若某个新增 kext 用了转换证明不认的指令，现在就会暴露，可以提前处理。CT102 仅保留为历史产物索引，不恢复为开发执行环境。
    - **原生内核在本容器里从 LLVM 一路构建到 fileset 输入（2026-12-10，[本地原生链记录](evidence/route-a-macos27-local-native-chain-20261210.json)）。** 整条公开流水线在本会话的隔离容器里跑通：Clang、host tools、131 个补丁的 prepare、XNU 构建（1,107 个对象）、runtime、平台、CoreCrypto（529 个单元）、startup（OSKext、stack、VM hint 三个单元）和 fileset 元数据重链接，全部通过。重链接的原生内核没有 provider 导入节，所以不需要 vma2 的 `IOStorageFamily` 约定。
      - 换主机时编译器和 recipe 的绑定方法见 [CoreCrypto 文档](ROUTE_A_MACOS_CORECRYPTO.md#在另一台主机上重建)。
      - vma2 配对：3,220 个函数、280 个数据符号，48 个未配对，0 冲突。
      - 发射失败在布局：原生 `__TEXT`（`__const`、`__cstring`、`__os_log`，共 `0x1a0ff8` 字节）要放进 `__PRELINK_TEXT` 里保留 kext 之间的空洞，vma2 最大的空洞只有 `0x171770`。vma2 自己的内核 `__TEXT` 只有 `0x11c000`。
      - 不能靠去掉 `IOAccessoryManager` 腾地方：`AppleARMPMU`、`AppleSMC`、`AppleVirtualPlatform`、`IOUSBHostFamily` 共有 230 个链式指针指向它。`__os_log` 也不能挪出 `__TEXT`：XNU 只记录格式串位于镜像 `__TEXT` 内的 os_log。
      - 下一步：在根头和第一个保留 kext 之间插入按页对齐的间隔，所有保留 kext 平移同一距离，collection 内部的相对距离都不变。
    - **vma2 的 M1 fileset 已发射并由 DarwinBoot 装载（2026-12-10，[发射记录](evidence/route-a-macos27-vma2-m1-fileset-20261210.json)）。** `emit` 在 rebase 之后、布局之前，用 `route_a_fileset_gap.py` 在 `__PRELINK_TEXT` 开头开出 `0x7c000` 字节的间隔，原生 `__TEXT` 放在那里。
      - 只移动记有 collection 地址或文件偏移的元数据：load command、符号值、693,175 个链式指针的目标和段偏移、35 个 `kmod_info.address`、prelink 字典里的地址。指令一条不改。移动后每个链式指针都在新地址读回新目标，我们的读取器和 XnuPrelink 的读取器一致。
      - 闭包 43 个成员，名字映射完整，0 个认证指针，最终 HMAC 通过；生产 DarwinBoot 拷贝循环报告 `fileset_loaded`。
      - 为什么不改 XnuPrelink 的布局：间隔是在输入上做的等价变换，布局和后续步骤不用改，也能单独验证。有空洞的 collection（mac17j）不开间隔，输出和以前相同。
      - 还没证明：内核启动、PCIe 枚举、kext 在客户机里能否启动。下一步是带 `--paravirt-pcie` 的 ADT 和 QEMU `tb371fc,paravirt-pcie=on`。
    - **在 QEMU tb371fc 上启动（2026-12-10，[启动记录](evidence/route-a-macos27-vma2-m1-qemu-boot-20261210.json)）。** 探针加了两个开关：`--tb371fc-board-references` 打开板级硬件层会探测的 QEMU 参考设备（不开时第一次访问 GENI 就是同步外部中止），`--paravirt-pcie` 加 `/pv-io` 并要求原生 GICv3 和不超过 1 GiB 的 RAM。依次解决了两处、留下一处：
      - CPU 拓扑 ABI：26C5035r 的 kext 要版本 3，补丁 `route-a-cpu-topology-v3-12377.patch`（布局见 [`ROUTE_A_MACOS_KERNEL.md`](ROUTE_A_MACOS_KERNEL.md)）。
      - 中断控制器名必须是 OSSymbol：补丁 `route-a-dt-interrupt-controller-name-12377.patch`，ADT 的 `/pv-io/gic` 改为声明 `interrupt-controller`。
      - **未解决：一个 GIC 两个所有者。** `AppleARMGIC::start` 调 `provider->registerInterrupt(0, …)`，要挂到平台中断控制器（Apple silicon 上是 `PassthruInterruptController`）下，独占 IRQ。我们的 `ArmCpu` 已经是那个所有者：它在自己注册的 `IOCPUInterruptController` 上占着启动 CPU 的向量，自己读 `ICC_IAR1`，分发定时器（PPI 27）、SGI 0 和 SPI。所以不能简单地给 `/pv-io/gic` 加 `IOInterruptControllers`。候选：不要 `AppleARMGIC`，在 `/pv-io/gic` 上发布一个经 `ArmCpu` 的 SPI 表注册中断的 `IOInterruptController`（先要弄清 MSI 控制器对父控制器调用哪些方法、做哪些类型转换）；或在这条通道上让 `AppleARMGIC` 接管 IRQ，定时器和 IPI 随之改由它分发。
      - **决定（2026-12-10）：不要 `AppleARMGIC`，用我们自己的 SPI 控制器。** 读码确认 MSI 控制器对父控制器只转交 `registerInterrupt`、`enableInterrupt`、`disableInterrupt`，向量号就是 GIC INTID（v2m 的 SPI 基址加序号），不做其他类型转换。所以板级归档里的 `RouteAGicSpiController` 经 `ArmCpu` 的 `armcpu_spi_attach` / `armcpu_spi_mask` 注册这些 SPI，并由平台专家按 `/pv-io/gic` 的名字注册（设计见 [`ROUTE_A_MACOS_KERNEL.md`](ROUTE_A_MACOS_KERNEL.md#非-master-gic-节点的中断控制器2026-12-10)）。`AppleARMGIC` 不是 `AppleVirtualPlatform` 的 `OSBundleLibraries` 依赖，所以启动通道的根只剩 `AppleVirtualPlatform`（外加早期安全的 `AppleImage4`、`AMFI`）。上面的转换证明仍按当时的根记录，不改写。
      - 为什么不让 `AppleARMGIC` 接管：定时器、IPI 和 SPI 的分发是真平板也走的路径，在这条 QEMU 通道上换掉它，平板和 QEMU 就不再跑同一份中断代码。
      - **结果（启动 b8，[记录](evidence/route-a-macos27-vma2-m1-gic-spi-boot-20261210.json)）。** 内核日志（探针 `--read-msgbuf` 从 XNU 消息缓冲读出）显示控制器注册在 `IOInterruptController00000200` 下，`AppleVirtualPlatformPCIE` 启动，PCI 配置扫描 ECAM，找到并发布 GPEX 主机功能 1b36:0008。内核随后走完 BSD 初始化，停在缺 pthread kext 的已知停点。
      - 还没证明：总线上没有端点，所以没有向量注册，MSI 经 v2m 送达、软禁用重放都还没在运行时走过。下一步是在这条通道上挂一个带 MSI 的端点（先用 QEMU 的 `edu` 或 reims 设备），让探针能把它加到 QEMU 命令行。
      - **结果（启动 b9 / b9l，[记录](evidence/route-a-macos27-vma2-m1-pcie-endpoint-boot-20261210.json)）。** 探针加 `--paravirt-pcie-endpoint edu` 后，QEMU 在 00:01.0 挂上 `edu`。b9l 用 `pci_log=0x211` 打开配置器的枚举日志，结果是：`AppleVirtualPlatformPCIE` 把两条 `ranges` 都交给配置器作 MEM 资源；配置器找到 1234:11e8，把 1 MiB 的 BAR0 放在 `0x70000000`，读回值相同，然后发布 `pci1234,11e8`。所以 ADT 的 1:1 窗口和 ranges 格式在真内核里是对的。命令寄存器仍是 0：配置器写完 BAR 会恢复原命令值，Memory Space 要等匹配上的驱动调用 `IOPCIDevice::setMemoryEnable` 才打开，而 fileset 里没有匹配 1234:11e8 的驱动。
      - 还没证明：BAR 访问、MSI 经 v2m 送达、软禁用重放。下一步要一个会打开设备的客户机驱动：让它打开 Memory Space，注册 `edu` 的 MSI 向量，再写 `edu` 的中断触发寄存器，这样能走完 v2m → `RouteAGicSpiController` → 处理函数整条路径。
      - **结果（启动 b10）和改道。** #130 的 boot-arg 自检（`route-a-msi-selftest=1`）替驱动打开 Memory Space：`edu` 的标识读出 `0x010000ed`，活性寄存器取反正确，所以 BAR 访问已经通了。但注册 MSI 向量失败：`INTID 928 attach failed 0xe00002d8`（`kIOReturnNotReady`）。原因是这条通道只在 native GICv3 下存在，而 native 通道上 ArmCpu 带 `armcpu-skip-gic=1` 启动，不初始化 GIC，所以上面决定里经 `ArmCpu` SPI 表的做法在它唯一会用到的通道上永远不成立。现在控制器自己把 SPI 配成 Group 0，经 native XNU 的 FIQ 路径送达（`sleh_fiq` 新增一个分支），不再依赖 ArmCpu；设计见 [`ROUTE_A_MACOS_KERNEL.md`](ROUTE_A_MACOS_KERNEL.md#谁送达中断native-gicv3-的-group-0--fiq)。上面的决定按当时的理解记录，不改写。
      - **结果（启动 b11）。** 在干净提交 `da770c4` 上构建的内核（build 029）里，控制器把 INTID 928 配成 CPU 0 的 Group 0 边沿；MSI 送达一次，禁用期间触发的边沿到达控制器、挂起，重新使能后经重放送达，自检报告 `replay proven`。证据见 [MSI 经 FIQ 送达的记录](evidence/route-a-macos27-vma2-m1-msi-fiq-boot-20261210.json)。电平触发、共享中断、其他 CPU 和 GPU 自己的中断仍未证明。
- **QEMU 侧：tb371fc 的 `paravirt-pcie=on`（qemu-tb371fc #141）。** 默认关闭，只在 QEMU 中存在，FDT 节点注明不是 SM8250 硬件。
  - GPEX ECAM 在 `0x6c000000`，v2m 帧在 `0x6fff0000`（MSI 落在 SPI 896–959），INTx 在 SPI 892–895。它们放在 SM8250 地址图里 DDR 之下未分配的区间，SPI 高于 SM8250 设备树用到的所有 SPI。
  - 两个 32 位窗口按 1:1 映射 PCI 内存：`0x70000000` 起 256 MiB 给小 BAR，`0xc0000000` 起 1 GiB 给 reims 的 1 GiB BAR 2。macOS 把所有 BAR 放在 4 GiB 以下，而 RAM 从 `0x80000000` 开始，所以这条通道要求客户机 RAM 不超过 1 GiB（现在的 Route A 运行就是 `-m 1024`）。更大的内存要等以后另作安排。
  - qtest 用 QEMU 的 `edu` 设备核实：它的 MSI 写到 v2m 帧后 GIC 上的 SPI 挂起，INTx 落到 FDT `interrupt-map` 所指的 SPI。
- **`reims-graphics-pci` 已移植到这条通道（2026-12-10，qemu-tb371fc #141 之后的 PR）。** 设备源文件取自 steelbrain/qemu-reims-vgpu 的 `9e1712b37e5e`，宿主库 reims-vgpu 取 `b753ec3`，以 Rust 静态库经 C API 链入。
  - 构建：`reims_vgpu` 是 `auto` 特性，靠 pkg-config 找库。CI 没有这个库，设备就不编译，其他不变；有库时 `LENOVO_TB371FC` 选上 `REIMS_GRAPHICS_PCI`。
  - 共享池：机器像 vmapple 那样给出只读的 `x-pool-room-base`/`x-pool-room-size`，从 4 GiB（通道最高窗口之上）到 CPU 物理地址的末尾，按整 GiB；tb371fc 的 40 位物理地址给出 `0x100000000` 起 `0xff00000000` 字节。不开通道时两者为 0。
  - 零拷贝：客户机 RAM 用共享的 memfd 后端（`-object memory-backend-memfd,...,share=on` 加 `memory-backend=`），IOSurface 交给 GPU 时不复制。这符合上文“性能原则”。
  - 与上游的差异（都写在 QEMU 文档里）：宿主 Linux 低于 7.2 只警告不拒绝（那条下限防的是 AMD GPU 导入大页上的 udmabuf，我们的宿主不走这条路）；滚动只发滚轮刻度（本树没有输入层的平滑滚动）；只编 KVM 桩，WHPX 的直通钩子回答“没做”。tb371fc 用 TCG，这些路径都不经过。
  - 本容器里的冒烟结果：在 lavapipe 上，`-M tb371fc,paravirt-pcie=on`、1 GiB memfd RAM 时设备在 00:01.0 实现（1234:5247，BAR 0/2/4），退出干净；不带库配置时不编译任何 reims 目标；`tb371fc-paravirt-pcie-test` 仍 2/2 通过。
  - **BAR 由客户机自己分配，QEMU 不预先分配（2026-12-10，[静态读码](evidence/route-a-macos27-vma2-pci-bar-allocation-20261210.json)，`scripts/probe_route_a_vma2_pci_bars.py`）。** 没有固件给 BAR 分配地址，QEMU 里 BAR 也一直没有映射，这正是 macOS 期望的：
    - `AppleVirtualPlatformPCIE::configure` 把每个 `ranges` 条目交给 `addBridgeMemoryRange(..., host = true)`，然后调用 `IOPCIHostBridge::configure`。`IOPCIBridge::start` 再把这个主机桥交给 `IOPCIConfigurator`，后者在启动配置里跑 `allocate` 这一步，从这些范围分配 BAR，此时允许重新放置。
    - 窗口都是普通内存范围；桥没有可预取范围时，可预取的 BAR 取普通内存范围（`bridgeGetRange`），分配器会依次尝试每个范围。所以 1 GiB 的 BAR 2 正好放进 `0xc0000000` 起的 1 GiB 窗口，BAR 0 和 BAR 4 放进 256 MiB 窗口或剩余空间。
    - 为什么不在 QEMU 里预先分配：macOS 在启动配置里自己分配，也可以移动已有的地址，预先分配只会多一份要和它保持一致的约定。这仍是静态读码，要等客户机启动时核对。
    - QEMU 一侧：qemu-tb371fc #142 的 `tb371fc-reims-graphics-test` 照这样摆放 BAR（BAR 2 在 `0xc0000000`，BAR 0 和 BAR 4 在 256 MiB 窗口），经 BAR 0 读到设备的魔数、版本和区域大小，并在 1 GiB 窗口两端读写区域。它只在有 reims 库时编译，本容器里通过。
- 宿主库用宿主 Vulkan：云容器里是 lavapipe（Mesa 的 `lvp_icd.json`），有 GPU 的机器上是真实驱动。
- 按 Route A 的无 PAC 普通指针 ABI 从源码重建其 kext 和 Metal 捆绑包，直接链进 fileset（不需要 Graft 和 RgfxGate 的 SIP 机制），捆绑包放入系统卷并加入我们的 TrustCache。
- 通过：列出非 Apple Metal 设备，WindowServer 在其上合成，IOSurface 被呈现。

### M2：生产驱动在 QEMU 中验证正确性

- 2026-12-10 起 M1 本身就跑在 QEMU 的 A650 模型上，M2 改为覆盖面：补齐模型缺的 3D 切片，跑 QuartzCore、CoreImage 的全部入口和常见应用，记录每类命令的覆盖。
- 原计划（2026-12-09，保留作记录）：把 `drivers/AdrenoMetal` 移植到 macOS 发现路径；固定 Turnip（含 `tu_knl_darwin`）和 metal2vulkan 的来源并重建；在 QEMU 的 A650 模型上以小分辨率运行，与 reims 通道逐帧比较。

### M3：实机 TB371FC

- 把 `Tb371fcGpu` 阶段提升为常驻 NativeAdreno 服务：GMU、GX、zap shader、ring、IRQ、用户客户端。
- 在真实 DPU、双 DSI 与 DSC 面板上实现 IOMobileFramebuffer，IOSurface 扫描输出（能翻页则翻页，否则拷贝）。
- 管线缓存导出、功耗与温度。

## 未知与风险

- 直路：`compute_apl_fast` 这类可变线程组、带 barrier 的计算函数要按能全部驻留的线程数编译，并报告较小的 `maxTotalThreadsPerThreadgroup`，应用是否都照此 dispatch 要运行时核对；raster order group 的函数编过但没有排序保证；NativeMetal 的覆盖率和 sheng 上的运行结果是第三方自述，A650 上要自己复现。

- arm64 macOS 27 WindowServer 无 Metal 设备时的行为：静态读码为 30 秒后 abort，运行回执待 M0。
- macOS 27.3（`26C5035r`）的 WindowServer、CoreDisplay、IOGPU 对第三方设备调用的私有选择子和 SPI；reims 只测了 27.0.1 和 27.2.1。全部固定到 `26C5035r`。
- metal2vulkan 在 A650 上的拒绝已知（见上文的探针），未知的是 QuartzCore 在 arm64 上关掉 tile 函数后是否还有别的路径，以及运行时的函数常量组合。
- 内存：QEMU 客户机目前 `-m 768`/`-m 1024`，sheng 的渲染服务用了 1 GiB GPU 窗口；M1/M2 可能需要更多客户机内存。
- 以上 SPI 都无 Apple 文档，点版本之间可能变化。

## 来源

- NativeMetal：https://github.com/UniXNU/NativeMetal（`e6fc48081f8ccf01c17d11fe4aabb98128549158`）
- Mesa A650 设备参数：`src/freedreno/common/freedreno_devices.py`（26.3.1）
- reims-vgpu：https://github.com/steelbrain/reims-vgpu（README、`docs/graphics-kext/design.md`、`docs/qemu.md`）
- metal2vulkan：https://github.com/steelbrain/metal2vulkan
- Metal 注册日志：https://developer.apple.com/forums/thread/679133
- M1 Max 的 `MetalPluginName` 等属性：https://gist.github.com/philipturner/48c72e3fcce0ce9489071eb083a5086e
- QEMU apple-gfx 与 vmapple：https://www.qemu.org/docs/master/system/arm/vmapple.html
- OCLP 补丁说明：https://dortania.github.io/OpenCore-Legacy-Patcher/PATCHEXPLAIN.html
- Turnip 状态：https://www.collabora.com/news-and-blog/news-and-events/mesa-on-android-how-we-brought-turnip,-skiavk,-and-cuttlefish-to-ci.html
