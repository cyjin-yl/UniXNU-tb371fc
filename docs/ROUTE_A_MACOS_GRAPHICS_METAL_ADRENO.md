# Route A macOS 27.3 图形：NativeMetal 直驱 Adreno 650

## 当前目标与范围

主线为 **NativeMetal：AIR → NIR → IR3 → A6xx PM4 → 现有 NativeAdreno 内核后端 → Adreno 650**。
目标是在 macOS 27.3（`26C5035r`）上提供真实 Metal 设备并运行 WindowServer，先在 QEMU `tb371fc` 的 A650 硬件行为模型验证，再按独立实机条件接入 TB371FC。着色器编译使用 NativeMetal 的 AIR→NIR 前端和固定 Mesa IR3 编译器库；不经过 SPIR-V、metal2vulkan 或 Turnip 的 Vulkan 运行时。

QEMU 今后**禁止图形及其他任何硬件透传，禁止将客户机设备操作转发给宿主 API**，包括 Vulkan。所有设备必须模拟自身的硬件可见行为；A650 路径必须执行客户机产生的指令、命令缓冲和内存事务，建模寄存器、SQE、SMMU、IR3、fence 和 IRQ 的实际状态变化。未实现的行为必须明确报告不支持或失败，不能以无设备行为的占位成功、宿主代办或伪造完成事件填补。

reims-vgpu 与宿主 Vulkan/lavapipe 转发路线现为**历史停用**，不得再用于新实验或可选对照。旧 metal2vulkan→Turnip 调查也只保留历史；它们过去的设备枚举、管线构建或帧输出不计入 NativeMetal/A650 验收。

这是实现方向和分层验收合同。A650 离线编译目标、A6xx 运行时、macOS 设备发现、QEMU 执行、显示输出与物理设备分别记录状态；缺失任一层时，不发布虚假的可用 Metal 设备，也不改变默认启动后端。

## 已有基础与实际缺口

| 层 | 已有内容 | 下一项需要证明的行为 |
| --- | --- | --- |
| NativeMetal 编译器 | [固定基线](https://github.com/UniXNU/NativeMetal/tree/e6fc48081f8ccf01c17d11fe4aabb98128549158/cpp/air-to-nir)已有 AIR→NIR→IR3 前端；独立 A650 离线目标和主线系统 metallib 探针已有各自记录，见下节 | 以 `chip_id=0x06050002` 保留各自工具/输入身份；N0 离线结果接入 N2 的实际执行，不能沿用 A740 的运行结论 |
| NativeMetal 运行时 | 该基线的 `schema/rust/src/resource.rs` 只接受 A740/A750；A7xx 发包路径已有目标约束 | 实现并验证 A6xx 命令、descriptor、barrier 与资源生命周期后，再允许 A650 runtime 设备创建；离线编译支持不放开此门 |
| NativeAdreno 内核后端 | [GpuProbe](../package/Tb371fcGpu/GpuProbe.cpp)有 A650 GMU、SMMU、SQE、generation 6 ring、IRQ 与用户客户端阶段；[ABI v2](../drivers/Adreno650/NativeAdrenoABI.h)提供 BO、IOVA、submit、fence、queue、device info | 将该后端以显式开关接入当前 macOS profile，验证真实提交、写回及错误路径；当前 [board provider](../scripts/route_a_tb371fc_board_hw/source/route_a_tb371fc_board_hw.cpp)只做有限板级探针 |
| macOS 设备发现 | 仓库内 [旧插件](../drivers/AdrenoMetal/NativeAdrenoMetalPlugin.mm)走 iOS `IOAcceleratorES`/`_MTLDevice`，后端仍是 metal2vulkan/Turnip | 固定 `26C5035r` 的 IOGPU/Metal/显示 ABI，实际加载 NativeMetal 插件和正确用户客户端；不能复用 iOS 17 的类大小或仅更换类名 |
| QEMU 与显示 | [Stage 6C/6D](ROUTE_A_MACOS_STAGE6C_FULL_9BUS_19KEXT_FRAMEBUFFER.md)有 Apple CLI、部分 IOKit 服务和 `2944×1840×32` PE_Video 控制台运行摘要；[Stage 6F](ROUTE_A_MACOS_STAGE6F_GPU_CX_DISPLAY_BRIDGE.md)有有限 CX/GDSCR 探针与内核构建 | A650 命令/IR3 实际执行、fence/IRQ、像素写回与 WindowServer；PE_Video 非零像素、19 个 kext roots 和 synthetic I2C fixtures 均不替代这些结果 |

`drivers/a650-pm4/` 已有 A6xx 包头、内存写、序号 fence、compute state、storage buffer 描述符与直接 dispatch 编码（在 QEMU 模型上执行过，未由客户机提交）；`drivers/AdrenoPM4/` 的通用 Type4/Type7 header 也可作为旧实现参考；`AdrenoShader.h`、`AdrenoRaster.h`、`AdrenoVPC.h`、`AdrenoConstants.h` 中的图形接口明确面向 A740，不能用它们声明 A650 pipeline 已实现。既有 `drivers/Adreno650` 和板级源码受 [来源清单](../upstream/source-manifest.json)保护；修改前需注明来源和验证范围，保留原始摘要，不通过重算清单隐藏上游语义变化。

## 证据标记

- **[公开]**：引用的公开来源可查。
- **[第三方自述]**：引用仓库文档自称测得或读到，本项目未复现。
- **[本仓库]**：源码或既有记录；是否执行以对应运行范围为准。
- **[推断]**：设计推断，需实际验证。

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
  
  “Software compositor activated.” 的函数另有一个调用点，在类型 `0x800000fe` 的通知处理中，含义未定，可能是运行中失去设备后的切换。证据与复现脚本见 [SkyLight Metal 门](evidence/route-a-macos27-skylight-metal-gate-20261209.json) 和 `scripts/probe_route_a_skylight_metal_gate.py`。这是读码结论，当时进程没有运行。**2026-12-24 的 QEMU 运行证实了它**：“Metal device initially absent.” 之后 30.0 秒记录 “No suitable Metal devices present after 30 seconds.” 并 `abort()`，见[运行回执](evidence/route-a-tb371fc-services-20261224.json)。

## 改走直路（2026-12-10 决定）

以下保留并发主线 `f019258dad0a7ca4055071836bd5f5aa54878984`（含 [PR #130](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/130)）新增的源码与运行记录。本轮文档合入不修改其驱动、来源清单或原始证据；运行范围以各自记录为准。

### A6xx PM4 编码与 native FIQ 接入基础

- [`drivers/a650-pm4`](../drivers/a650-pm4) 已有 `no_std` Rust 编码核心，不分配，向调用方缓冲区写包；容量或字段无效时不改变已写流。Type4/Type7 包头有 Mesa `pm4_pkt4_hdr`/`pm4_pkt7_hdr` 生成的 **60 组向量逐字对照**，并有越界拒绝测试。
- `CP_MEM_WRITE` 和 A6xx `CP_EVENT_WRITE` + `CACHE_FLUSH_TS` 已能编码地址、提交序号及可选 IRQ。后者对应下文 NativeAdreno fence 的五个 event dword；完整 ring 的 `CP_SCRATCH(2)`/序号和三个前导事件仍按下文合同组合。已有包头和序号 fence 编码，本身不证明执行；客户机提交这段 Rust 流的 QEMU 结果见[下文](#n2-的-compute-接合客户机已在模型上提交blit-仍缺)。
- **compute 编码（[`compute.rs`](../drivers/a650-pm4/src/compute.rs)）**：`Stream::dispatch` 写出一次直接 dispatch 的全部 A6xx 状态，`StorageBuffer`/`write_descriptors` 写 bindless 描述符，`indirect_buffer` 写 IB 跳转。均不分配，被拒绝的作业不改变流或描述符表。
  - 编码器无法从着色器得知访问范围，所以调用方必须给出 `used_bytes`；超出缓冲区时返回 `Bounds`，不依赖 GPU 对越界写的处理。
  - 需要常量、私有内存、128 线程 wave、绑定式 UAV 或超过 127 个指令单元的着色器尚无对应状态，返回明确错误。
  - 整条流和描述符与 Mesa `85fda3b3` 生成的宏逐字对照（[`mesa_compute.cpp`](../drivers/a650-pm4/tests/mesa_compute.cpp)），一组是下文的 2×64 作业，另一组给每个可变字段不同的值。
  - Mesa 还会为每个着色器写 `SP_MODE_CNTL`（`0xab00`）和 `TPL1_MODE_CNTL`（`0xb309`），并在上下文初始化时写 `SP_CHICKEN_BITS` 等一次性寄存器；本编码器都不写，也不检查，先前作业留下的值会继续生效。这是 `dispatch` 的前置条件，实机提交前须由驱动初始化负责。
  - `cargo run --example n2_job -- [--inline] 新目录` 把这份作业写成 ring、IB、着色器、描述符、输出页初值与期望值文件，`job.json` 给出 GPU 地址和访问权限，供联合测试装载。其中的 ring 与真实 `NativeAdrenoSubmit`/`NativeAdrenoRing` 源码为同一 IB 写出的 17 个 dword 逐字相同（[主机测试](../tests/test_route_a_native_adreno_fence.py)）。执行结果见[下文](#n2-的-compute-接合客户机已在模型上提交blit-仍缺)；A650 runtime 门仍关闭，N2 未完成。
- [表生成器](../scripts/gen_a650_pm4_tables.py) 从固定 Mesa `85fda3b36405bcaea8bffc64aa4f2651dc90770d`（与 N0 编译器同一修订）的 XML 取对 A6XX 有效的操作码、事件与寄存器值，`--check` 可复核。此前用的是 26.3.1；改换来源后，原有操作码、事件和寄存器值全部不变；规划器还需采用 A650 设备表的 3 CCU、96×16 tile 对齐、1024×1024 上限、32 个 VSC pipe 和 32 KiB compute shared memory。这些是目录参数，不是本轮实机测量。
- **native Group 0 FIQ**：主线 [b10/b11 记录](evidence/route-a-macos27-vma2-m1-msi-fiq-boot-20261210.json)保留了从 ArmCpu SPI 失败到 native FIQ 的实际改道。b10 已验证 edu BAR，MSI attach 返回 `kIOReturnNotReady`；b11 在 build029 中验证 CPU0 的 INTID928 边沿送达及软禁用后的单次重放。native 通道的 `armcpu-skip-gic=1` 意味着不能借用未初始化的 ArmCpu GIC 路径。控制器当前覆盖非 master GIC 节点，GPU 的主 GIC SPI 还须按同一机制接入，参见 [内核中断设计](ROUTE_A_MACOS_KERNEL.md#谁送达中断native-gicv3-的-group-0--fiq)。这不证明 GPU IRQ、电平/共享中断、其他 CPU 或完整 macOS 用户态。

QEMU 原生模型的结构记录也保留：板上地址的 A650 接 GIC input300，GMU 接304/305；SQE 执行客户机加载的 AFUC，ring/内存事务经 GPU SMMU，GMU 是 Cortex-M3 固件模型；3D G1–G5 切片默认关闭。存在这些接口不等于本轮 OEM SQE/GMU 整驱动启动通过。原 `qcom-adreno-vulkan` 的整数 IR3 ALU 前缀同样由宿主 API 代办，即使没有转发 Metal，也违反当前禁令；它与 reims 均为历史停用。PCIe/MSI 的模拟研究记录保留，但不授权硬件透传或宿主执行替代。

NativeMetal 固定基线 `e6fc48081f8ccf01c17d11fe4aabb98128549158` 的 Cargo 工作区和逐文件 SPDX 声明 MIT，当时没有单独的 LICENSE 文本；复用继续保留固定来源和 SPDX。sheng/A740 的 WindowServer 是第三方自述，不替代本页 A650 验收。

### 两份离线编译记录分别计数

| 路线 | 工具和输入 | 已取得范围 |
| --- | --- | --- |
| 本轮 N0 专用切片 | [NativeMetal A650 PR #1](https://github.com/cyjin-yl/NativeMetal/pull/1)，head `29d42d6bc9e5dc6467b9df9e60cfd3058c7c81fb`；固定 Mesa `85fda3b36405bcaea8bffc64aa4f2651dc90770d`；自写 AIR/合成 MTLB | 四个 A650 样本与 A740 对照、独立反汇编、reflection、缓存隔离及拒绝路径在[专用 CI](https://github.com/cyjin-yl/NativeMetal/actions/runs/48607518121)通过；不代表 Apple 系统语料覆盖或 GPU 执行 |
| 并发主线的系统 metallib 探针 | NativeMetal `e6fc480` 加本仓库专用 patch，链接本机构建的 Mesa **26.3.1**；20 个不同的 Apple 库 | 下节原记录为 A650 427 入口/290 编译、136 拒绝/1 子进程退出；本次文档合入读取并保留该记录，没有重跑原 Apple 输入 |

两份结果的 Mesa 版本、前端补丁、输入和编译选项不同，**不相加、不互作覆盖率或运行正确性的证明**。尤其不能由本轮四个样本通过，否定主线 Apple 语料暴露的 barrier/ROG 风险；两份编译结果都没有执行 GPU。

### 第一次实测：系统 metallib 直接编到 A650 的 IR3（2026-12-10）

[`scripts/probe_route_a_air_direct.py`](../scripts/probe_route_a_air_direct.py) 用 NativeMetal 的前端（`e6fc480`，加 [`nativemetal-a650.patch`](../scripts/route_a_air_direct_probe/nativemetal-a650.patch)）链接本机 Mesa 26.3.1 的编译器库。每个入口函数在单独的子进程里编译：Mesa 的 ir3 遇到某些计算着色器会直接 `exit(1)`，不能让一个函数结束整次运行。[记录](evidence/route-a-macos27-metallib-air-direct-20261210.json)只留计数、拒绝原因、函数名和文件摘要。输入是 metal2vulkan 探针用过的那批 metallib：原记录列了 22 项，其中 2 项重复，不同的库共 20 个。

- 补丁只有两处：加 A650 目标（芯片号 `0x06050002`，要求 Mesa 判为第 6 代）；Mesa 26.3 把 `store_global_ir3` 改名为 `store_global_offset`，跟着改。NativeMetal 固定的 Mesa 是 `85fda3b3`，这里用的是本机已有的 26.3.1。
- **A650：427 个入口，290 个编到 IR3、136 个明确拒绝、1 个子进程退出**（共 586,624 bytes，约 573 KiB）：SkyLight 33/33、CoreDisplay 4/4、CoreImage `default.metallib` 60/60、QuartzCore 193/240。同样的输入换 A740 编，每一项计数都相同。
- 427 是探针筛选出的入口，不是20个库的全部函数或全部运行时特化。290个通过项中，21个在缺少必需函数常量后用 index0..63 的零值 uint32 常量重试才通过（CoreDisplay1、CoreImage3、QuartzCore7、SkyLight10）。这份 probe 没有本轮 N0 的独立反汇编、缓存隔离或 sanitizer 验证，不能互相借用结论。
- 拒绝的都给出原因：
  - QuartzCore 44 个用 Apple TBDR 的 imageblock，本探针拒绝该语义；A650 的 GMEM 不能直接当成 Apple imageblock 接口。
  - QuartzCore 2 个要求编号 69 的函数常量，探针只补 64 个零常量。
  - `ci_ubershader` 90 个需要运行时绑定 visible function table，CoreImage 在运行时链接，离线编不了属正常。
  - 3 个 `*_bin` 归档不是 AIR 的 MTLB；其余 CoreImage 库只有可见函数，没有入口。
- **1 个函数让 Mesa 退出：** QuartzCore 的 `compute_apl_fast`，A650 和 A740 都是。Mesa 26.3.1 的 `ir3_get_reg_independent_max_waves` 判断这个带 barrier 的计算着色器凑不够同时驻留的 wave，然后 `exit(1)`。NativeMetal 自述在它固定的 Mesa 上 QuartzCore 194/194 通过。对照两版源码（固定的 `85fda3b3` 是 26.2.0-devel，比 26.3.1 旧）：
  - 旧版按 `local_size` 的乘积算每个工作组的 wave 数。Metal 的计算函数线程组大小到 dispatch 才定（`local_size_variable`），这个乘积为 0，所以检查等于没做。
  - 26.3.1 的 `ir3_get_waves_per_wg` 对可变大小的计算着色器按最坏情况算（`max_variable_workgroup_size`）。这个函数带 barrier，分支栈又限制了 wave 数，最坏情况下一个工作组的 wave 不能全部同时驻留，于是退出。
  - 这是编译器驻留检查差异及 barrier 死锁风险的源码分析；不能把旧版通过当成安全保证。线程组开到最大时存在其余 wave 无法同时驻留的风险，本记录没有执行该内核来测得硬件挂起。
  - 处理：这类计算管线按能保证全部驻留的线程数编译（前端请求里有 `local_size_override`），并如实报告管线的 `maxTotalThreadsPerThreadgroup`。Metal 要求应用按这个值 dispatch。离线探针要在子进程里先试出这个上限，再记录。
- **`inplace_copy_lpf/lph` 编过了。** metal2vulkan 路径因为 raster order group 拒绝它们；直路前端读到 `air.raster_order_group` 但不生成排序保证，A650 也没有 pixel interlock。驱动仍须回答 `areRasterOrderGroupsSupported = NO`；如果 QuartzCore 照样使用这两个函数，结果是否正确要等运行时核对。
- 编译耗时（构建机，每个通过的函数，含子进程开销）：中位数 6.2 ms，最长 130 ms，290 个合计 3.6 秒。metal2vulkan 那次只统计了 AIR→SPIR-V 一步（合计 18 秒，范围也不同），两者不能直接相比，也不能由这些主机编译计时推断 GPU 性能或本轮固定 Mesa 切片的性能。


## 当前实现顺序与验收条件

各层允许并行开发，但只有满足本行的执行条件才记为通过。不用完成百分比代替缺失接口、输入或运行结果。

| 阶段 | 实现范围 | 客观通过条件 | 仍不覆盖 |
| --- | --- | --- | --- |
| N0：自编译 A650 IR3 | NativeMetal AIR→NIR→Mesa IR3；以 A650 完整芯片身份生成机器码及 reflection | 从自写 AIR/合成 MTLB 产生可由固定 Mesa `ir3-disasm` 以 A650 身份解码的 IR3；记录输入、工具、flags、输出身份；核对 A650/A740 cache 隔离及不支持形式的明确拒绝 | IR3 执行、PM4 正确性、Metal runtime、Apple 系统着色器覆盖率 |
| N1：A6xx 提交与完成 | NativeAdreno generation 6 包形状，QEMU SQE/event 管线、SMMU 写回、RBBM IRQ | 客户机 PM4 经 SQE 设置事件寄存器，成功写回提交的 32 位序号后才置 bit 20；mask/clear、连续序号、地址翻译失败、未完成/超时均有正负例；成功提交必须返回非零 fence，连续序号还须包含 `UINT32_MAX→0` 回绕的确定性边界测试，覆盖主线已选定的耗尽拒绝策略以及旧 fence 的等待、retire 和资源释放边界；边界须确定性到达，不得以实际跑满 2^32 次提交到达，也不得因难以测到而跳过（见下文 fence 合同节的旧基线说明与 #142 主线策略）；区分自写 AFUC fixture 与原厂 SQE | N0 编译产物的执行、整套驱动启动、渲染、Metal 设备 |
| N2：最小 compute / blit（**未完成**） | 包头、序号 fence、Gen3 compute state 与 SSBO 描述符已编码，compute 作业已由客户机自己的驱动和用户进程在 QEMU 模型上提交并回读（[范围](#n2-的-compute-接合客户机已在模型上提交blit-仍缺)）；待补 blit | 运行 N0 生成的 IR3，完成小尺寸 compute 的逐元素回读；blit 覆盖不同 stride/offset、目标边界和未覆盖区域，输出与独立预期一致；命令由客户机生成，fence 完成前资源保持有效 | 静态反汇编、宿主 Vulkan 渲染、CPU 填充目标像素；完整 WindowServer |
| N3：macOS 发现与 IOGPU | `26C5035r` 的 `IOAccelerator`、Metal bundle、`IOGPUMetalDevice`、实际需要的 user-client 与 IOSurface 合同 | 在真实 macOS 用户空间记录 bundle 加载、MTLDevice/IORegistry 对应身份、准确能力和真实外部方法；从 Metal API 到 N2 的 A650 提交与回读成功；观察所需的 type 5 调用后按固定 ABI 实现 | 仅注册服务/方法桩、借用 iOS 17 ABI、只返回非空设备对象 |
| N4：帧输出与 WindowServer | 最小 render pipeline、IOSurface、IOMobileFramebuffer、显示完成生命周期 | 用自编译 shader 渲染可比较的小帧；记录 A650 提交、fence、IOSurface 内容和 scanout 输出；再运行真实 WindowServer 合成。PE_Video RAM scanout 和 DPU/双 DSI/DSC 输出分别验收，最后覆盖目标 `2944×1840` 模式 | 非零控制台像素、仅设备枚举、reims 桌面、宿主 API 转发 |
| N5：物理 TB371FC | 经模型验证的同一驱动与真实供电/时钟/GMU/SMMU/IRQ/显示路径 | 在获准且可恢复的实机引导条件下复验 N1–N4，另测持续负载、帧时间、功耗/温度、故障恢复与休眠唤醒；持续负载必须记录每次 attach 的成功提交预算并留裕量，在到达预算前停止提交、等待并 retire 全部 job，确认 BO/IOVA 可释放后再 detach/attach；按主线 #142 的耗尽拒绝策略，单次 attach 的成功提交上限为 2^32−1；持续负载须在该预算内排空并 detach/attach，若未排空而撞上 `kIOReturnNoResources` 或发生回绕则不算长期运行通过（见下文 fence 合同节） | QEMU 通过自动转为实机完成 |

### 本轮两个独立切片

- **编译器切片**：在 NativeMetal 中增加独立 A650 离线目标及专用测试入口，验证自编译 IR3、reflection 和 cache 身份。全局 runtime 的 A650 拒绝继续保留，直到 A6xx emitter 完成 N2。编译器产物不能触发默认后端切换。
- **模型切片**：在 qemu-tb371fc 中实现 `EVENT_TS_ADDR` 地址对、`EVENT_TS_CTRL` 和 `EVENT_TS_DATA` 的所需语义，通过 SQE 路径写回命令指定的序号，并在写回成功后请求 RBBM bit 20 中断。直接 MMIO 测试与实际 PM4→SQE 测试分别报告；都不能冒充完整 NativeAdreno bring-up。

两者必须在 N2 接合：使用这次编译器实际生成的 A650 IR3，由 NativeMetal A6xx emitter 与现有 NativeAdreno 后端提交到模型执行。只有各自的单元测试通过时，仍不能把它们相加称为完整链路通过。

**N1 的 ET01 独立模型片（待本组合运行资格）：** [QEMU #173 固定 `7ea184a08af1d9184811b3979013f68da9827db1`](https://github.com/cyjin-yl/qemu-tb371fc/tree/7ea184a08af1d9184811b3979013f68da9827db1)将下文的固件推断限制在默认关闭的 `event-ts-reference` / ET01 身份内，保留默认 0x033 / 0x03b 未知控制拒绝和原 #143 不带 bit 4 的时间戳路径；只有显式打开后才采用整字 STAT=0 与 bit 4 退休策略。源码合同包括固定公开固件的成功写回和未映射拒绝、冷态迁移身份相等及不同身份拒绝；活动 SQE 迁移仍拒绝。设备 IRQ 输出线观察不等于 GIC/native FIQ 送达。该组合的 [正常 CI `48888271563`](https://github.com/cyjin-yl/qemu-tb371fc/actions/runs/48888271563)尚待终态主日志核验，本段不预记通过数量，也不继承固定 16c 作者报告的资格；物理设备、整板、stock Android 与 macOS 四项资格均保持 false。其结果即使通过，也只补充 N1 的有限模型行为，不能替代 N0–N5 的其余验收。

### N2 的 compute 接合：客户机已在模型上提交，blit 仍缺

作业是两个 64 线程 workgroup，`SSBO[j]=3*j+7`（0≤j<128）。着色器是 N0 编出的 IR3：首条写共享寄存器 `r48.x`，第 5 条是 `stib.b.untyped.1d.u32.1.imm.base0`；reflection 给出 local size 64、WGID 寄存器 192、LOCALID 寄存器 0。命令由上文 `n2_job` 写出，文件未经修改。

**先由 QTest 在 qemu-tb371fc 模型上执行（2026-12-22，本地运行，不是 CI）**，入口是该仓库的 `tb371fc/tests/test_adreno_a650_driver_job.py`。运行绑定：

- QEMU 提交 `39fbe750a6c7fec734febcc77212e2328bb94041`（基于默认分支 `4d0ac01b7d`），由它构建的 `qemu-system-aarch64` SHA-256 为 `be849f6b21b33850e6186646ba66841b0945dc6bacfc8e81fc403b4115e3cfaa`。测试和模型改动都随该提交提供，所以它必须先进入 QEMU 默认分支，本段才可在那里复现。
- 作业文件 SHA-256：`ring.bin` `d63258abb8127dff8a182b9de85eececbe9cf7a3580c11b323cf196adb62cdc5`，`ib.bin` `449b14854a4af105d7bc1f92f548e99ba20140c78ee0c536309c3c91b4bcff5b`，`shader.bin` `dafa26fa0ef52004950b17c41312c60cfdb77bb15a34de4817d330fa29f05707`；重新运行 `n2_job` 得到逐字节相同的文件。
- 结果：IB 形式 27/27，`--inline` 形式 25/25（没有两个 IB 用例）。

公开 A650 SQE 固件先完成驱动的 `CP_ME_INIT` 提交（fence 1），再经 ring、IB、SMMU 和 SP 执行本作业。

- 整个 4 KiB 输出页与预期页相同：128 个字正确，前后 guard 未变；随后才出现 fence 42 和 RBBM bit 20。
- 包顺序有两种独立证据。门铃停在 fence 包之前时，数据已完整，而 fence 和 IRQ 都没有出现；一次门铃提交全部命令、并把 fence 指向着色器也会写的字时，留下的是 fence 值，对调两者的包后留下的是着色器的值。这只证明命令流中包的先后：模型在写 dispatch 寄存器时同步跑完整个 dispatch，也没有 GPU cache，所以它发现不了缺少等待或缺少 cache flush 的命令流。
- 着色器总是从 `SP_CS_BASE` 取指。`CP_LOAD_STATE6` 装入的副本只用于比对，不执行；装入地址与 `SP_CS_BASE` 不同时报错，但缺少装入包不会被发现。
- 21 个错误用例各改一处（页映射与权限、描述符、绑定状态、着色器装入地址、指令、全局大小、死循环、两项模型策略），逐一核对中断状态、SMMU fault 寄存器、已写元素和第一条 CP fault。fence 都不前进。另有一例去掉 fence 包，结果必须看起来未完成。这些用例核对的中断值全部是模型策略，没有实机测量：实机的着色器地址错误预期由 SMMU 报告，死循环预期挂起到 hang 检测。驱动的错误处理不得按这些值设计。
- 只执行过 `stib` 写。`ldib` 是有效的 A6xx 指令，但模型没有实现，读缓冲区的着色器目前会在模型上报错。
- 模型须显式打开默认关闭的 `event-ts-reference` 和 `ib-submit-reference`。这两项策略是由固件反汇编推断的，没有实机测量。

#### 客户机提交（2026-12-23，本地 QEMU 运行，不是 CI）

由公开 XNU 源码构建的 macOS 目标内核（自报 Darwin 25.5.0，`--with-native-adreno` 把驱动链接在内核里），与 26C5035r 的 Apple kext 组成集合。它启动后，由客户机完成分配、映射、编码、提交、等待和回读；QTest 不参与。同一段 Rust 编码器（`a650_pm4::n2`）在客户机内运行，地址为 `0x60001000..0x60004fff`。

| 运行 | 结果（取自面板日志） |
| --- | --- |
| 内核客户端，`tb371fc-gpu-n2=1` | 两轮，fence 4 和 5，128/128 个字正确，896/896 个 guard 字未变，关闭时全部释放 |
| **用户进程**（PID 1，`drivers/a650-pm4/guest`，经 Mach 消息和 `IOServiceOpen`） | 两轮，fence 4 和 5，128/128 与 896/896；`BoAlloc`、`BoMap`、`BoCpuMap`、`Submit`、`WaitFence`、`BoFree` 均为真实外部方法；命令缓冲区地址写错的提交被拒绝（`0xe00002c2`） |
| 用户进程，重复一次启动 | 与上一行相同 |
| 用户进程，着色器的乘数由 3 改为 5，期望值不变（复核，内核和 QEMU 均重新构建） | fence 正常完成，只有第 0 个字相符（1/128），末字 642 = 5×127+7，896/896 个 guard 字未变，客户端报 FAIL：输出确由客户机给出的着色器算出 |
| 内核客户端，输出页对 GPU 只读（`=2`） | 模型在 `0x60001120` 报写错误；等待超时（`0xe00002d6`），输出页 1024 个字全部未变；作业未完成时关闭被拒绝，资源不释放 |
| 内核客户端，描述符表地址未映射（`=3`） | 模型在 `0x60100000` 报错；其余同上 |
| 关闭 `ib-submit-reference`（内核客户端、用户进程各一次） | 等待超时，0/128，输出页未变 |
| 关闭 `event-ts-reference`（内核客户端、用户进程各一次） | CP 初始化的 fence 不到，驱动不发布服务，没有提交作业 |

运行绑定、日志行和输入摘要见[本轮记录](evidence/route-a-n2-guest-compute-20261223.json)。

QEMU 须为本仓库对应分支 `a650-n2-guest`（在 `39fbe750a6` 之上，把驱动 `hw_init` 写的 67 个寄存器改为只存储、无效果；此前重放同样的 141 次写，有 69 次以总线错误告终，现为 0 次），并显式打开 `event-ts-reference` 和 `ib-submit-reference`。

**这条路径是模型专用的**，`tb371fc-gpu-model=1` 打开，默认关闭，日志首行写明所跳过的部分：

- 时钟、GMU、GX、DDR 投票、zap 着色器和停顿恢复都没有运行；`sCR0` 由驱动代替固件设置（`0x101`→`0x506`）。
- 中断没有接上，fence 靠轮询。`armcpu_spi_attach` 返回 `0xe00002d8`，因为命令行带 `armcpu-skip-gic=1`，[ArmCpu 不映射 GIC](ROUTE_A_MACOS_KERNEL.md#谁送达中断native-gicv3-的-group-0--fiq)；要接上须走那里的 Group 0 FIQ 路径。N1 要求的 IRQ、mask/clear 和回绕边界都没有因此通过，N1 状态不变。
- 用户进程不是 Metal 客户端，也不是 Apple 的 launchd；没有 `MTLDevice`、IOGPU 或沙盒内的进程。N3 不变。
- 着色器仍是编译器切片产生后写在 `n2.rs` 里的机器码；客户机内没有编译。

重现：先在 `drivers/a650-pm4/ffi` 按 `scripts/route_a_native_adreno.py` 的说明构建静态库，再给 `build_route_a_macos_startup.py --with-launchd` 加上 `--with-native-adreno --adreno-sqe a650_sqe.fw --adreno-encoder liba650_pm4_ffi.a`，其余步骤同[硬件加载器文档](ROUTE_A_TB371FC_HW_LOADER.md)；`drivers/a650-pm4/guest/build.sh client.o` 与 `make_root.py --init client.o` 产生用户进程的根。`pack.py` 须带 `--placeholder-boot-policy`，命令行加 `tb371fc-gpu=11 tb371fc-gpu-model=1 tb371fc-gpu-pool=16`（内核自测再加 `tb371fc-gpu-n2=1`）；`qemu_check.py` 用 `--qemu-arg=-global --qemu-arg=qcom-adreno-a650.event-ts-reference=on` 和 `ib-submit-reference` 打开两项策略。

**仍缺，N2 因此未完成：**

- **blit**：没有编码，也没有执行；QEMU 模型没有 2D 引擎，须先补模型。
- **驱动初始化寄存器**：Mesa 为每个着色器写的 `SP_MODE_CNTL`、`TPL1_MODE_CNTL` 及一次性寄存器没有写；模型不需要它们，不能由此推断实机也不需要。
- **等待与 cache**：A650 上 dispatch 是异步的，写入经过 cache。`CACHE_FLUSH_TS` 确实等待着色器并刷出 UCHE、三个前导事件确实足够，都须在实机上证明；模型结果不能代替。
- **读缓冲区**：`ldib` 须先在模型中实现，再执行带读取的着色器。
- **越界写**：模型对描述符范围外的写报错停机，A650 预期会丢弃该写并照常完成。两者不同，所以由编码器的 `used_bytes` 在提交前拒绝，不得把模型的报错当作实机行为。

寄存器范围：A650 的 `CONST_CONFIG` 为 `0xb987`，`NDRANGE` 为 `0xb990..0xb996`，WGID/LOCALID 为 `0xb997`，WGE 为 `0xb998`、threadsize bit9；bindless 基址须同时写 `0xa9e8` 和 `0xb9c0` 两份。不能复用 A7xx 的 `0xa9cd`/`0xa9d4..0xa9da` 或在 A6xx gen4 才新增的 `0xa9c2`。

模型结果不是物理 GPU、macOS 或 Metal 结果。A650 runtime 支持门仍关闭；PM4 向量、独立 fence 用例或系统 metallib 的 290 次编译也不能代替上述缺项。

### NativeAdreno generation 6 的 fence 合同

固定核查基线为 UniXNU-tb371fc `2ceeb32cbbb153b8a02cf1ac224f2f9b4c063e5b`：

- [`GpuProbe.cpp`](../package/Tb371fcGpu/GpuProbe.cpp) 的 ring/CP 初始化选择 `generation=6`。
- [`NativeAdrenoRing.cpp`](../drivers/Adreno650/NativeAdrenoRing.cpp) 的 `submitFramed()` 经 `emitPrologue()` 发三个单 payload 的 `CP_EVENT_WRITE`（opcode `0x46`）：`0x31`（UCHE invalidate）、`0x18`（CCU depth invalidate）、`0x19`（CCU colour invalidate）。这些不是 timestamp 写回包。
- `emitFramedFence()` 在 generation 6 调用 `emitFence()`。尾部是 **7 个 dword**：Type4 `CP_SCRATCH(2)`/序号，然后 Type7 `CP_EVENT_WRITE` 的 4 个 payload：`0x80000004`、目标地址低 32 位、高 32 位、提交序号。`0x04` 为 A6xx `CACHE_FLUSH_TS`，bit 31 请求中断，不带 A7xx 的 bit 27 `WRITE_ENABLED`。
- 写回地址为 `fence_iova + 4`；`memptrs + 0` 留给 RPTR，`+4` 是完成序号。`observeFence()`/`wait()` 读取该序号，不读 GPU 时钟代替它。发包并更新 WPTR 不代表已经完成。
- QEMU 回归要消费上述真实包形状，经 SQE event 寄存器管线后通过 SMMU 写回同一序号，再更新 IRQ 状态。无效/不可写 IOVA 必须留下错误且不得报告成功完成；仅有 event 寄存器读写测试不足以证明此合同。
- **32 位序号回绕（固定基线的已知阻塞项）**：固定基线的 `seqno_` 在 attach 时初始化为 0，成功提交执行 `*fence=++seqno_`；第 2^32 次成功提交使它从 `UINT32_MAX` 增至 0，仍返回 `kIOReturnSuccess` 和 `fence=0`，违反 nonzero fence 合同——`NativeAdrenoRing.h` 的 `submit()` 注释明确成功返回 nonzero fence value，`NativeAdrenoABI.h` 的 `NativeAdrenoAbiSubmitReply.fence` 注为 "nonzero CP timestamp value"，而 `NativeAdrenoUserClient::submit()` 不检查 0 直接透传。回绕当次 `seqno_==0` 时，任何已发出的非零 fence 都满足 `fence>seqno_`，会被 `wait()`/`observeFence()` 拒绝；`NativeAdrenoSubmit::find()` 忽略 fence 0，`NativeAdrenoSubmit::observeFence()` 又拒绝 0，因此 `retireCompleted()` 无法完成 fence 为 0 的 active job，该 job 持有的 BO 引用不会经正常 retire 路径释放。若 `completed_` 已非零，ring 的 `detach()` 会因 `outstanding()!=0` 返回 busy；即使 ring 的 `outstanding()==0`，`NativeAdrenoSubmit::detach()` 也会因该 active job 返回 busy。故在该 job 仍 active 时，不能靠同一对象的正常 detach/attach 重置序号；这不是对外部销毁并重建整个对象的断言。固定基线的 fence 序号有效期最多为**每次 attach 2^32−1 次成功提交**。本轮只修订文档，不修改固定 ring，也不声称它已被修复；回绕是 N5 持续负载的已知阻塞项，普通连续序号测试和有限时长的持续负载都可能在其到来前通过，不得据此默认该基线可长期运行。
- **回绕策略与完成判定**：目标合同保留 0——成功提交永不返回 `fence=0`。序号计数器到达 `UINT32_MAX` 后，或以明确错误码拒绝后续提交，或跳过 0 继续；拒绝耗尽时，已发出的 `UINT32_MAX` fence 必须仍可等待和 retire，失败提交不得改变 ring/WPTR 或把输出 fence 当作成功值；跳过 0 时，必须用 generation/epoch 或等价机制使回绕前后的 fence 可逐一区分，旧 fence 在新序号下仍可等待、observe 和 retire，不得靠模比较混淆两者。拒绝策略可在排空后重新 attach；跳过策略不得以重新 attach 掩盖旧 fence 的身份丢失。
- **回绕前的资源释放与重新 attach 边界**：在到达回绕边界前，或按拒绝策略到达 `UINT32_MAX` 后计划恢复持续提交时，必须先停止新提交，等待或 observe 全部 outstanding fence，并 retire 全部 active job；只有完成序号已确认且对应 job 已 retire 后，才可释放其 BO/IOVA。重新 attach 前必须同时确认 `NativeAdrenoSubmit::outstanding()==0` 与 ring `outstanding()==0`，再依次 detach/attach；固定基线的 attach 会把 `seqno_` 重置为 0。不得仅凭 WPTR 已推进、GPU I/O 已发出或 fence 0 释放资源。固定基线一旦产生上述 fence 0 job，正常等待/retire/资源释放/重新 attach 链无法排空它，因此该链是目标恢复要求，不是对固定基线回绕后恢复能力的声明。
- **确定性边界验收**：N1/N5 必须包含 `UINT32_MAX→0` 边界测试，并确定性到达边界，例如通过测试钩子把序号计数器预置到边界值，或以缩减位宽的等价测试构建走同一实现路径；具体机制由实现 PR 选择并记录。测试至少覆盖：(1) 从 `UINT32_MAX−1` 成功提交并确认返回非零 `UINT32_MAX`，GPU 写回该值后 `wait()`/`observeFence()`/`retireCompleted()` 均能完成；(2) 下一次提交在拒绝策略下返回约定的非成功错误且不产生成功 fence 0，在跳过策略下返回非零新 fence 且能区分并完成回绕前后的 job；(3) 排空后 BO/IOVA 可释放、两级 outstanding 均为 0，detach/attach 成功且首次提交从非零序号重新开始。不得以实际跑满 2^32 次提交到达边界，也不得以难以测试为由跳过。
- **当前主线已选定策略（PR #142 已合入）**：上述 `2ceeb32c` 旧基线的回绕记录保留为问题基线说明；当前主线已在 [`NativeAdrenoRing::submitWords`](../drivers/Adreno650/NativeAdrenoRing.cpp) 选定耗尽拒绝策略：当 `seqno_ == UINT32_MAX` 时，在触碰 ring 缓冲、WPTR 或发布状态之前直接返回 `kIOReturnNoResources` 并保持 `*fence = 0`、不置 `poisoned_`。主机合同测试 [`tests/test_route_a_native_adreno_fence.py`](../tests/test_route_a_native_adreno_fence.py) 已确定性覆盖最后合法序号 `UINT32_MAX`、耗尽拒绝后无新增 ring 发布副作用、已发出的旧 fence 仍可 `observeFence()`/`wait()` 完成、BO 引用正常 retire 释放以及排空后的 detach/reattach。该测试仅覆盖公开源码的 host 合同；N1 的 QEMU SQE/SMMU 模型路径与 N5 的物理 TB371FC 持续负载预算及排空重连仍须分别独立验收。

A650 首次完整驱动启动仍需 GMU/HFI、SQE 固件、真实资源与中断接线等前提，必须单独取得运行结果。

## 接入门、默认行为与工作边界

- `NativeAdrenoABI` v2 的 BO/IOVA/submit/fence 接口可作为直驱后端；它不是 Apple IOGPU ABI。旧插件用 `0x4147` 打开连接，macOS type 5 的方法和布局需独立核实，不能把两个数字互换作为移植。
- 当前 macOS profile 的 board archive 不包含完整 `Tb371fcGpu` / NativeAdreno 生命周期。后续 ADT 需给出 GPU/GMU/SMMU 节点，以显式开关走完 GMU/SQE/ring/native FIQ；再逐包核对 A6xx 状态、按普通指针 ABI 重建 Metal bundle，并接系统 IR3 缓存。任何真实初始化失败都保留失败，不发布可用 Metal 设备。后续 QuartzCore/CoreImage 覆盖按各自真实输入扩展，不把目前计数当作所有入口已执行。
- Stage 6F 所需的固定 Stage 6E collection/load.bin 与 Stage 6D root/TrustCache/owner manifest/entry 输入门仍按[原说明](ROUTE_A_MACOS_STAGE6F_GPU_CX_DISPLAY_BRIDGE.md)保留。缺失输入时可继续编译器和模型开发，但不记录完整 macOS live boot 已通过。
- paravirtual PCIe / `edu` MSI 工作已随原 owner 的 [PR #130](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/130)合入主线；本轮只协调文档，不接管或重写其内核中断代码和历史证据。`edu` 模拟设备的 MSI 结果不替代板上 SoC A650 IRQ 验收，也不授权启用已停用的 reims/宿主转发路线。
- 开发、构建和 QEMU 仅在当前获准的助手云端或云 CI 执行。PVE 宿主、VM100、CT102 不承担这些任务；云端不可用时保存检查点。物理设备操作需要当前会话的对应授权。

## 性能约束与测量

新状态管理和命令编码优先使用 Rust，Metal Objective-C 与 IOKit C++ 只保留必要 ABI 外壳；已固定的 Mesa NIR/IR3 编译器库按其真实接口复用，不引入 Vulkan runtime。系统 AIR 可预编译，但 cache key 必须绑定芯片、编译器、AIR、函数常量和实际管线条件；cache miss、拒绝与运行时编译分别计数。

IOSurface 页导入、cache coherence、GPU 生命周期和 scanout 完成必须一起验证；统一内存不自动证明零拷贝或一致性。热路径的分配、锁、拷贝次数与排队时间都实际测量。QEMU 用于功能正确性，平板帧时间、CPU/内存占用、功耗及温度由实机单独测量。

## 历史停用方案：metal2vulkan / Turnip 与 reims

以下仅保留 2026-12-09/10 原路线的调查、计数和参考通道记录。此处的 M0/M1/M2/M3 是旧阶段名，“下一步”与运行建议均为当时方案，已不具有现行执行效力；不得据此启用 reims、宿主 API 转发或硬件透传。当前实现顺序以 N0–N5 和本页的全硬件模拟约束为准。旧探针、旧 JSON 与 owner 的 PCIe/MSI 工作不改写为 NativeMetal 结果，旧编译计时也不转用为 A650 性能指标。原文“原则 2/4/5”分别指当时的预翻译、零拷贝和热路径分配/锁约束。

### 历史系统着色器预翻译探针：2026-12-09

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

#### 历史第二步：经运行时和 Turnip 建管线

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
- 已完成（2026-12-24，[回执](evidence/route-a-tb371fc-services-20261224.json)）：先在无加速器时运行一次，留下运行回执，核对读码结论：日志应出现 “Metal device initially absent.”，约 30 秒后 abort。
- 通过：WindowServer 找到 IOMobileFramebuffer 并走到 Metal 设备等待，不在更早的显示路径上失败。

### M1：QEMU 中的加速桌面（2026-12-10 起：原生 A650 模型上的直路驱动）

- 目标改为：我们自己的内核驱动和直路 Metal 驱动，在 tb371fc 机型的原生 A650 模型上让 WindowServer 合成。
- 依次要做的：
  1. ADT 给出 GPU、GMU、SMMU 节点，`drivers/Adreno650` 在 QEMU 里走完 GMU 冷启动、SQE、环、IRQ（经 native FIQ 路径）。
  2. A650 的 PM4 发射器（Rust）和规划器参数，先用 QEMU 模型和 Mesa 的 `cffdump` 逐包核对。
  3. NativeMetal 的 Metal 捆绑包按 Route A 的普通指针 ABI 重建，接上 A650 后端。
  4. 系统 metallib 在镜像构建时直接编成 IR3。
- 通过：Metal 列出这个设备，WindowServer 在其上合成，帧经 QEMU 模型真实执行后出现在显示上。
- **CACHE_FLUSH_TS 节流：固定固件观察、协议假设与模型策略分开记录（2026-12-12 文档接续）。** 本段整合 [UniXNU #145 的固定说明](https://github.com/cyjin-yl/UniXNU-tb371fc/blob/3a9ab33fa829e828f9623f456e88338691063571/docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)与 [QEMU #169 的固定模型说明](https://github.com/cyjin-yl/qemu-tb371fc/blob/16c03139da90adc6fd85069b22ca149084fd8dfe/tb371fc/docs/a650-sqe-event-ts-throttle.md)，不改写原探针或运行证据。历史默认模型曾在公开 SQE 的未知 0x03b 处停下；后续显式参考模型不能将这一历史边界改写成实机寄存器已经测明。
  - **观察 [公开静态报告]：** 固定公开 `a650_sqe.fw` 为 31,964 bytes、版本 `0x016dd112`、SHA-256 `c863ceac3a823af215205d7803776bfdc68098c2c2a5d2fd05b4aa77cd336b4b`。作者在以 `$00` 为基址的控制寄存器访问中定位到唯一的 0x03b 读（PC 0x161）和 0x033 写（PC 0x16e）；已定位的循环在 `((stat >> 12) & 0xf) + ctrl[0x3b] >= 4` 时重复。该例程只有一个直接调用者，返回延迟槽 PC 0x170 设置 EVENT_CMD bit 4，直接调用者随后执行带 TS_WRITE 的时间戳事件；这个已定位的 CACHE_FLUSH_TS 路径按该解码使用 0x1d，而不是 0xd。
  - **静态覆盖边界 [检查器源码与作者报告]：** [外部 QEMU 检查器的固定版本](https://github.com/cyjin-yl/qemu-tb371fc/blob/41f051c6bc3c1bd429a040026764f08ac49b6674/tb371fc/scripts/inspect_a650_sqe_event_ts.py)只在 `$00` 基址控制访问、立即加载 `$addr = 0xe7 << 24` 后的 EVENT_CMD 指令形状、直接调用与相对分支范围内检查。立即数 MOV/OR 形式不证明所有 EVENT_CMD 的完整运行值或全镜像唯一性。固定作者报告列出的 123 处非零基址控制访问，以及取寄存器值的 EVENT_CMD 写入（PC 0x185、0x1ca2、0x1ca8）仍未判定；计算得到的 EVENT_CMD 地址和调用／跳转目标未搜索。这些数量与 PC 引自该报告，本次没有重读固件或复跑检查器。本仓库没有引入这份外部脚本，也不把它当作当前分支已运行的门。
  - **协议假设 [推断]：** 序列与 Mesa 已命名的第三对计数器（0x032 / 0x03a、EVENT_CMD bit 3）相似，支持把 0x033 / 0x03b 解释为第四对时间戳节流计数、由 bit 4 请求退休。这不证明实际硬件队列、递减时刻或复位值。#145 所引用的 2026-10-24 平板模式 9–12 围栏连续完成记录只保留为当时循环没有卡住的历史推断依据，不能单独证明哪个计数器如何回落。
  - **模型策略 [公开模型源码]：** 计数初值取 0；SQE 读取 `CP_SQE_STAT[0x2a]` 时返回整个 32 位零字；带 bit 4 的时间戳只在 DMA 写回成功后递减，失败不递减。已定位的这条固件读取路径使用 15:12 位，其余 28 位仍无硬件依据；零字、复位和退休点都是参考模型策略，不能标成测得的 silicon 行为。
  - **固定作者运行范围 [第三方自述]：** #145 引用的 QEMU `16c03139da90adc6fd85069b22ca149084fd8dfe` 已接入 #143 的原生时间戳路径。作者报告该提交加上述公开固件的一次云端容器运行，三条路径与[该提交的测试源码](https://github.com/cyjin-yl/qemu-tb371fc/blob/16c03139da90adc6fd85069b22ca149084fd8dfe/tb371fc/tests/test_adreno_a650_native_ring_fence.py)对应：
    - driver ring 全部消费，向 IOVA `0x20004` 写入围栏值 `1`，该页其他字节不变，观察 RBBM bit 20 和设备 IRQ 输出。
    - driver 的 `CP_ME_INIT` 加 Rust `a650-pm4` 流全部消费，向同一 IOVA `0x20004` 写入围栏值 `2`，页内其他字节及完成状态的检查相同。
    - 未映射时间戳目标没有围栏写回、没有计数退休，也没有 fence 完成状态（RBBM bit 20）。模型在 CP 故障路径置 `CP_HW_ERROR` bit 9；若对应中断掩码允许，错误仍可拉高设备 IRQ。测试只断言没有 fence 完成中断，不能把它改写为中断线为低。
    - 本轮没有复跑该作者输入，也不将这份报告转为其他组合提交、GIC/native FIQ、整板、物理设备或 macOS 的资格。
  - 本台 SQE 镜像及这些寄存器的物理语义仍未由本片核实。固定镜像的指令形状不能替代另一镜像的身份检查；对另一个镜像使用指令检查器也只是建立其源码分析前提，不产生设备运行资格。
  - `GpuProbe.cpp` 加了默认关闭的 `tb371fc-gpu-sqe=1`（模式 9 及以上）。`NativeAdrenoRing` 的每个 `CP_RB_WPTR` 提交与探针共用同一把 `IOLock`；探针在锁内完成 CP 空闲检查（RPTR = WPTR，RBBM_STATUS 只剩第 0 位）、selector 写入和全部 data 读取，因此提交不能推进 SQE 共用的自动递增索引端口。读法与 Linux v6.12 的 `a6xx_get_indexed_registers` 相同：
    - 启动后、CP_ME_INIT 后、首个 CP_MEM_WRITE 后、secure/CP_NOP 后读第 0x2a 项、PC，以及采样前后 RPTR/WPTR/RBBM；模式 11 及以上每 2 s 再采一次，即使值未变化也记录。非稳定样本标为 `raced`，不作为有效时间序列点；忙时已识别的 0x03b 标为 `unsampled`，不误报为 `unmapped`。
    - 模式 9 在 CP_ME_INIT 后读全部 0x33 项（crashdec：第 0 项是 PC，1–0x20 是 GPR）；模式 10 及以上在 IRQ 初始化后再读一次。模式 9 不承诺第二次转储或 live 采样。
    - 模式 9 在 CP_ME_INIT 后读 `CP_SQE_UCODE_DBG` 第 1、2、3、5、6、7 段的前 0x80 项。只有当唯一一段的第 1、0x10、0x11 项分别匹配同一转储的 RPTR 和 IB1 基址时，才把它登记为控制寄存器镜像；后续样本在锁内读该段偏移 0x3b。否则时间序列明确写 `ctrl3b unmapped`，不把“六个前缀未匹配”写成已证明 A650 不可读。第 0、4 段是微码和跳转表，不读。
  - 为什么这样取：一次平板运行要拿到一组值，而不是一个空闲点，才能分清 0x03b 是常 0、随事件增减，还是尚未建立映射。
  - 还没做：本片对应的平板运行和物理数值核对。空闲读数为 0 只与零值策略相容；非零空闲读数提示相关状态假设需要复核，也不能单独确定复位值。判定复位语义须先确认同一寄存器映射，并有受控复位与采样阶段的证据。既有探针保持默认关闭；显式参考模型的通过不能代替这个缺项，默认未知控制的拒绝边界也不因参考模型而放开。

以下仅保留 reims 参考通道的历史记录。reims 与宿主 Vulkan 等转发通道已经停用，不用于新实验或可选对照；现行约束是 QEMU 模拟设备自身行为，见本页开头与 [跨项目硬件合同](https://github.com/cyjin-yl/qemu-tb371fc/blob/7ea184a08af1d9184811b3979013f68da9827db1/tb371fc/docs/cross-project-hardware-contract.md)。已有 PCIe/MSI 记录仍按各自历史范围保留，不因此变成 A650 或 NativeMetal 的结果。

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

## 来源与固定入口

- NativeMetal AIR→NIR→IR3：[固定基线 e6fc4808](https://github.com/UniXNU/NativeMetal/tree/e6fc48081f8ccf01c17d11fe4aabb98128549158/cpp/air-to-nir)；A650 增量以其独立提交和实际测试为准。
- A650 寄存器表：[表生成器](../scripts/gen_a650_pm4_tables.py)，与 N0 同为固定 Mesa `85fda3b36405bcaea8bffc64aa4f2651dc90770d`。[系统 AIR 探针](../scripts/probe_route_a_air_direct.py)用 Mesa 26.3.1，分别记录。
- NativeAdreno：[固定来源](../upstream/sources.lock.json)、[原始源码摘要](../upstream/source-manifest.json)。
- qemu-tb371fc：[固定基线 b5620e37](https://github.com/cyjin-yl/qemu-tb371fc/tree/b5620e3756b90c91b6a11f00e4906d591116d09a)；模型测试、客户机驱动启动和整机启动分别验收。
- reims-vgpu：https://github.com/steelbrain/reims-vgpu（README、`docs/graphics-kext/design.md`、`docs/qemu.md`）
- metal2vulkan：https://github.com/steelbrain/metal2vulkan
- Metal 注册日志：https://developer.apple.com/forums/thread/679133
- M1 Max 的 `MetalPluginName` 等属性：https://gist.github.com/philipturner/48c72e3fcce0ce9489071eb083a5086e
- QEMU apple-gfx 与 vmapple：https://www.qemu.org/docs/master/system/arm/vmapple.html
- OCLP 补丁说明：https://dortania.github.io/OpenCore-Legacy-Patcher/PATCHEXPLAIN.html
- Turnip 状态：https://www.collabora.com/news-and-blog/news-and-events/mesa-on-android-how-we-brought-turnip,-skiavk,-and-cuttlefish-to-ci.html

## The service on the tablet, 2026-12-30

The kernel with the microSD root and the GPU service (`tb371fc-gpu=12`) starts `launchd` on the tablet. Five seconds later the service reads the clocks and the SMMU:

```
GPUCC cx 00282001>f8282000 hw 80001fe0 gx 00282001 ahb 00000001 smmu 80000000>00000001 gmu 80004ff0
SMMU cr0 00200400 id 4c017e06 20000005 00005511 gfsr 00000000 smr 2 first 0 84010000 s2cr 00020000
```

**First run: the machine stopped there** and the watchdog reset it. `gmu 80004ff0` says that the CX GMU clock is off. The takeover of the SMMU then read two GMU registers, to be sure that the GPU is at rest, before anything had switched that clock on. Such a read never gets an answer, and the core waits for it for ever. QEMU answers it, so no test showed the mistake.

The takeover now runs after the GMU clocks are on, and refuses to read a GMU register otherwise (`gpb_gmu_regs_readable()`). Rule for every new access: check the clock and the power domain of the register's block in the same function that reads it.

**Second run, with that order:** the service took the SMMU over, started the GMU and switched GX on, and the command processor answered:

```
KGSL SMMU takeover 0: cr0 00200400>00201c06, 2 streams cleared, gfsr 00000000
LOAD status 0 phase 8 blocks 16 version 20010008 init 00000100 hfi 00000001 ready 11
GX on perf 1 vote 0 oob 2 gx 000000c0>00000000 gdscr f8222800 rbbm 00000001 gbif halt 0/3 rbbm halt 0/0
CP ok step 7 sqe 31960/0 ring 0 init 0 fence 0/1 write 0 marker a6500c0d | hwcg 0>8aa8aa82 sptp 0>0
```

Then XNU panicked: `Interrupts held disabled timed out: ... >= 625 us`. The next step asks the secure world to verify the zap shader, with interrupts masked, and that takes longer than the limit XNU has for the iPhoneOS platform this kernel is compiled for. `scmCall()` now calls `ml_irq_debug_abandon()`, XNU's own way to say that a masked section is long on purpose. The images also set the limit that the same file has for macOS, `ml-timeout-interrupt-masked=35500000000`. The argument is in picoseconds, although the constant in the source is in ticks: `0xd0000` became 1 us and the next start panicked at the first timer interrupt.

**Third run:** the zap shader took 11 ms in the secure world and the GPU left secure mode; user space (`launchd`, a shell, ten heartbeats) ran to its end beside it. The GPU's interrupt was the next stop:

```
ZAP ok step 7 init 0/0 mem 0/0 auth 0/0 resumes 0 ms 11/0/0 phdrs 3 reloc 1 span 1000 secure 0
IRQ attach e00002d8 readback 0 router ffffffffffffffff count 0>0 nop fence 1 seen 00000000 status now 00100000
```

`e00002d8` is ArmCpu's answer with `armcpu-skip-gic=1`: it does not map the GIC. The service then sets SPI 300 up in the distributor itself and takes XNU's SPI hook. `sleh_irq_gic_group1()` now hands SPIs to that hook too, because on the tablet Group 0 belongs to EL3 and the interrupt arrives as a Group 1 IRQ.

On the QEMU board (EL3 owns Group 0, `sdrun.py --pcie-gpu`) this gives `IRQ attach 0 readback 1000 router 0 count 1>2`, and the service publishes (`PUBLISH ok`). That run used `tb371fc-gpu-model=1`, so it proves the interrupt path and not the GPU's power-up.

**Fourth run, on the tablet: the service is up.** No model mode, the GPU's own power-up from the first step to the last:

```
ZAP ok step 7 init 0/0 mem 0/0 auth 0/0 resumes 0 ms 11/0/0
IRQ attach 0 readback 1000 router 0 count 1>2 nop fence 1 seen 00100000 status now 00000000 masked 0
PUBLISH ok submit 0 timer 0 publish 0 | uc 36/36 first 0 at 0 cpumap 0 | rounds 4 4
METAL macOS accelerator: 0
SUBT n2 us check 0 sweep 1 wc 1 pub 8 tlb 0 ring 11 | mt 60 112MB 5ms
```

The interrupt arrives, the user client passes its 36 calls in two rounds, and macOS's accelerator class is published (0 is success). The GPU ran at 305 MHz (`tb371fc-gpu-perf=1`) and there was no fault or timeout. This is the service and its self-test. No Metal program has run on the tablet yet, and there is no performance figure.

**Screenshots from the tablet.** `tb371fc-display-shot=SECONDS` sends the panel's content over the USB console at half size every so often. `scripts/route_a_first_light/console_shot.py LOG PREFIX` takes the pictures out of the recorded log and writes PNG files. The record must come from a raw terminal, byte for byte.

**The login screen on the tablet (2026-12-30).** With the GPU service on, the desktop root (`macos-desktop.img`) starts from the microSD card. `launchd`, `securityd`, `cfprefsd`, `runningboardd`, `hidd` and the others are up within a minute, and the machine ran for its full 900 s without a panic. WindowServer takes the panel over 62 s after the start. The picture then stays black, until macOS's login screen appears in the 13th picture (one a minute): the account's image, the password field, the clock and the menu bar. The background and the account's image are right, but text and the password field have wrong colours in blocks of 16x4 pixels. Without `tb371fc-gpu` the same root shows only the console text for all of its 900 s.

![macOS login screen on the TB371FC](images/tb371fc-macos-login-2026-12-30.png)

**Cause of the wrong blocks.** 16x4 pixels is one UBWC block of a 32-bit colour. NativeMetal compresses the GPU's private textures, which are the off-screen layers that hold text and rounded fields. On A6xx, `RB_RENDER_CNTL` has to name the targets with a flag buffer (`FLAG_MRTS`, `FLAG_DEPTH`; Mesa's `tu6_emit_render_cntl<A6XX>`). A7xx has no such bits, and our A650 emitter, which comes from NativeMetal's A740 emitter, left them at 0. The render unit then writes pixels but not their flags, and the texture unit reads the pixels by the old flags. The emitter now sets both. The QEMU model accepted the missing bits, so the fault did not show there. It now refuses a target that has a flag buffer without `FLAG_MRTS`. With the new driver the tablet's login screen is clean:

![macOS login screen on the TB371FC, UBWC fixed](images/tb371fc-macos-login-ubwc-2026-12-30.png)

The question marks in place of the clock are a font that this root does not have.

**Why it takes 13 minutes.** Not settled. Two things are known.

- *The copy to the panel.* `first-light-profile=SECONDS` prints what every processor was doing. One processor ran XNU, and from the first frame on it spent nearly all its time in the display service's copy: WindowServer shows a frame at every refresh, and each one is 43 MB read from uncached memory. The service now skips a frame whose surfaces, lock seeds and GPU work count did not change, and converts eight pixels at a time. On the tablet the profile then shows the processor idle after two minutes.
- *A wait.* That did not bring the login screen forward. With the copy gone the picture was still black after nine minutes, with an idle processor and no card reads. In the run before it, loginwindow became active at 740 s, about ten minutes after `storagekitd` first ended. So the ten minutes look like a time limit in a program that waits for `storagekitd`; which one, and why the daemon ends, is open.

An earlier version of this page blamed slow card reads. They were a result of the busy processor.

**The log after WindowServer starts.** XNU's video console stops all kernel output when graphics take the panel (`disableConsoleOutput`), also for the USB console. The first-light code now stops only the text on the panel.

## The login screen from the microSD root, 2026-12-30

In QEMU's board model, a kernel with the microSD root, the display service and the desktop root (a 2.8 GB file on the card's first partition, given by its LBA) shows macOS's login window with a user and the password field. It took about 45 minutes of QEMU time; the first blue frame came after 40. The test used `tb371fc-display=0x04000300`, the top left 1024x768 of the panel, because the model draws every pixel in software. `tb371fc-display=1` uses the whole panel.
