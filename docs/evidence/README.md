# 路线 A 证据索引

本目录保存可公开、可追溯的结果摘要。系统二进制和原始私有日志不在仓库分发。文件名日期是该次记录日期，不代表之后所有改动都已重新执行相同测试。

## 平板真机运行 Apple launchd 与 bash（独立复核）：2026-12-30

[本条记录](route-a-tb371fc-launchd-tablet-20261230.json)由另一会话重跑 2026-12-27 报告里的 `xnu-p2e-launchd-md0-v3` 镜像，并完整录下 USB 串口（59,657 字节）。零刷写，从 Fedora 经启动菜单 kexec。Darwin 25.5.0 挂载 APFS 内存盘，`launchd` 启动，`uname`、`id`、`ls`、`bash` 正常运行，十次心跳完成，脚本以 0 退出，日志里没有 panic。之后平板复位；复位原因没有读取，面板没有录像。不涉及存储、图形、多核或桌面。

## 平板首次点亮：2026-12-26 报告的一次真机运行，未复核：2026-12-30 记录

[本条记录](route-a-tb371fc-first-light-tablet-20261226.json)只转述协调方 2026-12-26 记忆条目里的一次零刷写启动：23:45 CST，经 `bootmenu.once` 与 kexec 从启动菜单启动，面板点亮，APSS 看门狗复位后回到 Android 14，`misc` 已清。条目没有说明用的是哪个镜像、看到了哪些色带和色块、面板是否出现 `image4 interface not available`，也没有录屏、卡上日志或 bootreason。2026-12-30 平板不可达，只读复核没有执行；同日另一 worker 经同一 relay 读到的 `/sys/firmware/fdt` 与 qemu-tb371fc 记录的原生 Android 设备树大小和摘要一致。[手册](../ROUTE_A_TB371FC_FIRST_LIGHT.md)里各表仍是 QEMU 结果。

## 客户机提交 A650 compute 作业（仅 QEMU 模型）：2026-12-23

[本轮记录](route-a-n2-guest-compute-20261223.json)把 NativeAdreno 链接进由公开 XNU 源码构建的内核（Darwin 25.5.0，配 26C5035r 的 Apple kext）。内核客户端和自有的 PID 1 用户进程各自分配、映射、编码、提交、等待并回读，128 个字全部正确，其余 896 个字未变。只读输出、未映射描述符和关闭任一模型策略时，作业都不完成。这是跳过时钟、GMU、GX、zap 和中断的模型专用路径，fence 靠轮询。没有 blit、没有 Metal，也没有在平板上运行，N2 仍未完成。步骤见[计划](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md#客户机提交2026-12-23本地-qemu-运行不是-ci)。

## 平板首次点亮镜像（仅 QEMU）：2026-12-22

[从启动菜单启动的记录](route-a-tb371fc-first-light-kexec-20261222.json)对应同一[手册](../ROUTE_A_TB371FC_FIRST_LIGHT.md)的第二版镜像：Linux 7.3.10、真实的 `tb-bootmenu`、exFAT 卡、kexec、XNU 预期的 panic、看门狗复位，再回到菜单；另有强制卡死、Linux 关机时卡死或崩溃，以及 `arm_vm_init` 内 panic 的运行。只在 QEMU 上运行，没有在平板上运行。

[第一版镜像的记录](route-a-tb371fc-first-light-20261222.json)对应[首次点亮手册](../ROUTE_A_TB371FC_FIRST_LIGHT.md)。镜像写入 `recovery_a`，从 EL1、`0xa0080000` 进入，GIC 有两个安全状态。启动到预期的 Image4 panic 后，看门狗在 33 秒时复位；强制卡死和载荷损坏的运行也都由看门狗复位。面板色块、文字和复位用时是证据来源；此前两次测量显示平板复位后 RAM 内容不保留，所以 RAM 日志不可依赖。没有在平板上运行。

## 硬件装载器运行 Apple dyld 与 launchd（仅 QEMU）：2026-12-22

[本轮记录](route-a-tb371fc-hw-loader-launchd-20261222.json)把装载地址移到 XNU 内存窗口之上的 `0x140000000`，因此可以放下 64 MiB 根卷。Apple 的 dyld 和 launchd 以 PID 1 运行，launchd 经 xpcproxy 启动 `id`、`uname`、`sysctl`、`ls`，全部以 0 退出，最终配置重复 6 次均通过，没有使用调试器。去掉启动策略节点时，Apple 的 Image4 kext 会 panic。这些 Apple 程序经 Sosetta 转换并重新 ad-hoc 签名；AES 加速器、启动清单摘要和 trust cache 都是替代品。没有验证任何 Image4 签名，没有运行 Apple 守护进程，也没有在平板上运行。步骤见[装载器说明](../ROUTE_A_TB371FC_HW_LOADER.md#apples-dyld-and-launchd-qemu-only-2026-12-22)。

## 硬件装载器挂载根卷并运行自有 init（仅 QEMU）：2026-12-22

[本轮记录](route-a-tb371fc-hw-loader-root-20261222.json)给 kexec 装载器加上自有 APFS RAMDisk 根卷和 trust cache。内核挂载根卷，项目自己的静态 init 以 PID 1 在 EL0 运行，最终配置重复 4 次均通过。缺少 PAN 增量时，第一次系统调用会无限缺页。trust cache 换成别的摘要时，AMFI 拒绝该 init。这个 init 不是 Apple launchd，没有运行任何 Apple 用户态，也没有在平板上运行。步骤见[装载器说明](../ROUTE_A_TB371FC_HW_LOADER.md#root-and-owned-pid-1-qemu-only-2026-12-22)。

## 硬件装载器越过 Image4（仅 QEMU）：2026-12-22

[本轮记录](route-a-tb371fc-hw-loader-image4-20261222.json)把既有 fileset 路线产出的普通指针集合交给 kexec 装载器，在 QEMU `tb371fc` 上运行。原停点 `image4 interface not available` 已越过；加入 `com.apple.kec.pthread` 并在首亮 ADT 声明无 CTRR 后，内核无 panic 地走到等待根设备。只证明 provider 注册和初始化控制流：没有验证任何 Image4 签名或 trust cache，没有挂载根卷，没有在平板上运行。步骤见 [装载器说明](../ROUTE_A_TB371FC_HW_LOADER.md)。

## TB371FC SQE 探针续修：2026-12-11

[本轮记录](tb371fc-sqe-probe-followup-20261211.json)只做 host-only fake-window 和静态检查：提交与索引采样共用驱动自有锁，live 记录 PC 与采样前后 RPTR/WPTR/RBBM，唯一 RPTR/IB1 匹配后才采集控制寄存器 0x03b，模式 9/10/11 的转储与 live 合同已收紧。C++14/C++17 fake-window 回归、仓库清单和 catalog 检查通过；没有构建平板内核、没有实机寄存器操作，也没有取得 A650 的 0x03b 实值。

## 更正：新 fileset 准入下的 MSI 启动记录：2026-12-10

[更正记录](route-a-macos27-vma2-m1-msi-fiq-admission-correction-20261210.json)修正下一节所述记录中的三处说法。仓库 owner 在审阅 #135 时要求先改再合并，但 #135 在这条审阅之后被合入了，没有等它。原记录保持合入时的原样，更正写在这份新文件里：

- **b11 的来源。** b11 是同一源码和构建的启动基线，在 #131 之前记录；它的 native 内核在 #131 的复核里没有通过。这一构建的产物第一次通过 fileset 准入，就是 b12 这条链，而不是把以前通过准入的内核再准入一次。
- **准入仍有未解决的缺口。** 生成该记录的准入代码（tree `65a4a1a1`）会放行 owner 在 #134 独立审阅中报告的 5 个合成用例：改字节的板级归档、别处同名的 `sleh.o`、缺控制器被当作 `none`、控制器本地定义 hook、未对齐的 hook。所以该记录只说明诚实的 b12 产物能通过这套准入，不说明准入已完整。修复在 #137。
- **command line。** 两次实际传给内核的字符串相同：probe 对 native GICv3 profile 会追加 `armcpu-skip-gic=1`，两次的 `boot-args.bin` 字节相同。b11 的记录写的是追加前的参数，b12 的记录写的是实际值，所以两份记录不一致。

## macOS 27 vma2 M1：新 fileset 准入下的同一 MSI 启动：2026-12-10

[本轮记录](route-a-macos27-vma2-m1-msi-fiq-admission-20261210.json)用 #134 的准入（接续 #131，合入 `c0b6a60`）从 build 029 重跑整条链：runtime → platform → crypto → startup → native relink → fileset，六步都完成。

- 准入从实际链接的 `route_a_gic_spi.cpp.o` 判定后端为 `native-gicv3-fiq`，提供者是内核自己的 `sleh.o`。startup 链接、带 fileset 元数据的 native relink（构造表是 chained 指针）和 `admit_native` 三处都通过。改动前，#131 的 native relink 复核在同一内核上会失败。
- 以和 b11 相同的选项启动 b12，结果一致：INTID 928 是 Group 0 边沿，`raise 0x1: delivered 1`，`replay proven`；仍停在缺 pthread kext 的停点。
- 重建产物的哈希和 b11 不同（源码与 build 相同），原因没有分析。ArmCpu 后端只有合成 fixture 覆盖，没有在真实构建上证明。

## macOS 27 vma2 M1：MSI 经 native GICv3 的 Group 0 FIQ 送达：2026-12-10

[本轮记录](route-a-macos27-vma2-m1-msi-fiq-boot-20261210.json)是启动 b10 和 b11，都打开内核的 MSI 自检（`route-a-msi-selftest=1`），端点仍是 QEMU 的 `edu`。b10 的控制器还走 ArmCpu 的 SPI 路径：BAR 访问正常（标识寄存器读到 `0x010000ed`，写入的存活值能读回），但 native GICv3 下 ArmCpu 不接管 GIC，挂接 INTID 928 时返回 `kIOReturnNotReady`，MSI 没有送达。b11 的内核在干净提交 `da770c4` 上构建（build 029），控制器把自己的 SPI 配成 Group 0 边沿，由构建修补 `native-gicv3-fiq-spi` 让 `sleh_fiq` 分发 INTID 32–1019。日志表明：MSI 送达一次；向量被软禁用时再触发，边沿确实到达控制器（软禁用计数增加），没有送达，挂起等待重放；重新使能后重放送达，状态寄存器读到 `0x2`，自检报告 `replay proven`。电平触发、共享中断、其他 CPU、GPU 自己的中断（GIC 输入 300）和用户态都未证明；内核照旧停在缺 pthread kext 的停点。没有提交任何 Apple 二进制。

## macOS 27 vma2 M1：半虚拟 PCIe 通道挂上 edu 端点：2026-12-10

[本轮记录](route-a-macos27-vma2-m1-pcie-endpoint-boot-20261210.json)是启动 b9 和 b9l。fileset 与 b8 相同，QEMU 在 00:01.0 挂上自带的 `edu` 测试设备（`--paravirt-pcie-endpoint edu`）；b9l 加了 `pci_log=0x211`，让配置器记录主机桥窗口和 BAR 分配。从消息缓冲读出的日志表明：`AppleVirtualPlatformPCIE` 把 `/pv-io/pcie` 的两条 `ranges` 都交给 `IOPCIConfigurator`，成为 MEM 资源；配置器在 0:1:0 找到 1234:11e8，测得 BAR0 为 1 MiB，放在第一个 1:1 窗口的 `0x70000000`，读回值相同，并发布 `pci1234,11e8`。命令寄存器保持 0，因为 fileset 里没有匹配它的驱动，没人打开 Memory Space；QEMU monitor 的 "not mapped" 与此一致。之后内核照旧停在 pthread 停点。BAR 访问、MSI 送达和重放路径仍未证明；没有提交任何 Apple 二进制。

## macOS 27 vma2 M1：GIC SPI 控制器接管 `/pv-io/gic` 后的启动：2026-12-10

[本轮记录](route-a-macos27-vma2-m1-gic-spi-boot-20261210.json)是启动 b8：根换成 AppleImage4、AMFI 和 AppleVirtualPlatform（不再有 `AppleARMGIC`，闭包 32 个成员），内核在提交 `2e5dcc3` 构建，含软禁用边沿的重放。内核日志由探针的 `--read-msgbuf` 在调试停点从 XNU 的消息缓冲读出：平台专家把 `RouteAGicSpiController` 注册在 `/pv-io/gic` 的名字下，`AppleVirtualPlatformPCIE` 启动，`IOPCIConfigurator` 扫描 ECAM，找到并发布 QEMU GPEX 主机功能（1b36:0008）；之后内核走完 BSD 初始化，停在 fileset 不含 pthread kext 时已知的停点。总线上没有端点，所以 MSI 送达、重放路径和 reims 设备都未证明；没有提交任何 Apple 二进制。

## macOS 27 vma2 M1 fileset 在 QEMU tb371fc 上启动：2026-12-10

[本轮记录](route-a-macos27-vma2-m1-qemu-boot-20261210.json)把 M1 fileset 放到 QEMU tb371fc（`paravirt-pcie=on`，板级参考设备全开）上启动，三次都以内核 panic 结束，从调试快照读出原因。第一次：`AppleARMGIC` 要求 CPU 拓扑 ABI 版本 3，内核是 2，于是按发布内核的解析函数补上 v3 布局。第二次：拓扑通过，`AppleVirtualPlatformPCIEMSIController::init` 读不到 OSSymbol 形式的 `InterruptControllerName`，于是让平台专家像 `AppleARMPE` 那样生成它。第三次：`AppleARMGIC` 要把自己挂到平台中断控制器下，而我们的 `ArmCpu` 已经独占 IRQ 路径；记录写明这个设计问题和两个候选方案。PCIe 枚举、MSI 和用户态都未证明；没有提交任何 Apple 二进制。

## macOS 27 vma2 M1 fileset 发射与装载：2026-12-10

[本轮记录](route-a-macos27-vma2-m1-fileset-20261210.json)在同一容器里，用本地原生内核 `ee4d44cf…` 和 vma2 发射 M1 通道的 fileset（根：AppleImage4、AMFI 早期初始化、AppleARMGIC、AppleVirtualPlatform；闭包 43 个成员）。原生 `__TEXT` 放不进 vma2 `__PRELINK_TEXT` 的任何空洞，所以 `emit` 在其开头开出 `0x7c000` 字节的间隔：根头不动，其后全部平移，指令不变，693,175 个链式指针在新地址读回新目标。名字映射完整，0 个认证指针，最终 HMAC 通过，生产 DarwinBoot 拷贝循环装载成功。内核启动和 PCIe 枚举都未证明；没有提交任何 Apple 二进制。

## macOS 27 原生内核本地全链与 vma2 M1 发射尝试：2026-12-10

[本轮记录](route-a-macos27-local-native-chain-20261210.json)在云会话的隔离容器里，从固定 LLVM 提交起跑完公开流水线：prepare（131 个补丁，inventory `86d4883b…`）、XNU 构建（1,107 个对象，0 个未定义符号）、runtime、平台、CoreCrypto（529 个单元）、startup（OSKext、stack、VM hint）和 fileset 元数据重链接，最终原生内核 `ee4d44cf…`。本机 Clang 摘要与历史不同，记录说明原因，并证明 Stage 6F 的三份 recipe 去掉三个板级宏、换回历史路径后与历史摘要逐字节相同。随后的 vma2 M1 fileset 发射失败在 `__PRELINK_TEXT` 布局空间，记录了空洞大小和下一步。内核启动、M1 fileset 和历史内核字节复现都未证明；没有提交任何 Apple 二进制。

## macOS 27 Stage 6F Crater 云端重建：2026-12-10

[本轮记录](route-a-macos27-stage6f-cloud-rebuild-20261210.json)绑定 Crater 作业 `sg-jincy26-261210-a8ec9` 的 preparation、staging 和两次完整内核构建。source inventory、board archive 与 bootstrap stub archive 匹配历史；026/027 均完成 1,107 个对象、最终链接和 undefined-symbol 检查，但最终内核 SHA-256 都不等于历史固定值。重算确认 026/027 的 1,088 行 link filelist 逐字节相同，因为 026 的 `work-007` 目录在构建后被改名、027 又在原路径重建；027 的 board/bootstrap archive 也与 026/历史一致。978 个 ios-obj `*.o` 的逐项比较确认两次构建只有 `version.o` 的构建时间戳不同，但不覆盖 `.cpo`、archive 或其他链接输入。一次删除版本对象和内核输出后的固定时间戳增量 make 日志记录了实际 `CC`/`LD`/`STRIP` 并得到相同 027 SHA；这只是单次观察，不是 no-op、独立 clean build 或普遍确定性结论。捕获 argv 的独立重链未能复现，时间戳搜索因此未被计作历史复现证据。记录分别注明 clang 24.0.0git 跨编译器与实际 LLVM 23.1.6 `llvm-ar`，没有把不同版本混称。固定 Stage 6D 三件套及完整 pack 重建入口仍缺，live boot 未执行；SMMU clock 与 Adreno/DPU/DSC 像素通路保持未验证。

## macOS 27 Stage 6F profile 接线与内核符号：2026-12-10

[本轮记录](route-a-macos27-stage6f-profile-wiring-20261210.json)绑定 131 个准备补丁、14 个 source overlays、6 个 board provider translation unit 和真实 staged build。VM100 本地 NVMe 以 `-j8` 完成 1,107 个对象的构建；正式 `libRouteATb371fcBoardHw.a` 进入最终链接，两个 unstripped 内核均定义 `RouteATb371fcBoardHwInitialize`、`RouteATb371fcBoardHwRefreshLive`、`sysctl__hw_tb371fc` 及其 startup constructor。先前 `work-006` 因固定构建器的 source-corecrypto 条件未消费额外链接输入而失败，已保留且不计为成功；`work-007` 通过只修改 XNU 链接配方的固定摘要修复完成，pinned UniXNU 构建脚本未改。该结果不覆盖 live boot、SMMU clock、Adreno/DPU/DSC 像素通路或完整内核指令集审计。

## macOS 27 Stage 6F 裸机 CX/GDSCR 探针：2026-12-09

[本轮记录](route-a-macos27-stage6f-cx-probe-20261209.json)使用 QEMU PR #132 的 CI artifact，在 CT102 只运行已构建的二进制。裸机 guest 完成 RPMh `res.cx.lvl` 1→0→1 和 CX GDSCR on/off/final-on，最终 vote=1、GDSCR=`0x80000000`、completion words 为 `0x53544136 0x00000046`，QEMU exit 0。正确 write msgid 为 `0x10008`（`MSG_WRITE` 是 bit 16）；错误的 `0x108` 曾被 QEMU 拒绝。该成功不覆盖 GPUCC SMMU CBCR、XNU Stage 6F live boot、Adreno 执行或 DPU/DSC 像素输出；这些仍为未验证。

## 完整缓存离线产物与原 FIPS 失败保留：2026-12-04

[真实全量回执](sosetta-cache-fips-preservation-20261204.json)绑定 `d34fa44` 和实际 CLI：完整 iPadOS 24A446 输入的 **4,654 映像、78 文件、5,945,524,224 B** 全部处理，68 文件转换、10 文件原样补齐。转换 **exit 0 / 1,083.599 秒**；独立 Python 验收 **exit 0 / 298.795 秒**，重新计算全部输入 hash、全部输出摘要与 **362,125 个代码页**。实际有 **32,403,094 处 PAuth、10,044 处 stub、1,432 处跳岛**，不可变输入的跨映像边和直接 stub 代码证明全部闭合。

此轮显式选择 `--preserve-unsealed-fips` 和 `--leave-unproven-pac`。主 CoreCrypto 的有效合同正常重封；两个精确身份的变体保留原 seal/header 和实际消费者 HMAC 失败，未关闭或伪造自检。另有 **1,509,280 处 retained** 和一个未证明 PAC 形字原样保留。完整文件集合、FIPS 自检、native runtime 和 OS boot 是不同资格；本次没有执行 Apple 程序，也没有处理 macOS 完整缓存。[策略与来源](../SOSETTA_FIPS_POLICY.md)、[独立验收器](sosetta-unsealed-fips-20261204-verify.py)可复查全部合同。转换最初使用有界后台进程，之后独立验收在真正的 tmux 前台执行；回执如实区分，没有用观察窗口代替执行证明。

## macOS PFZ 的原始／Armv8-A／reservation 丢失执行：2026-12-04

[执行回执](route-a-macos-pfz-20261204.json)使用同一固定公开 XNU 源码的完整 FIFO private/public 函数。原始 `CASA` 在 Cortex-A76、单次 `LDAXR/STXR` 修复在无 LSE 的 Cortex-A57 各完成 **2,620 项检查**；第三组在真实 `STXR` 前有界注入 `CLREX`，完成 **2,635 项检查**。覆盖 FIFO、空队列、已占锁、NZCV/x15、reservation 清理、公开外层重试及延迟抢占路径。PFZ 内不新增后向分支。

适配器只转换 ELF/Mach-O 包装和栈宏，并以可计数的测试替身代替 `pfz_exit` trap；第三组强制失败不进入生产补丁。该场景走锁可用时的外层短重试，没有执行 WFE/backoff 等待分支，不证明真实调度、并发压力、EL0 权限或 macOS 启动。第一轮 QEMU 因默认 NIC 缺少 ROM 未执行 guest，修复为 `-nic none` 后在新目录完成；首次失败保留。[可复现入口](../../scripts/route_a_macos_pfz_probe/README.md)。

## macOS 独立 bootstrap 实际构建：2026-12-04

[三轮真实回执](route-a-macos-bootstrap-20261204.json)固定执行源 `ad32ba5` 加两份有 SHA-256 的修复。第一轮独立生成 **993 个对象**，在两条 PFZ `CASA` 因基础 Armv8-A 无 LSE 而失败；第二轮修复 PFZ 后生成 **1,107 个对象**和 link filelist，实际链接只剩三个可选 owner/trace 符号未解析；第三轮保持授权默认拒绝和显式 trace 选择后 **exit 0**。两份候选字节相同：**22,559,808 B**，SHA-256 `03ea7d003a9e272afc10b9fc3719b3c82d5df168f702ec29be170d194ddc6b37`，普通 ARM64 subtype 0、`MH_EXECUTE`，实际 `nm -u` 均为空且 exit 0。

所有对象来自本轮独立 macOS 源码与真实 `XNU_TARGET_OS_OSX` 参数，未混入旧 iOS 内核对象；macOS KPI 与上游 iOS-platform kernel 三元组分别核验。前两次失败及其日志摘要原样保留。该 bootstrap 尚未选择 PACGA/Rust FFI、source-CoreCrypto/PRNG 和完整板级 providers，尚未执行候选或 Apple 用户空间。[配置、修复语义与测试边界](../ROUTE_A_MACOS_KERNEL.md)。

后续的[macOS runtime 独立补链](route-a-macos-runtime-link-20261204.json)先按真实 make 配方恢复相同源码版本环境及输出 basename，要求原 bootstrap 全文件 SHA 完全一致；没有屏蔽或手工改写 UUID。此前缺失 source-version 环境和不同输出文件名导致的两次真实拒绝保留。随后从 macOS 自己的 recipes 重编 `status`/`sleh`/`locore`，实际启用两项 runtime 宏，149 项 assym 不变，普通 archive 索引载入两份 Rust member；新候选 **22,646,008 B、0 未定义符号**，严格 `pacga.runtime_kernel()` 验收通过。该候选仍未选择 source-CoreCrypto/PRNG，boot key 前置、完整板级 providers、实际 macOS 异常路径和启动均未获资格。

## PACGA 复合身份修复与重新回放：2026-12-04

[新身份修复回执](sosetta-pacga-runtime-identity-fix-20261204.json)实际调用冻结源码的 `runtime_kernel()`，确认初次 generic 和 board 候选均因描述符使用单个 header 摘要而被拒绝。执行器改为从指定 Git commit 的合同模块、XNU commit 和三份实现来源计算复合身份，编译后严格验收实际 Mach-O；集合生成前再次执行同一检查。新板级候选 SHA-256 为 `db834cee9a89f224c037a1a951ee5a64ea0833685a3bf4139c23025a647c7ecb`，**22,979,360 B、0 未定义符号**，严格身份通过，149 项 assym 不变。新旧三个可执行候选区域共 **9,158,744 B** 逐字节相同。

新的集合/加载映像重新生成并验收；新回放实际记录 **54-case 完成行和 37 条 PID1 心跳**，413 个冻结输入不变，QEMU 运行及清理 **301.511218 秒**、exit 0、已回收且无所属余留进程。通用 adapter 保留 **exit 1 / failed**，外层为 snapshot 不完整，内层为 debugger 入口等待超时，入口和寄存器捕获均为 false。严格身份返回仍不宣称 runtime boot；新 Rust trap 覆盖、完整寄存器链、Apple 用户空间和物理启动未获资格。[错误原因、实际正负例与新回放](../sosetta-pacga-runtime-identity-fix-20261204.md)。

## 当前线程字段的初次 XNU 重建与板级回放：2026-12-04

[构建回执](sosetta-xnu-thread-refresh-20261204.json)及[解释](../sosetta-xnu-thread-refresh-20261204.md)记录实际刷新 headers、重新生成并比较 **149 项 assym 定义**、重编受影响 C/汇编，以及修复跨 archive member 的全局符号排序。普通 archive 查找提取真实 Rust 库，不用 force-load 掩盖索引问题；通用与板级候选均无未定义符号，板级候选 **22,979,360 B**。新 fileset、loader 和自写 PID1 回放分别绑定自己的输入，不把 Apple launchd、新 Rust trap 全覆盖或物理启动标为通过。

新 fileset 的 **23 项 provider 闭包检查**、9 项 imports、190 个 vtable slots、两份最终 FIPS HMAC 与实际 DarwinBoot copy-loop 均通过。使用新加载映像运行签名的自写 PID1，串口有 **54-case 完成行及 40 条 PID1 心跳**；413 个冻结输入事后不变，QEMU 运行及清理共 301.233 秒，子进程已回收。通用诊断 adapter 仍为 **exit 1 / failed**：预设 panic debugger 入口等待超时，没有取得要求的 snapshot。这个失败和有限的实际程序输出同时保留；专用 PACGA 完整寄存器观察器也未为新链接重新授予资格。

这是身份修正前的实际链接和回放事实。后续严格 PACGA 准入拒绝这些初次内核，不能因上述符号存在或串口输出就记为 ABI 身份通过；修正后的新候选及 37 条心跳见前节。原 JSON 的 16,935 字节和 SHA-256 `3fccfcc77ac20d7108dcecc8c6191ab6d2e433c403e497e48ab93fd15bc3b53e` 均保留，未把旧输出改记为新候选。

## 平板只读引导状态：2026-12-04

[状态记录](tb371fc-boot-state-observation-20261204.json)来自在线 TB371FC 的 Android 属性：`flash.locked=1`、`vbmeta.device_state=locked`、verified boot 为 green。没有读取设备序列号，也没有执行 fastboot 查询、重启、解锁或刷写；这里只说明 Android 报告的状态，不据此推断一条可用的 XNU 实机入口。

## 平板引导状态复查：2026-12-16

[复查记录](tb371fc-boot-state-observation-20261216.json)：owner 在场并允许进入 fastboot。Android 现在报告 `flash.locked=0`、`vbmeta.device_state=unlocked`、verified boot 为 orange；`fastboot getvar all` 为 `unlocked:yes`，当前 slot `a`，slot B 标记 `unbootable:yes`。用只含头部、kernel 和 ramdisk 大小都为 0 的 4 KiB 镜像探测，`fastboot boot` 返回 `unknown command`：ABL 在解锁后仍然没有 RAM 启动命令。没有刷写或擦除任何分区，也没有读取序列号。12-04 的 locked/green 记录保留为当时的观察。

## Stub 所有权与重复处理：2026-12-04

[新增真实回执](sosetta-cache-stub-replay-20261204.json)绑定 `ad32ba5` 的 CLI，使用原始 24A446 缓存，只选择 `libSystem.B.dylib` 并处理全部全局 stub 岛区。首次转换返回 **exit 0，34 个 stub 文件、10,044 处改写**；[独立 Python 验收器](sosetta-cache-stub-replay-20261204-verify.py)从原文件重建所有预期指令和 CodeDirectory 哈希，确认输出逐字节一致并复核 **589 个代码页**。将输出覆盖到只读输入视图后再次运行同一选择，返回 **exit 0、0 处 stub 改写**，报告中的原认证入口全部变为已识别的普通 `br` 入口。

此次修复同时要求 stub 映射为 RX、入口对齐且不覆盖任何映像或缓存元数据；三项可复现回归覆盖可写映射、未选映像所有权和重复转换。真实回执仅证明上述 stub 文件，不重算全部 78 个输入 hash，不代表完整映像转换、macOS 用户空间或设备启动。两个 crypto 变体的显式保留策略单独见 [FIPS 策略与源码依据](../SOSETTA_FIPS_POLICY.md)。

## VirtualMac 内核里接管 vmapple 式 PCIe 与 MSI 的驱动：2026-12-10

[本轮记录](route-a-macos27-vma2-pcie-msi-20261210.json)读的是同一 `26C5035r` IPSW 里的 `kernelcache.release.vma2`。它按 HTTP Range 取出该成员，核对 CRC 后解出 LZFSE；原件留在仓库之外。[探针](../../scripts/probe_route_a_vma2_pcie.py)从输入重新推出每一条结论，有一条不成立就失败：

- fileset 里有 `AppleARMGIC`、`AppleVirtualPlatform`、`IOPCIFamily`。
- `AppleARMGICv3` 匹配名为 `ARM,gicv3` 的 `AppleARMIODevice`，并注册为中断控制器。
- `AppleVirtualPlatformPCIE` 匹配名为 `pcie,vmapple1` 的 `AppleARMIODevice`。它的代码加载 `device-interrupt-parent`、`msi-frame-index`、`ranges` 三个属性名的地址。
- MSI 控制器按 `[base, base + count)` 分配向量，并核对类型寄存器。
- 固定指令序列给出确切约定：帧取自中断父节点 `reg[msi-frame-index]`；`MSI_TYPER` 在 +8，第 31 位必须为 1，第一个向量在 28:16 位、个数在 12:0 位；MSI 地址是帧 +0x40；PCIe 节点 3/2 个 cell，`ranges` 每项 28 字节，只用 PCI 地址和长度（窗口须 1:1）。
- 两个驱动的依赖闭包共 36 个 kext；vma2 内核留有 6,934 个符号；Route A 分阶段的根里，vma2 只缺 stage 4 的 `AppleARMWatchdogTimer`、`ApplePMGR`、`AppleUSBXDCI`。

这是静态读码，没有运行驱动，记录里没有 Apple 字节。用途见[设计文档 M1](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)。

## VirtualMac 内核自己给 PCIe 设备分配 BAR：2026-12-10

[本轮记录](route-a-macos27-vma2-pci-bar-allocation-20261210.json)读同一份 `kernelcache.release.vma2`。[探针](../../scripts/probe_route_a_vma2_pci_bars.py)从输入重新推出每一条结论，有一条不成立就失败：

- `AppleVirtualPlatformPCIE::configure` 对提供者调用 `copyProperty("ranges")`，再对自己调用 `IOPCIBridge::addBridgeMemoryRange(start, length, host = true)`，每个 `ranges` 条目调用一次。两个虚调用都在类自己的 vtable 里解析（槽位 0x308、0x8c8）。它从不调用 `addBridgePrefetchableMemoryRange`，所以每个窗口都是普通内存范围。在 `this` 和提供者之外的对象上的调用（属性的 OSData）只记槽位，不解析。
- 随后它经 `IOPCIHostBridge` 的 vtable 调用 `IOPCIHostBridge::configure`。所以它是主机桥：`IOPCIBridge::start` 会把它交给 `IOPCIConfigurator::addHostBridge`，由后者做一次启动配置。
- `IOPCIConfigurator::doConfigure` 按顺序跑 `scan total`、`allocate`（`allocateProc`）、`finalize` 三步。
- `IOPCIConfigurator::bridgeGetRange`：桥没有可预取范围时，可预取的 BAR（类型 1）取普通内存范围（类型 0）。
- 两次反向检查：把期望的函数换成可预取的那个，或让回退的目标与源相同，探针都会失败。

类型编号和 `doConfigure` 的顺序对照的是 Apple 开源的 IOPCIFamily（标签 `IOPCIFamily-726.100.6`），它和二进制不是同一构建；探针检查的只是二进制自己的代码。结论是 QEMU 不用预先分配 BAR，`reims-graphics-pci` 64 位可预取的 1 GiB BAR 2 会放进 `0xc0000000` 的普通窗口。这仍是静态读码，要等客户机启动时核对。记录里没有 Apple 字节。


## VirtualMac 内核与 mac17j 的 IOStorageFamily 是同一份编译产物：2026-12-10

[本轮记录](route-a-macos27-vma2-iostorage-identity-20261210.json)比较同一 `26C5035r` IPSW 里的两份内核缓存：`kernelcache.release.mac17j`（SHA-256 `d1003b51…`，`APPROVED_CONTRACTS` 里 `0878cdcb…` 绑定的源）和 `kernelcache.release.vma2`（`afaf59fa…`）。两者都用 HTTP Range 取出，核对 CRC 后解出 LZFSE；原件留在仓库之外。[探针](../../scripts/probe_route_a_vma2_iostorage_identity.py)固定两份输入的 SHA-256，下面任何一条不成立就失败：

- 两边段和节的大小相同，每段平移一个常数：`__TEXT_EXEC` 平移 −25,627,200 字节。
- 850 个代码单元（849 个函数加 `__auth_stubs`）按序号配对，长度相同。269 个逐字节相同；其余单元只在编码地址的指令上不同。这样的指令一共检查了 B/BL 1,600 条、ADRP 1,500 条、ADRP 的 ADD 用处 1,329 条，以及立即数偏移的加载/存储用处 557 条（单寄存器、成对、非缩放、前变址、后变址）。另有 2 条寄存器偏移访问，以已检查的 ADRP+ADD 地址为基址。ADRP 的值若被其他形式的加载/存储用到，探针失败。每条在两边都解析到同一成员、同一段、同一偏移，或内核里的同一符号。字节不同的 ADRP 都有经过检查的用处。
- ADRP 的值沿函数内的直接分支向前传递：所有入边一致的值才保留。调用清掉 x0–x18 和 x30。加载和存储只清掉它们可能写的寄存器。跳转表的 `br` 把值传到本函数的 `bti j` 落点；其他方式到不了的代码从空状态开始。
- `__TEXT`、`__DATA`、`__DATA_CONST` 里 4,905 个链式指针位置相同，认证元数据相同。其中 3,850 个指向内核，在两边解析到同名符号（包括被放到不同内核段的 `_strcmp`）；1,055 个指向本成员的同一偏移。其余字节相同，只有 Mach-O 头和 `kmod_info.address` 编码成员自己的装载地址。
- 两次反向检查：把 vma2 里一条 ADRP+ADD 的偏移改 8 字节，或把一个本成员指针的目标挪 8 字节，探针都会失败（临时副本，不入库）。

结论：`IOStorageFamily` 的 provider-imports 约定搬到 vma2，只需按段平移换地址并重算摘要，不必重新审核 ABI。新约定的摘要仍要由原生重链接产出。这是静态比对，没有运行任何代码，记录里没有 Apple 字节。用途见[设计文档 M1](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)。

## VirtualMac 内核与 mac17j 的两个已审核成员：IOStorageFamily 和 AMFI：2026-12-10

[本轮记录](route-a-macos27-vma2-member-identity-20261210.json)用同一[探针](../../scripts/probe_route_a_vma2_iostorage_identity.py)和同两份输入，比较 Route A 在 mac17j 上审核过的两个成员：`IOStorageFamily`（原生 provider 导入约定）和 `AppleMobileFileIntegrity`（早期安全初始化器 ABI）。上一节的三条结论对两个成员都成立：

| 成员 | 代码单元 | 逐字节相同 | `__TEXT_EXEC` 平移 | 指针（内核符号 / 本成员 / 其他 kext） |
|---|---|---|---|---|
| IOStorageFamily | 850 | 269 | −25,627,200 | 3,850 / 1,055 / 0 |
| AMFI | 1,044 | 398 | −18,875,024 | 1,067 / 3,040 / 37 |

对 AMFI 还多一条，而且是在两份真实字节上核对，不只比较常量。构建器自己的 `review_early_security` 对两份输入都通过：函数完整、摘要相同、符号相同，包装函数先调用初始化函数再返回 0。`VMA2_AMFI_*` 恰好是审核过的 `MACOS_AMFI_*` 三个函数按这个平移搬过去，大小和符号都相同。四处注册调用在两边都是 BL，且调用同一个被调函数。

这一轮也改进了探针的数据流，三处原先过于保守：
- 寄存器值相同、只是出自不同 ADRP 的路径，现在可以合并；
- BL 的立即数不再被当成目标寄存器清掉；
- 互斥、获取/释放和原子访问可以直接用已检查的 ADRP+ADD 地址。

所以 IOStorageFamily 多检查了 6 处相同的加载/存储（241 处，上一节记录为 235 处），其余计数不变。上一节的记录保留原样。

反向检查共五次，探针都失败：
- 把 vma2 里一条 ADRP+ADD 的偏移改 8 字节；
- 把 AMFI 的一个指针目标挪 8 字节；
- 把固定的 vma2 初始化函数地址挪 4 字节；
- 把两份档案的函数摘要全换成零；
- 把一处注册调用的地址挪 4 字节。

前两次改的是临时副本，后三次改的是进程内的常量，都不入库。

这一轮的自动审查还指出一处：LDXP/LDAXP 的第二个目标寄存器和 CASP 的 Rs+1 没有被清掉。已修正，并加了一个只用手写指令字的回归测试；它在修正前失败。真实输入上的计数没有变化。`review_early_security` 在 mac17j 和 vma2 的真实输入上都通过。这是静态比对，没有运行任何代码，记录里没有 Apple 字节。用途见[设计文档 M1](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)。

## VirtualMac 内核上 M1 闭包的去 PAC 转换证明：2026-12-10

[本轮记录](route-a-macos27-vma2-m1-conversion-20261210.json)用同两份内核缓存，跑 `build_route_a_fileset.emit` 在用到原生内核之前的那两步：先用 `dependency_closure` 求闭包，再用 `conversion_edits` 做普通指针 ABI 的转换证明。XnuPrelink 取固定提交 `34c80648`，打上本仓库的五个 `xnuprelink-*.patch`（顺序：native-arm64-offset、reference-vtable-identity、fileset-reference-view、entry-bti-identity、route-a-reviewed-symbols）后，与 `PINS` 的全部摘要一致。[探针](../../scripts/probe_route_a_vma2_m1_conversion.py)下面任何一条不成立就失败：

| 输入 | 根 | 闭包成员总数 | 实际 `members_converted` | 证明的指令 | 改写 | 跳转表 |
|---|---|---|---|---|---|---|
| mac17j | stage 4 | 25 | 18 | 791,826 | 22,231 | 53 |
| vma2 | stage 4 | 25 | 18 | 791,826 | 22,231 | 53 |
| vma2 | stage 4 + `AppleARMGIC` + `AppleVirtualPlatform` | 53 | 45 | 2,017,406 | 131,937 | 138 |

- 25/53 是依赖闭包成员总数，不是实际转换的 kext 数；实际 `members_converted` 分别为 18/25 和 45/53，其余为 KPI 等非转换成员。
- stage 4 的根取自已记录的 stage 4 闭包（去掉 KPI 成员），在两份输入上都重新得到那 25 个闭包成员。两边的证明在每个 kext、每种指令上的计数都相同；只有 188 条指令的来源记法不同（指针根或链接器起点），这一项照实记录，不作比较。
- M1 的闭包正好是 stage 4 闭包并上 [PCIe/MSI 记录](route-a-macos27-vma2-pcie-msi-20261210.json)里的依赖闭包，新增 28 个闭包成员。三次都没有被拒的改写候选、不支持的指令或未绑定的内核出边。
- 没有说明的：原生重链接，vma2 的 `IOStorageFamily` 约定摘要，新增成员对原生内核的名字映射，以及它们在客户机里能否启动。这些仍待在获准的 Crater/云 CI 接续；#120 只证明 Crater 完整内核构建可行，不是 M1 原生重链接成功。CT102 仅保留为历史产物索引，不恢复为开发执行环境。

这是静态证明，没有运行任何代码，记录里没有 Apple 字节。用途见[设计文档 M1](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)。

## 系统着色器直接从 AIR 编到 A650 的 IR3：2026-12-10

[本轮记录](route-a-macos27-metallib-air-direct-20261210.json)对应图形设计改走直路之后的第一次实测（[设计文档](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md#改走直路2026-12-10-决定)）。[探针](../../scripts/probe_route_a_air_direct.py)用 NativeMetal `e6fc480` 的 AIR→NIR→IR3 前端，加上本仓库的 A650 补丁，链接 Mesa 26.3.1 的编译器库；不经过 SPIR-V、metal2vulkan 和 Turnip。

- 输入是 Turnip 探针用过的那批 metallib（20 个不同的库），每个入口函数在单独的子进程里编译，A650 和 A740 各跑一遍。
- A650：427 个入口，290 个通过，136 个按原因拒绝，1 个让 Mesa `exit(1)`（`compute_apl_fast`）。A740 的计数完全相同。
- 编译时间是构建机上每个函数的墙钟时间（含子进程），不是平板的；IR3 没有在任何 GPU 或模型上执行。

## 系统着色器经运行时和 Turnip 建管线（修正探针复跑）：2026-12-10

[本轮记录](route-a-macos27-metallib-aot-vulkan-20261210.json)完成 12-09 记录 `review_followup.required_rerun` 要求的复跑：修正后的[探针](../../scripts/route_a_metallib_aot_probe)，原始 22 个 metallib，在一个新缓存目录上先冷跑、再热跑。门槛补丁、`FD_DEV_FEATURES` 和关闭 Mesa 磁盘缓存都与 12-09 相同。

- 运行时一次只建一个函数，每行带上该函数引起的 `translations`。[汇总脚本](../../scripts/summarize_route_a_metallib_aot_probe.py)按结果类别求和，并要求各行之和等于运行时总数。
- 637 个管线全部建成。运行时拒绝 4 个 RasterOrderGroups 片元函数，A650 上的 Turnip 没有 pixel interlock。26 个 tile 内核跳过。
- 驱动建管线：冷跑 3,746 ms，热跑 19 ms。lowering：冷跑新做 1,220 次、读入 5,487 次；热跑新做 208 次、读入 6,499 次。
- 热跑新做的 208 次全部落在没建成管线的函数上：4 个被拒片元各 39 次，26 个 tile 内核各 2 次。建成的管线热跑 lowering 为 0（`warm_retranslations_of_made_pipelines`）。被拒的描述符不留 lowering，所以每次请求都会重新 lowering。
- 时间是构建机上单线程的结果，不是平板的。drm-shim 不执行 GPU 工作。

## 系统着色器经运行时和 Turnip 建管线：2026-12-09

[本轮记录](route-a-macos27-metallib-aot-vulkan-20261209.json)用同样 22 个 metallib，[探针](../../scripts/route_a_metallib_aot_probe)加 `--vulkan`，经 metal2vulkan-runtime 在 Mesa 26.3.1 Turnip（drm-shim，`FD_GPU_ID=650`）上建管线：

- 运行时门槛要求 8 位存储和校准时间戳，Turnip 只对 a7xx 提供。本次打了[门槛补丁](../../patches/route-a-metal2vulkan-runtime-a650-floor.patch)，并以 `FD_DEV_FEATURES=has_persistent_counter=1` 代替自有内核后端。
- 旧探针记录为 637 个管线全部建成；同一缓存目录的冷跑 5,414 ms、热跑 27 ms，降低结果 11.9 MB，管线缓存 3.7 MB。**这些 Vulkan 计时、loaded-lowering 计数及“运行时没有拒绝”结论已失效**：旧探针在每次 runtime 建管线前先调用 translator 并丢弃结果，runtime 随后再次 lowering，不能证明热跑零重译；旧汇总器又只统计 `class == "runtime"`，漏掉 runtime 返回的 typed `Unsupported`、`Limit`、`Translation` 拒绝。修复后的探针要求同时报告 `translations` 与 `translations_loaded`，并用独立 `failure_source` 统计 runtime 拒绝，但本轮修复工作区没有仓库外的 metallib 输入，未复跑真实数据；历史计数保留在原 JSON 的 `review_followup` 说明之下，不改写为新结果。
- 关闭了 Mesa 自己的磁盘缓存。drm-shim 不执行 GPU 工作，没有提交命令缓冲；时间是构建机的，不是平板的。

## macOS 27.3 系统着色器的 A650 预翻译：2026-12-09

[本轮记录](route-a-macos27-metallib-aot-probe-20261209.json)用同一抽取器，从 `26C5035r` 的主文件系统映像和 SystemOS cryptex 取出 SkyLight、QuartzCore、CoreDisplay、CoreImage 的 22 个 metallib，留在仓库之外。[Rust 探针](../../scripts/route_a_metallib_aot_probe)用 metal2vulkan `110f60b4` 按 Mesa 26.3.1 Turnip（drm-shim，`FD_GPU_ID=650`）的设备描述编译每个管线函数，[汇总脚本](../../scripts/summarize_route_a_metallib_aot_probe.py)写出本记录：

- 去重后 21 个库、667 个管线函数（QuartzCore 的两份内容不同，分别计入），637 个通过。
- 拒绝 30 个，都在 QuartzCore 的两份里：每份 13 个 tile 函数（描述符绑定，未实现）和 2 个 raster order groups 函数（A650 没有 pixel interlock）。
- 3 个 `*_bin.metallib` 只含 Apple GPU 机器码，无法解析为 AIR，记为未解析。

只在构建机上翻译，没有运行 WindowServer，也没有在 GPU 上执行。设计后果见 [Metal 驱动设计](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)。该记录是审阅修复前的历史结果，本轮未复跑；它不代表新增的拒绝路径或 runtime 缓存行为已经由真实输入复验。

## macOS 27.3 SkyLight 的 Metal 门：2026-12-09

[本轮记录](route-a-macos27-skylight-metal-gate-20261209.json)用固定的抽取器，从官方 `26C5035r` IPSW 按 HTTP Range 只取 arm64e dyld 缓存的主文件、`.01`、`.02`、`.25.dylddata` 和 `.map`。这些文件留在仓库之外。[探针](../../scripts/probe_route_a_skylight_metal_gate.py)从这些输入重新推出每一条结论，不成立就失败：

- 没有 Metal 设备时，SkyLight 记录 “Metal device initially absent.”，等 30 秒后调用 `abort()`。
- 设备标志只有一个写入点，启动时的软件合成标志要求该标志为 0，所以 arm64 不会像 x86-64 那样回退到软件合成。

这是读码结论，没有运行 WindowServer。设计后果见 [Metal 驱动设计](../ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)。

## Sosetta 借用池后的完整缓存重取：2026-12-09

[本轮记录](sosetta-complete-cache-lending-20261209.json)绑定提交 `7f0f410` 及其 CLI 的 SHA-256，命令与 2026-12-04 完整目录记录相同。全部 4,654 映像：跳岛 **1,699**、`tier2_jit_eligible` **0**（原 267）、retained **1,509,013**；只有 `.05`、`.07`、`.71`、`.73` 四个文件与 12-04 输出不同。完整目录、借用与岛区三个验收器原样通过。没有在设备上执行，也没有启动。

## Sosetta 相邻文本子缓存借用跳岛池：2026-12-05

[本轮记录](sosetta-cache-lending-20261205.json)绑定源码提交 `cfdde50` 及其 CLI 的 SHA-256，命令与选择同 `e24d1ff` 的 `--leave-unproven-pac` 运行。`.05` 的尾池借给 `.07` **266 个岛（7,796 B）**，跳岛由 1,175 增至 **1,441（32,816 B）**，`island_pool_exhausted` 由 266 降为 **0**；其余计数不变。借出与借入的每个字由只用标准库的[借用验收器](sosetta-cache-lending-20261205-verify.py)对照平板执行过的 133 字计划复核，12-03 的快照验收器与岛区验收器原样重跑通过。记录同时保留了被否决的第一版（stub 岛区文件出借，导致 12-03 岛区验收失败）。没有执行任何 guest，也没有完整缓存。

## Sosetta 写入端的整缓存证明、闭合门禁与 stub 岛区改写：2026-12-03

[本轮记录](sosetta-cache-writer-closure-20261203.json)绑定源码提交 `249fc3a`（整缓存证明与两道门禁）和 `e24d1ff`（stub 岛区改写）及各自 CLI 的 SHA-256。同样的 4,652 个映像：默认策略因 `libsystem_m.dylib` 的一个数据字返回 **exit 2** 且不产生输出；`--leave-unproven-pac` 返回 **exit 0**，**906,221,872 条已证明指令、32,396,073 处映像内 PAuth 改写、10,044 处 stub 岛区 `braa` 改写、1,175 处跳岛（25,020 B）**，跨映像边全部闭合。68 个输出文件 / 272,061 个代码页由[公开 Python 验收器](sosetta-cache-snapshot-20261203-verify.py)独立复核，岛区改写由只用标准库的[岛区验收器](sosetta-cache-islands-20261203-verify.py)逐入口复核，输入清单由[生成脚本](sosetta-cache-input-manifest-20261203.py)从原文件重算。没有执行任何 guest，也没有完整缓存。

## Sosetta 共享缓存快照、DICE 与严格完整目录发布：2026-12-03

[本轮摘要](sosetta-cache-snapshot-20261203.json)记录共享缓存审计／写入共用严格解析与 proof、独立磁盘快照、逐子缓存输出，以及 `--complete-cache` 的全部文件校验和不覆盖目录发布。DICE 在证明前排除数据字，保留真实 section ends，并保护未选映像的全零尾部；FIPS 除原 HMAC 外还核对消费者的 header-relative `__text.offset`。

真实写入版本 `586224e9` 的 Rust workspace 为 **101 passed、0 failed、1 ignored**，其中相关回归为 **6 项快照、16 项写入器、4 项 CLI**。该版本的 462 个冻结共享缓存 case 中 **458 个保持历史结果、4 个精确收紧为拒绝**；四项均在测试中绑定原 byte patches、历史报告摘要及具体 metadata 错误，历史 JSON 保持原样。实现、版本范围和拒绝原因见 [Sosetta 说明](../SOSETTA.md)。

真实输入 **78 个文件 / 4,654 个映像 / 5,945,524,224 B** 的 SHA-256 已由独立验收全部重算通过。主 `libcorecrypto.dylib` 的原 FIPS 合同有效；独立预检确认原始 `libcorecrypto_noasm.dylib` 与 `libcorecrypto_trace.dylib` 的 offset／HMAC 均不满足消费者合同。严格整包实跑在 noasm 的消费者 offset 检查返回 **exit 2**，墙钟 **417.605 秒**、峰值 RSS **4,416,220 KiB**；最终目录和外部报告均未生成，仅保留权限 `0700` 的空暂存目录。

显式排除两库后的 **4,652 映像限定翻译返回 exit 0**，报告 **873,393,074 条已证明指令、31,790,673 处 PAuth 改写、0 处 inline、985 处跳岛（21,584 B）及 1 处 FIPS 重封**。输出 **34 个文件 / 4,456,710,144 B** 的 SHA-256、cdhash 和 **271,472 个 16 KiB 代码页**由[公开 Python 验收器](sosetta-cache-snapshot-20261203-verify.py)独立复核通过；主 `libcorecrypto.dylib` 重封后的 FIPS seal 按消费者寻址复核也通过。翻译进程墙钟 **878.963859 秒**、峰值 RSS **5,543,192 KiB**，Python 验收 **128.691009 秒**。排除两库各自的 Mach-O header、指令节及 seal 字段保持不变。

保留指令共 **1,501,165 条**（architectural **1,499,887**、Tier 1 **1,273**、exclusive blocked **5**、Tier 2 **0**）。选中域 **9 个映像有逃逸、0 个有不闭合 store-exclusive 消费者**，域级允许跳岛，但每映像保守门仍阻断 5 处。成功范围限于上述选择与输出文件，**完整缓存仍未通过，且不表示全部目标原生或 Apple 用户空间、XNU、设备启动已验证**。

### 整合时的 pool 所有权复核

合并主分支时，尾池保护扩展至全部映像的 header／segments／sections／selector／DICE 与已解析 cache metadata；额外跨度拒绝任何其他 segment 的覆盖，也不再把两个映像之间的全零字节直接当作可用空间。普通全零尾部与跨所有者候选均已用实际失败回归复现。原始 462 项 corpus 保持原样：**307 项结果不变、151 项精确 pool 差异、4 项原严格拒绝**；[逐项差异](https://github.com/cyjin-yl/sosetta/blob/v0.3.0/crates/sosetta-core/tests/corpus/pool-ownership-tightening-v1.json)同时约束新叶值和反转后完整旧 SHA，151 项中 27 项还包括容量导致的 lowered／retained 变化。

整合后的完整 workspace 检查为 **109 passed、0 failed、1 ignored、0 filtered**，其中有 **17 项 writer** 与 **10 项 cache corpus／pool／audit** 测试；`sosetta-core --no-default-features` 及新增真实指令计划／记录绑定的 **3 项 Python 测试**也通过。它们不改变真实写入回执的原提交身份。

[几何核查回执](sosetta-pool-geometry-20261203.json)和[核查脚本](sosetta-pool-geometry-20261203.py)记录 168,656 条可重叠的保护范围、**34/34 实际尾池起点不变、pool／已用范围重叠均为 0**。本次只读几何核查耗时 20.280 秒，绑定历史 manifest、原转换报告和原验收器的 SHA；原文件大小、UUID、前后 FD generation 一致。78 个内容 hash 沿用上文已通过的独立回执，本次没有再次重算，也没有重验输出字节或执行合并后的整份缓存转换。

## Owned syscall 停点的 commpage 观察：2026-12-01

[本轮公开摘要](route-a-owned-commpage-observation-20261201.json)记录新的有界 guest
在 syscall 38 前后各一次的只读采样：三个 commpage 别名各 64 字节相同，
实际 DYLD_FLAGS、+0x162 和未命名 +0x10c byte 均为零。
mode、原始 packet、stop/core、执行 ID 和完整旧 dispatch/return 合同均通过。
QEMU 实际 94.938222 秒，输入不变、loader 一致，所有子进程回收。

若原始 dyld 的 LDRB 成功并读到同一字节，MemoryManager 的 0x71e4 将转到
0x71ec、保留对象 +0x22。这是条件推导；debugger 字节观察不证明普通 EL0
访问权限或实时页表权限，也没有执行原始 dyld。A01、OS boot 和实机仍为 false。
23 项新检查和 28 项既有 raw-event 检查通过；原 generation 5 输入与此前运行原样保留。
[范围、原始值与复核入口](../route-a-owned-commpage-observation.md)。

## Owned syscall 38 的真实分派与 CF=1 返回：2026-12-01

[本轮公开摘要](route-a-owned-syscall38-runtime-20261201.json)记录独立 generation 5
owned PID 1 对 namespace 0 的实际调用：live sysent[38]、真实 BLR→handler、
同一 thread/frame、errno 45、x1=0、全部 33 寄存器与 CF=1 返回均通过核对，
之后 select/getpid=1 与心跳输出已观察。QEMU 实际 86.830178 秒，所有输入不变、
实际 loader 依赖一致，子进程全部回收。

28 项新 raw-event 回归与 30 项既有 ordinary-return 检查通过、0 跳过。
通用 adapter 仍 exit 1 / debugger-snapshot-incomplete，独立有限 sealer exit 0；
只关闭这条 owned 调用的实际 dispatch/error-return 子门槛。
原始 Apple 用户态、A01 全闭合、OS boot 和实机资格保持 false。
[实现、原始事件与复核入口](../route-a-owned-syscall38-runtime.md)。

## Sosetta 指令集审计与静态转译：2026-12-01

[真实输入摘要](sosetta-real-inputs-20261201.json)记录四个官方 arm64e 文件的逐指令分类：
iPadOS 27.0.1 `launchd`／`dyld` 转译后与既有等长产物逐字节相同并通过重算复核，
macOS 27.3 `launchd`／`dyld` 因签名页布局只做审计。两个 `launchd` 在 PAuth 转换后没有
骁龙 870 缺少的指令；iPadOS `dyld` 保留 1,346 处、macOS `dyld` 保留 1,321 处，均分 7 类。
这是静态结果，没有执行任何 Apple 程序。

[差分执行摘要](sosetta-differential-20261201.json)记录转译规则与原指令的对照：本项目
QEMU 11.1.3 的 `cortex-a55`／`cortex-a77` 模型上 8,320 例全部一致；Ubuntu 自带 8.2.2 上
8,310 例一致，另有 896 例因其 `LDAPUR` 偏移解码错误改与 `LDUR`／`STUR` 对照、10 例因
`FJCVTZS` 标志错误未比较。9 项新测试通过、0 跳过。结果限于 QEMU CPU 模型；共享缓存、
JIT、保留指令的运行时、平板实机与 OS boot 未验证。实现和限制见[说明](../SOSETTA.md)。

[平板实机 EL0 验证摘要](sosetta-hardware-20261201.json)记录 TB371FC（SM8250 / 骁龙 870，
Android Linux `4.19.157-perf+`）无 root 实机结果：8 核 CPUID 与 `sm8250-kryo585` 全部 58 个
字段一致；55 条边界与 `dyld` 保留指令在 3 个物理核心簇（Silver `cpu0`、Gold `cpu4`、Prime
`cpu7`）实测 0 失败（7 类保留指令及 `SSBS` 全触发 `SIGILL`，未对齐 `LDAR`/`STLR`/`LDAPR`/`CAS`
全触发 `SIGBUS`）；8,320 例直接跳岛与 3,185 例共享跳板用例在 3 簇共 **34,515 次执行全部位级一致**，
24,960 次原指令执行全部实机 `SIGILL`。这是物理 SoC 上的 EL0 指令级验证，不是 XNU 或系统启动。

[共享缓存审计摘要](sosetta-shared-cache-20261201.json)记录对官方 iPadOS 27.0.1 拆分共享缓存
（78 个子缓存、4,654 个映像）中全部 8 个命中 Sosetta 规则框架的 CFG 证明与子缓存跳岛规划：
`JavaScriptCore`（561 `FJCVTZS`）、`WebCore`（124 `FJCVTZS`，保留为 0）、3 份 `libcorecrypto*`
（384 `SHA3`）、`libMobileGestalt`（64 `SHA3`）、`MobileAssetDaemon`（64 `SHA3`，保留为 0）与
`libwebrtc`（35 `EOR3`）合计 **1,232 处真实跳岛**，启用 4 字共享跳板后总占用由 107,104 B 降至
26,868 B，7 个子缓存全部装入既有尾部零填充（0 溢出，最大分支距离 126.5 MiB）。这是只读审计与规划，
未写出改写后的共享缓存。

[实时转译运行时验证摘要](sosetta-realtime-20261201.json)记录 [`scripts/sosetta_runtime/`](../../scripts/sosetta_runtime/)
两级实时转译（Tier 1 陷阱仿真器 + Tier 2 懒自修补 JIT）在 QEMU（`cortex-a55`、`cortex-a76`）与物理
TB371FC 全部 3 个物理核心簇（Silver `cpu0`、Gold `cpu4`、Prime `cpu7`）上的差分验证：每个目标完成
2,413 组 Tier 1（14 类 macOS 缺失特性，真机实测拦截 `FEAT_SSBS` 16/16 `SIGILL` 与 `FEAT_LSE2` 315/315
未对齐 `SIGBUS`）、802 对 Tier 2 懒自修补 JIT（冷态 1 陷自修补、热态 0 陷原生执行）、4 站点 `FJCVTZS`
共享 helper 复用（196 B、热态 0 陷）、`LDXR..STXR` 独占序列拒修补回退以及 `FEAT_ECV` 单调计数校验，
跨 5 个执行目标共 **20,120 次执行 100% 位级一致（0 失败）**；同时准备了面向 XNU 12377.121.6 `sleh.c`
的 EL1 补丁 [`patches/route-a-sosetta-undef-12377.patch`](../../patches/route-a-sosetta-undef-12377.patch)。
这是 EL0 实时转译与静态补丁应用验证，不代表完整 XNU 内核编译或系统启动（`os_boot_verified=false`）。

### Sosetta 纯 Rust 重写（RIIR）、共享缓存写回重签、EL1 往返与实机基准：2026-12-01

- [纯 Rust 共享缓存写回与单文件实测摘要](sosetta-rust-cache-translate-20261201.json)：零外部依赖 Rust 工作区 [`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta) 对真实 iPadOS 27.0.1 `launchd`（72 ms、2,394 处 PAuth、0 保留、150 页校验通过）、`dyld`（111 ms、5,365 处 PAuth、347 页校验通过，并复现 PR #62 对 `0xcd40..0xcd4c` 活保留返回的保守拦截）以及完整 78 子缓存 / 4,654 映像 `dyld_shared_cache_arm64e` 中 8 个目标框架执行离线跳岛规划、写回、`libcorecrypto.dylib` `__fips_hmacs` 零密钥 HMAC-SHA256 重封（1 处）及全部 6 个变更子缓存 **47,882 个 16 KiB 代码页**重哈希与独立验证（**1,347 处真实跳岛**、30 个共享体、总占用 28,480 B，全部 `verified=true`；同时明确记录 `.07` 池满后保留 93 处 `FJCVTZS` 与 `.73` 池满后保留 1 处 `SHA3` 的剩余项）。
- [XNU 12377 纯 Rust FFI 整核链接与 Stage-1 页表隔离异常往返摘要](xnu12377-sosetta-rt-roundtrip-20261202.json)：基于 [`patches/route-a-sosetta-rust-ffi-12377.patch`](../../patches/route-a-sosetta-rust-ffi-12377.patch) 与 [`scripts/sosetta_runtime/build_macho_rt.py`](../../scripts/sosetta_runtime/build_macho_rt.py) 生成零浮点 Mach-O `libsosetta_rt.a`（7,835 条指令、0 条 FP/SIMD、仅依赖 `_bzero`/`_memcpy`），完成 XNU 12377.121.6 `sleh.o` 编译（0 条 FP/SIMD）与完整 Mach-O 内核候选链接（21,958,840 B、0 未定义符号、与 `libcc_kext.a` 0 符号冲突）；同时在 `cyjin-yl/qemu-tb371fc` 11.1.3 `-M virt,gic-version=3 -cpu cortex-a77` 及 `cortex-a55`/`cortex-a76` 上开启 4 KiB Stage-1 MMU（硬件 `AT S1E0R`/`AT S1E0W` `copyin`/`copyout` 校验），实测 **15/15 项通过**（43 次同步陷阱含 `EC=0x00` 36 次、`EC=0x18` 2 次、`EC=0x24/0x21` 5 次，4 次越界/越权 `EFAULT` 拦截与 `CAS` 互斥锁配平；`os_boot_verified=false`、`apple_userspace_verified=false`）。
- [裸机 EL0→EL1→EL0 异常往返摘要](sosetta-el1-roundtrip-20261201.json)：`#![no_std]` Rust 裸机内核 [`sosetta-el1-probe`](https://github.com/cyjin-yl/sosetta/tree/v0.3.0/crates/sosetta-el1-probe) 链接 `sosetta-rt`（启用 `require-mem-ops`、EL1 禁用硬件 FP），在自建 `cyjin-yl/qemu-tb371fc` 11.1.3 `-cpu cortex-a77`（`MIDR 0x411fd0d0`）及上游 QEMU 10.2.2 `-cpu cortex-a55`/`cortex-a76` 上由 EL1h `ERET` 降级至真实 EL0t，触发 **32 次真实硬件同步异常**（28 次 `ESR_EC=0x00` + 4 次未对齐 `ESR_EC=0x24 / DFSC=0x21`）并在 `VBAR_EL1` 中由 Rust `sosetta-rt` 仿真后 `ERET` 返回，**3 个模型全部 13/13 通过（0 失败）**。
- [真实共享缓存全部 133 种跳岛指令字的 TB371FC 实机执行](sosetta-real-words-133-tb371fc-20261203.json)（[计划](sosetta-real-words-133-plan-20261203.json)）与 [RIIR 后静态 `musl` `sosetta rt-bench` 三簇真机验证](sosetta-rust-tb371fc-20261203.json)：补齐缓存级覆盖审计新增的 5 种 `FJCVTZS` 指令字（`0x1e7e0011`、`0x1e7e001b`、`0x1e7e004a`、`0x1e7e0057`、`0x1e7e0068`），覆盖整份 iPadOS 27.0.1 共享缓存 1,704 处跳岛用到的全部 **133 种唯一指令字**（36 `FJCVTZS`、89 `SHA3`、7 `CNTVCTSS_EL0`、1 `SB`），独立跳岛与共享跳板共 **169 行 × 16 组状态 = 2,704 例**，在物理 TB371FC 的 Silver `cpu0`（`0x51df805e`）、Gold `cpu4`（`0x411fd0d0`）、Prime `cpu7`（`0x411fd0d0`）各执行一遍（总计 **8,112 例**）：三簇均 **2,704 / 2,704 位级一致**（投影 SHA-256 `3fccfc003ef43160b45cdb686f91faacc59f3e2b39f3c4facf20a63ac6043567`）、**2,704 / 2,704 原指令 `SIGILL`**、**0 / 224 计数器顺序违例**；同时修复 `cache_output.rs` 在 `musl` 下的 `SYS_renameat2` 系统调用链接后，RIIR 与 PR #75 合并后的纯 Rust 静态 `aarch64-unknown-linux-musl` `sosetta rt-bench` 在三簇实测均 **14 / 14 通过（0 失败）**，Tier 2 热态相对 Tier 1 最高 **1,740.5×** 加速。严格保持 `os_boot_verified=false`、`xnu_kernel_boot_verified=false`、`apple_userspace_verified=false`。
- [真实共享缓存的缓存级代码覆盖与跨映像闭合](sosetta-real-cache-coverage-20261203.json)：默认模式把整份缓存所有映像的指令节和 34 个 stub 岛区作为“别的证明拥有的代码”交给每个映像的证明，此前调用了别的映像的弱根会被整条拒绝。同一份 27.0.1 缓存上，已证明指令由 873,674,332 增至 906,503,130，未证明的字由 35,468,945 降到 2,640,147，未证明的 PAC 形字由 605,401 降到 1（人工确认为 `libsystem_m` 系数表里的浮点常量）；3,631,841 条走出映像的边和 539,245 个直接跳转的 stub 全部落在对方已证明的指令或已知形态的 stub 入口上，开放边为 0；跳岛由 1,248 增至 1,704 处（新增均为 `FJCVTZS`，多出 5 种指令字，该份记录时尚未在平板执行，已由上一条补齐全部 133 种），保留由 1,501,572 增至 1,509,008 处。参照模式用同一二进制重跑，报告摘要与此前记录相同。只有主机审计与规划，没有写出映像，没有执行 guest。
- [真实共享缓存 128 种跳岛指令字的 TB371FC 实机执行](sosetta-real-words-tb371fc-20261203.json)（[计划](sosetta-real-words-plan-20261203.json)）：默认模式审计点名的全部 128 种指令字（31 `FJCVTZS`、89 `SHA3`、7 `CNTVCTSS_EL0`、1 `SB`），每种覆盖独立跳岛与共享跳板两种形式，159 行 × 16 组状态 = 2,544 例，在 CPU 0、4、7 各执行一遍：转译序列与 QEMU 11.1.3 `max` 上原指令的结果逐位一致，原指令全部 `SIGILL`，计数器读取顺序无违例。指令字取自提交 `09bc245` 的 `cache-audit` 对有跳岛的 13 个映像的报告（1,248 处跳岛，与全量审计相同）；设备上的脚本取自提交 `5489bb8`。比较在设备上按摘要进行，结果文件未传回；这是设备与亲和性的观察记录，不是远程证明，也不是 Darwin 或 XNU 上的执行。
- [完整真实共享缓存的 Rust 审计](sosetta-real-cache-audit-20261203.json)：从官方 IPSW 的 SystemOS cryptex 提取完整的 iPadOS 27.0.1 arm64e 共享缓存（78 个文件、5,945,524,224 字节、4,654 个映像，逐文件 SHA-256 在记录内，文件不入库）。Rust `cache-audit` 对 12 月 1 日 Python 证据的 8 个映像复算一致（16,095,126 条已证明指令；差异只来自之后加入的 `sb` 规则，关掉该规则后整份报告相同）；整份缓存两种模式的全量结果（873,674,332 条已证明指令、1,242 / 1,248 处跳岛、1,501,578 / 1,501,572 处保留及其分类）；缓存级独占保留结论（28 条 store-exclusive 全部闭合）；可执行映射的字节归属统计（决定哪些零字节可作跳岛池）；以及固定版本的 Python 整包证明器在这份缓存上超出自身预算而拒绝。只有主机审计与规划，没有写出映像，没有执行 guest。
- [Sosetta 独占保留闭包审查（闭合消费者判据与跳岛池归属）](sosetta-reservation-closure-20261202.json)：对 PR #70 默认模式的同日审查。记录调用图独占分析在四种形状下把跳岛放进“建立保留 → 消费保留”之间的对照、替换它的闭合消费者判据、跳岛池收紧为不属于任何节的字节，以及四个真实独立输入在两种模式下的 `cdhash`（两份 `dyld` 的 3 处跳岛与 PR #70 输出逐字节相同）。只有主机分析与转译，没有执行 guest，没有真实共享缓存。
- [Sosetta RIIR 后核心能力升级摘要（调用图独占分析、多节零空隙池与四级运行时分流）](sosetta-post-riir-20261202.json)：记录 [PR #69](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/69) 退役 Python 转译器后的纯 Rust 核心升级验证：按调用图 Tarjan SCC（`dyld` 3,237 个 SCC / 18 个递归 SCC）与逆向未配对 `STXR` 可达性精确隔离 `_getpid` `0xcd40..0xcd4c` 早期放弃返回，使真实 iPadOS 27.0.1 `dyld` 全部 **3 处 `FEAT_ECV`/`FEAT_SB` 跳岛**（`0x5ae4`、`0xe1bc`、`0x42e8c`，36 B）落入零空隙池并通过 347 页独立重算复核（`cdhash: 3bad115c5b5351401605bc831e657c42c68979e5`，保留由 1,346 降至 **1,343 处**，按四级 `RuntimeTier` 精确分为 `tier1_emulate_only: 147` 与 `architectural_unlowerable: 1,196`；`--legacy-v1` 仍逐字节复现旧版 `cdhash: ba62a408cfa8b123e95038f5e31d955019546e06`）；同时完成多节/跨映像 RX 零空隙池回收验证、67/67 项 Rust 测试与 501 例冻结等价回归、XNU 12377 三套普通 arm64 配置下 `struct machine_thread` 零大小/零偏移变化核验（`256/280/320 B`）、零浮点 Mach-O `libsosetta_rt.a`（`8,935` 条指令、0 条 FP/SIMD）核验，以及 QEMU `10.0.13` `cortex-a55`/`cortex-a76` 下 `sosetta-el1-probe` **15/15 通过**与 `qemu-aarch64` 用户态 `rt-bench` **14/14 通过**。本轮物理 `TB371FC` 离线，严格标注 `physical_tb371fc_verified=false`、`xnu_kernel_boot_verified=false`、`os_boot_verified=false`、`apple_userspace_verified=false`。
- [TB371FC 真机 Rust 静态二进制验证与延迟基准摘要](sosetta-rust-tb371fc-20261201.json)：静态 `aarch64-unknown-linux-musl` `sosetta rt-bench`（启用 `hw-fp`）在物理 TB371FC（`Qualcomm Technologies, Inc. kona QRD`，Linux `4.19.157-perf+`，slot `_a`）全部 3 个物理核心簇（Silver `cpu0` `MIDR 0x51df805e` 1.71 GHz、Gold `cpu4` `MIDR 0x411fd0d0` 2.34 GHz、Prime `cpu7` `MIDR 0x411fd0d0` 2.84 GHz）均 **14/14 通过**（含 FP16/FP32 `FCMA`、`SSBS` 3 簇实测全陷 Tier 1、`LSE2` 硬件 `SIGBUS`、`FJCVTZS` 4 站点共享 helper 复用与 `LDXR..STXR` 拒修补），测得 Tier 2 热态 0 陷相对 Tier 1 `SIGILL` 陷阱仿真最高 **1,995×** 加速（Prime 核 `LDAPUR` 单次 **1.06 ns**、`EOR3`/`CTZ` **1.76 ns**）。以上仍不代表完整 XNU 启动（`os_boot_verified=false`、`xnu_kernel_boot_verified=false`）。

## 可恢复的 standalone 批次：2026-12-01

[实际转换与续跑记录](route-a-standalone-batch-20261201.json)记录固定源码对真实
24A446 launchd／dyld 的批处理：2,409／5,385 处等长改写、150／347 个 4 KiB
代码页独立校验，输出与历史 v3 逐字节相同。再次 `--resume` 重新验签后复用
两个成功项，批次组合检查通过。系统包清单、目录链接与 decoder 目录变化导致的
三次原失败均保留；最终重试没有更改解码器门禁。

20 项新入口测试通过、0 跳过；执行源码的完整 CI 为 1,226 项、0 失败、1 跳过。
这组结果只证明所列两个离线文件及其可恢复批次。dyld 的 236 条 TCHANGE 仍保留，
外部 owner、完整共享缓存、运行分流与 OS boot 未验证。入口和限制见
[批处理说明](../ROUTE_A_BATCH.md)。

## 完整 fileset 接入 TB371FC：2026-11-29

[本轮摘要](route-a-fileset-tb371fc-20261129.json)记录 attempt021 的三次独立板级执行：完整 95 MB 映像的 boot_args 后移，复用 CHRP bank，补上 Image4 的 SHA-384 算法属性后到达 AMFI 接口未发布的实际停点。只读观察确认 AMFI 模块进入并返回 0、Image4 接口已发布，但 AMFI 表仍为 NULL。新增 sandbox 启动依赖的严格构建停在一处未解析引用，未产出或运行新候选。93 项定向检查通过；这组结果不提升 OS boot、Darwin userland 或实机资格。

## 两个真实 XNU 入口共用 board profile：2026-11-29

[本轮共享配置证据](route-a-shared-board-profile-20261129.json)记录同一只读源码快照下的五条真实路径：通用入口 TB371FC／virt、CoreCrypto TB371FC 正例／负例及 virt 默认正例。通用入口的真实单步分别为 `0x90511488 → 0x9051305c` 和 `0x50511488 → 0x5051305c`，随后原候选都停在 `0xfffffff007a06264` 的 Data Abort。CoreCrypto 的两个正例通过 POST、五组消费者、完整初始化返回与 PACGA key 初始化，随后同停 Image4 缺失；board 负例返回 `-2074`，provider／PRNG／PACGA ready 保持未发布。

98 项定向回归通过、0 跳过。首次误用仅编入 `tb371fc` 的 QEMU 跑 virt 时，两次 guest 均未启动、资格标志为 false；原失败报告保留，换用已核验的 Debian QEMU 10.0.13 后，在新目录完成 virt 默认参数验证。所有成功 QEMU 均已回收，三个 CoreCrypto 进程组确认不存在，全部输入和旧报告复核不变。通用固定平台候选与 CoreCrypto/PACGA 候选没有混用。实现和仍未完成的驱动／SMP／用户态范围见[迁移审计](../ROUTE_A_TB371FC_QEMU.md)；本轮不提升整机或实机资格。

## TB371FC QEMU 主核与 CoreCrypto：2026-11-29

[本轮实际运行摘要](route-a-tb371fc-qemu-20261129.json)记录自有 `tb371fc` board 上的正例和 POST 负例。真实 UART 与 GDB 观察确认 EL2→EL1h、19.2 MHz，以及未修改的 XNU 入口分支 `0x90522488 → 0x9052405c`。正例通过真实 CoreCrypto POST、五组消费者向量、完整消费者返回和 PACGA 启动密钥初始化，随后停在 `image4 interface not available`；负例修改一个 POST HMAC 位后进入真实失败 panic，provider/PACGA 保持未发布。

92 项定向回归通过、0 跳过。专用内存布局、GENI trampoline、非零 SoC 基址、8 KiB 空 CHRP 银行和复现命令见[启动路径说明](../ROUTE_A_TB371FC_QEMU.md)。这是普通 ARM64 XNU 12377 候选在模拟板主核上的结果；完整 SMP、XNU GENI 控制台、PACGA SVC 往返、Darwin userland、iPadOS 27 和物理平板资格保持未验证。原厂 Android、fileset 与其他实验的状态不由本记录改变。

## 普通 ARM64 fileset 原生输入：2026-11-29

[本轮摘要](route-a-fileset-native-20261129.json)记录真实 CoreCrypto/PACGA 对象的新链接产物：普通 ARM64 / subtype 0，split-segment v2 与 format 6，103,102 个普通指针。两个读取器逐项相同；固定上游 XnuPrelink 的原地与分段移动均消费 426,839 条真实 split 记录。10 项定向测试通过、零跳过，10,090 项链接输入前后不变。

新产物是未封印的预链接输入，Image4/AMFI 转换及执行仍未完成，OS boot 为 false。首次独立 checkout 路径绑定失败、第二次 kernel 页尾指针解析失败的报告保留；Apple ld64 对 kernel 指针跨页的真实语义及复现入口见[实现说明](../ROUTE_A_FILESET_NATIVE.md)。

## 非 TPRO 入口账本与已编译 syscall 绑定：2026-11-26

[公开摘要](route-a-nontpro-static-20261126.json)记录固定原始 dyld 的完整候选清单：236 条 TCHANGE、932 次跟踪寄存器访问、119 个真实函数区间。最终候选的 syscall 38 实际表项、编译对象重定位和完整目标函数已逐字节绑定，namespace 0 返回 ENOTSUP；真实 XNU SVC／过滤器／返回路径仍未执行。

完整账本验证的 13 项定向回归通过、零跳过，实际分析峰值 RSS 32,684 KiB。后续 linked-segment 两项边界变体因资源准入退出 75 尚未运行，已验证版本与后续变化的源码摘要分别记录。全部路径组保持 open，片段 QEMU 尚未编译／运行，A01／Darwin／OS／板级资格 false。实现和命令见[非 TPRO 启动检查](../ROUTE_A_NONTPRO_STARTUP.md)。

## 固定指令计时与不完整快照：2026-11-26

[run005 公开证据](route-a-qemu-instruction-clock-20261126.json)记录 `instruction-1ns` 模式下的真实失败：入口单步通过，首异常为 Data Abort，ELR `0xfffffff007a06264`、FAR `0x150`、ESR `0x96000005`。随后 debugger 入口的 34 个 core 寄存器仍完整，但 `x3`／SP 超出原允许窗口、panic format 在 512 字节内没有 NUL，因此快照为 `partial`，完整资格 false，诊断器退出 2。QEMU 被主机正常停止并回收的退出码 0 不改变该失败结果。

三份 guest 生成物与 run003／run004 相同；QEMU 的实质配置变化为固定 icount，runner 源码的 clock-mode 控制和报告字段变化另列，不声称观察程序字节一致。固定候选静态核对已定位 `_crypto_random_kmem_ctx_size` 的 provider 调度读取及 panic caller；fault 前的 X8／global／LR 尚未动态确认。原报告为 26,996 字节，SHA-256 `bf1125b86142f2997168576991430b097f75ab484a41968a55b33614b3b72fb6`，输入复核不变。没有扩大观察边界、重写旧结果或提升板级／OS 资格，详见[诊断文档](../ROUTE_A_QEMU_ENTRY.md)。

## 同一启动输入下的 debugger 快照：2026-11-26

[run004 公开证据](route-a-qemu-debugger-20261126.json)记录固定候选在 `_DebuggerTrapWithState` 首指令前的真实停点：`PC=0xfffffff0072f5ef4`、EL1t、34 个 core 寄存器完整，`db_op=3`。两段字符串、8 字节 cursor cell、256 字节参数槽与 256 字节栈窗口均在有限范围内读取成功，没有截断。参数槽已捕获 `1.984 ms >= 1.920 ms` 及 start／end 计数，实际差值对应 1.984688 ms；两处 caller `BL` 和首个 panic 字符串的固定候选静态来源另列，避免与现场读取混同。

原始报告为 26,398 字节，SHA-256 `931db1b66f0c30ea58980f470a386e345e3e2be6bfb0582632ee475412b25071`。独立重放检查确认原 run003 报告及产物未变，新 ADT／boot buffer／trampoline 与其相同；观察器增加了入口快照，尚不声称运行时确定性。该轮停在函数体执行前，未实际触发异常；计时阈值来源与时钟行为继续独立分析，板级、实机、完整 MMU／slide 与 OS boot 仍未通过。

实现与模式边界见[入口诊断](../ROUTE_A_QEMU_ENTRY.md)。59 项定向回归通过，新增 26 项另经独立复跑；实际运行使用 `d9052126`，CI 结果以相应提交为准。run001–003 的既有失败与观察记录保持不变。

## 独立 QEMU 真实入口与首异常：2026-11-26

固定普通 ARM64 平台候选已在标准 QEMU `virt`／Cortex-A76 中实际执行入口分支。硬断点与单步记录 `PC 0x50511488 → 0x5051305c`、`x0=0x52000000`、EL1h，随后在 `0xfffffff0072f5fe4` 捕获 Undefined Instruction，原指令字 `0xe7ffdeff`。这是合成启动输入下的内核执行证据；完整 MMU／slide、TB371FC 实机与 27 OS 启动仍未验收。

[本轮摘要](route-a-qemu-entry-20261126.json)保存三个独立尝试：run001 在 QEMU 启动前暴露 multicall 工具名错误；run002 在初始暂停态暴露 GDB XML 前缀兼容问题；run003 使用 `1768703` 完成入口观察并记录首异常。原始 run003 报告为 15,859 字节，SHA-256 `321b7e4c5947ae6d5dfd13e467dd516fef20aa62b9f0d53227736131f7213370`，全部声明输入复核不变；QEMU 由主机在捕获异常后停止并回收。原始失败与历史 loader 报告保持不变，公开摘要的地址均保存为十六进制字符串。

实现、复现命令及范围见[入口诊断](../ROUTE_A_QEMU_ENTRY.md)。33 项定向回归本地与独立复跑均通过；它们与真实候选执行、随后 CI 分别记录，不分发内核或生成镜像。

## DarwinBoot 初始映射前缀所有权：2026-11-26

[本轮主机摘要](route-a-allocation-prefix-20261126.json) 记录固定 DarwinBoot 原版与修复版真实 C 的合成 memory-map 检查：12 项定向测试通过、0 跳过，独立 probe 的 8 组分配回合通过。原版没有拥有／清零 kernel PA 前的 16 KiB，修复后的 allocation、清零、cache 参数及失败释放范围一致。修改保持原 kernel PA 与 `boot_args.memSize`，并明确最后 16 KiB 广告内存仍未初始映射。

完整来源、补丁与复现入口见 [分配前缀说明](../ROUTE_A_ALLOCATION_PREFIX.md)。[CI](../../.github/workflows/source-check.yml) 新增固定源码准备与 `ROUTE_A_ALLOCATION_SOURCES`，使这组真实 C 测试进入 `check_route_a.py`。本记录是 **host synthetic-map only**，不是新的 CI 成功收据；没有编译完整固件、调用真实 UEFI allocator、执行 cache／MMU 或启动内核与系统。

## 真实候选的 DarwinBoot 主机加载合同：2026-11-24

平台候选 `46eff436…` 已通过固定 DarwinBoot 原始 parser／段复制代码、完整 local pointer 表和真实 `boot_args` 声明的主机检查。第三次执行返回 `host_loader_contract_verified`；两个原始失败报告及对应 driver 的精确恢复 patch 保留。完整实现、来源与条件见 [加载合同](../ROUTE_A_LOADER_CONTRACT.md)。

| 记录 | 实际结果 | 范围 |
| --- | --- | --- |
| [本轮汇总](route-a-loader-contract-20261124.json) | 同一候选的 10 个已加载段、23,035,904 字节 heap 映像、入口直接分支和 1,152 字节 boot_args 布局通过；16 项输入前后一致 | host parser／字节／ABI 成功；物理内存、ADT、MMU 交接和设备 entry 未执行 |
| [第一次失败](route-a-loader-20261124/attempt-001/report.json) | 外层未支持真实段表中的 `SG_NORELOC=0x4`；三个 host verified 为 false | 未进入 C 编译或装载；后续按固定 loader.h 语义显式支持该注记 |
| [第二次失败](route-a-loader-20261124/attempt-002/report.json) | 外层发现非空 local relocation 表；三个 host verified 为 false | undefined／external relocation 为 0；后续增加全表验证，未静默忽略表 |
| [第三次成功](route-a-loader-20261124/attempt-003/report.json) | 102,103 条 local unsigned64 全部检查，0 跳过／改写；102,101 个 section 内目标与 2 个精确空边界；实际复制后指针字节一致 | 固定零虚拟 slide 合同；不证明运行时 slide、通用 fixup 闭包或 CPU 未对齐访问 |
| [原始产物与版本链](route-a-loader-20261124/README.md) | 三份原报告、传输清单、实际生成 C 的原字节文本、空编译日志与原许可证；v3→v2→v1 精确恢复已验证 | 生成内核映像和 host shared library 只记录哈希，留在仓库外 |
| [本地回归日志](route-a-loader-20261124/local-regression.log) | 新增 loader 32 项／0 跳过，其中 7 项实际提取生产 C；完整入口报告 `Ran 295 tests`、`OK (skipped=10)` | 9 个 pager C 因本地缺 prepared tree 跳过，1 个 fileset 编译类因本地无 Clang 跳过；不称完整 CI，后续 CI 单独记录 |

原 229 份源码／许可证清单和 13 个 catalog 区域检查均通过。本轮没有执行内核指令，也没有更改 27 系统、桌面或整机硬件的验收状态。

## 平台组件编译、归档与独立链接：2026-11-24

`ArmDTPlatform` 与 `ArmCpu` 已用成功通用内核的真实 C++ 配方、自建 Clang 和 XNU 头文件完成编译、归档与成员字节核验。来源绑定的 `cpu.c` callback 对象也已真实编译通过，并在第四轮与两个 provider 一同通过独立内核链接，产物为 21,942,456 B 的普通 ARM64 / subtype 0 候选，目标为 iOS 27.0。完整来源、命令和验收边界见 [平台组件结果](../ROUTE_A_PLATFORM_RESULT.md)。

| 记录 | 实际结果 | 范围 |
| --- | --- | --- |
| [平台归档汇总](route-a-platform-archives-20261124.json) | 两次真实 compile 退出码 0、stderr 空；两份 Darwin archive 成员与对象 SHA 相同；9 项保护输入前后一致 | 编译、归档和符号名字比较；实际内核链接另行记录 |
| [第一次编译失败](route-a-platform-20261124/attempt-001/report.json) | ArmDTPlatform / ArmCpu 分别出现 9 / 10 条警告升级的 error；旧输入保持一致 | 构建器重置 warning policy 时丢失了成功 kernel recipe 已有的两个 Clang 兼容选项 |
| [第二次编译成功](route-a-platform-20261124/attempt-002/report.json) | 恢复原 recipe 中已存在的两项，保留 `-Werror` 和 ABI 检查；两份 archive 完成 | 原始 report、两组件符号与依赖清单、编译 stderr 均保留；生成对象和 archive 留在仓库外 |
| [Kernel callback 记录](route-a-kernel-callback-20261124.json) | 第二轮真实 C 编译、有界 TRUE / FALSE 调用与 resume 检查通过；415 条输入回执一致 | 首轮检查器失败、新检查器对旧对象的只读复测、第二轮真实编译分别记录；未验证 sleep 运行 |
| [独立链接记录](route-a-platform-link-20261124.json) | 第四轮 baseline 完整 SHA 一致；新 `cpu.o`、两个 archive 成员、constructor、metaclass 和最终符号验收成功；1,137 项输入一致 | 四次尝试及原始失败均保留；整板依赖、运行时驱动匹配和 OS boot 另行验收 |
| [新平台候选限定审计](route-a-platform-kernel-audit-20261124.json) | 单一候选的 3 段、2,225,150 个四字节字；非 HINT PAuth / 精确 POE2 形式均 0，XPACLRI 181，未定义符号 0 | 保留规则覆盖的编码统计；完整 ISA、可达性、系统寄存器和启动资格仍未验证 |
| [实现 CI 记录](route-a-platform-validation-20261124.json) | `09e02e6` 实际 267 项、0 跳过；229 份原始源码／许可证保持一致，源码准备成功 | 仓库回归与真实 compiler / linker 执行分开记录 |

归档阶段的名字比较曾单独记录 ArmCpu 的可选弱引用 `_arm64_platform_sleep_hook`；真实 linker 指出了 kernel callback 缺口，后续通过固定来源的 `cpu.c` 三处接线解决。[独立链接入口](../../scripts/link_route_a_platform.py) 先重现原候选的完整 SHA，再检查唯一对象替换及平台成员的实际装载。装载通过后，驱动初始化、完整睡眠恢复与 TB371FC 启动仍须单独验收。

## 通用内核编译／链接成功：2026-11-24

第二轮真实 builder 已返回 0，生成普通 ARM64 `MH_EXECUTE`、subtype 0 的通用候选。完整说明见 [ROUTE_A_GENERIC_KERNEL_RESULT.md](../ROUTE_A_GENERIC_KERNEL_RESULT.md)。

| 记录 | 实际结果 | 范围 |
| --- | --- | --- |
| [第二轮通用候选构建](route-a-generic-kernel-build-20261124.json) | 1,086 个 `.o` / `.cpo`；link filelist 有 1,067 个非空行；候选为 21,905,888 bytes（20.89 MiB）；0 编译 error | `generic_kernel_compiled_and_linked=true`；完整 TB371FC profile、provider/archive、ISA 与 27 启动仍未验收 |
| [真实 debug.o 中的 fileset helper](route-a-compiled-fileset-helper-20261124.json) | 整份 `debug.c` 编译完成；helper 使用 `0xd50320ff` HINT 字；分支重定位仍指向 `_panic` | 关闭首次源码编译阻塞；不覆盖其他函数、外部 archives 或硬件执行 |
| [候选有限编码与符号检查](route-a-kernel-candidate-audit-20261124.json) | 3 个区域、2,220,163 个候选 4 字节字；分类器识别的非 HINT PAuth 为 0，精确 POE2 TCHANGE 为 0，180 个 `XPACLRI` HINT；未定义符号为 0 | 指令区间和规则范围固定；不证明可达性、全部 ISA 或完整板级依赖 |
| [原始审计证据目录](route-a-kernel-audit-20261124/) | 原始报告、180 条位置记录、Mach-O 几何、工具输出、执行脚本、固定分类器和逐文件摘要 | 保留实际执行快照；复跑须使用新目录，不覆盖这些记录 |

第二轮记录保留真实 driver、源码、工具和产物摘要。原 builder 中 `kernel_compiled` / `kernel_linked` 表示完整候选资格，仍为 false；通用候选实际编译／链接成功单独记录，避免把板级与启动资格一并提升。第一次失败的 716 个对象、日志和报告继续留存。

## 定制编译器完成与首次内核失败：2026-11-24

提交 [ce834a0](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/ce834a0e2e9d63803d920f39f30012e4759102cf) 的 [CI](https://github.com/cyjin-yl/UniXNU-tb371fc/actions/runs/45221437252) 已通过 **210 项回归，0 跳过**，以及固定源码 staging。原 71 项基线与补齐 headers 后的清单保持历史摘要，独立 fileset 修复层已实际应用；[本轮回归与 staging 记录](route-a-build-fix-validation-20261124.json) 绑定提交、作业、artifact 及最终源码摘要。完整 XNU retry 的实际执行结果另行记录。

| 记录 | 实际结果 | 范围 |
| --- | --- | --- |
| [定制 Clang 与组合工具链完成](route-a-toolchain-success-20261124.json) | Clang 24 固定源码构建完成；19 个 XNU 类型语义断言通过；19 个最终工具输出有摘要 | 旧探针未证明完整指令集；新发现的默认 Apple CPU 问题另行修复 |
| [首轮真实 XNU 编译失败](route-a-first-kernel-failure-20261124.json) | 716 个目标文件；无条件 PAuth builtin 产生唯一 Clang error；builder 返回 2 | 没有完整 kernel candidate、link filelist 或 OS 启动结果 |
| [fileset panic 修复实际测试](route-a-fileset-ptrauth-20261124.json) | 定制 Clang 4/4 真实回归通过，0 跳过；保留两个前次失败与 generic codegen 结果 | [修复说明](../ROUTE_A_FILESET_PTRAUTH.md)；本记录未替代真实 compiler wrapper 验收 |
| [真实生产 Clang wrapper 检查](route-a-production-shim-20261124.json) | 3 次真实编译、7 项返回地址检查通过；参数来自 frozen builder；compiler/shim 摘要前后一致 | 普通 ARM64 返回地址样本使用 generic CPU 和兼容 HINT #7；完整内核 ISA 仍未审计 |

此前“Clang 正在构建”的快照保持原样。新增记录绑定实际完成的旧 driver、真实 compiler SHA-256、原始报告与完整失败日志的摘要，不将后来修订的脚本当成旧构建执行过的版本。

## 先前工具链、局部路径与构建输入：2026-11-23

提交 [3a52649](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/3a52649f837f49f8df638d165f3dbbb7aa20e953) 的两个 [CI 作业](https://github.com/cyjin-yl/UniXNU-tb371fc/actions/runs/45181619136) 均通过：**191 项回归、0 跳过**，229 份原始源码／许可证摘要保持一致。33 项 TPRO 回归、9 项工具链回归与 6 项首次构建入口回归包含在总数中；9 项提取真实 pager C 的检查仍实际执行。

| 记录 | 实际结果 | 范围 |
| --- | --- | --- |
| [真实 dyld 局部路径](route-a-tpro-local-paths-20261123.json) | 固定原始文件实际重跑；4 个入口均匹配，2 个条件区域闭合 | 另外 2 个仍有调用／异常／间接转移缺口；全程序和全部 236 处 TCHANGE 未证明 |
| [首轮构建输入 staging](route-a-kernel-staging-20261123.json) | 7 份固定源码；21 个已有 header 保留，5 个 TrustCache header 新增 | 包含 artifact、原始报告、原始／新增后 inventory 摘要；未执行完整 XNU builder |
| [主机工具语义验收](route-a-host-tools-smoke-20261123.json) | 3 组自写样本，15 次真实命令成功；工具前后摘要一致 | 普通 ARM64 archive/kernel-mode 链接、MIGCOM 生成、LZFSE 往返；完整 XNU 和 SDK 未验证 |
| [候选内核能力发布源码核对](../ROUTE_A_TPRO_KERNEL_PUBLICATION.md) | 已检查的 exec 函数没有构造两个 TPRO 键，有 security_config 发布与继承 | 最终 generated config、pmap 选择、commpage 实际值及其他写入者仍需核验 |
| [MemoryManager 调用边界](../ROUTE_A_MEMORY_MANAGER_CALL.md) | `0x719c` 定位到 syscall 38 / crossarch 查询，核对候选内核错误返回 | 后续字符串扫描、commpage 与最终 syscall 约定未验证；原 blocker 保持 |
| [实际构建任务快照](route-a-build-execution-20261123.json) | 定制 Clang 正在编译；host components 与 staging 已完成；接续任务已启动 | 记录时完整 kernel builder 尚未开始，后台完成状态必须另取新记录 |

公开 staging 报告只替换 CI 临时目录前缀，主机工具报告只替换开发工作目录前缀；原始报告 SHA-256 保留，其他摘要和结果没有改变。实际开发容器 staging 得到与 CI 一致的 XNU source inventory。主机工具样本使用 stock Clang 19.1.7；定制 Clang、最终组合工具链与完整 builder 的结果单独记录。

主机验收脚本与这些文档随后发布于 [0e0edaf](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/0e0edaf6d65ea4b28eb795a466005ef9b34ca73f)，其 [CI](https://github.com/cyjin-yl/UniXNU-tb371fc/actions/runs/45183600246) 同样实际通过 191 项回归、0 跳过及 source/header staging。CI 不执行远端主机样本，样本的实际报告另有工具与输入绑定。

## 前次源码准备集成：2026-11-23

提交 [5524e74](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/5524e745ea50c71916b8abeb718b167e2d3c3350) 的两个 [CI 作业](https://github.com/cyjin-yl/UniXNU-tb371fc/actions/runs/45173610144) 均通过：

- [本轮验证汇总](route-a-continuation-validation-20261123.json)：**162/162 项，0 跳过**；包含 9 项提取真实 pager C、19 项 TPRO 审计和 23 项内核准备测试。
- [通用内核源码准备报告](route-a-kernel-preparation-20261123.json)：71 项补丁实际应用，6,119 个源码条目有摘要，普通 arm64 配置探针生成 subtype 0 的 Mach-O 对象。

这是架构、Darwin 26 兼容和 plain-pager 源码子集。1 项依赖板级 PMGR/watchdog 的 boot-progress 补丁明确延后，完整 profile 未应用。该次记录中完整 XNU 尚未编译／链接／启动，Clang 18.1.3 的 XNU type builtin 探针实际失败；后续定制工具链与通用候选成功结果见上节，历史 JSON 保持原样。

该次 162 项检查没有重新执行首轮设备函数或 Apple 用户空间改写，也尚未重新采集 TPRO 真实输入。后续 TPRO 重跑见上节；下列首轮 JSON 保持原样。

## 首轮结果：2026-11-23

对应成果提交：[eb2ccfa](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/eb2ccfaa6bf93b542c0234f28efd7ec93d3c7c61)。[该提交的 CI](https://github.com/cyjin-yl/UniXNU-tb371fc/actions/runs/45146081342) 已通过；完整回归为 120 项，其中包含 9 项提取真实 pager C 的测试，0 跳过。后续提交的检查结果应查看 [Actions](https://github.com/cyjin-yl/UniXNU-tb371fc/actions)，不沿用本次数字。

| 记录 | 结果 | 范围与限制 |
| --- | --- | --- |
| [验证汇总](route-a-validation-20261123.json) | 120/120 主机检查、229 份原始源码／许可证摘要 | 全局启动、完整 ISA、整机硬件仍为未验证 |
| [设备原生测试](route-a-native-20261123.json) | 23/23 组；46 次基准与转换函数的独立子进程执行 | TB371FC Android 环境；合成函数，不是 Darwin 程序 |
| [独立汇编器](route-a-assembler-20261123.json) | 原始编码 54/54；普通替换编码 45/45 | GNU Binutils 2.44；9 条拒绝向量只核验原始编码 |
| [输入 profile](route-a-input-profile-20261123.json) | 27.0.1 / 24A446、iPad17,3 / j820ap 清单信息 | 清单身份与任意输入文件的归属证明分开 |
| [真实输入提取](route-a-extraction-20261123.json) | 官方镜像来源、工具与两个原始文件哈希 | 分段读取统计仅限记录范围；没有分发系统文件 |
| [launchd 改写](route-a-launchd-27.0.1-20261123.json) | 2,409 处；150 个 4 KiB 签名页独立验证 | 暂存输出；Darwin 进程未启动 |
| [dyld 改写](route-a-dyld-27.0.1-20261123.json) | 5,385 处；347 个 4 KiB 签名页独立验证 | 236 条 FEAT_S1POE2 指令保留；目标 ISA 未全部证明 |
| [TPRO 局部分流](route-a-dyld-tpro-20261123.json) | 部分构造、callback 和保护栈分支核验 | 早启动、键注入及全部路径仍不完整 |

`launchd` 和 `dyld` 的原始 cdhash 均在匹配 trust cache 中找到；新条目的属性已准备，但 `owner_trust_bundle_installed=false`。签名代码页验证通过不表示 Apple 签名有效或内核已经接受产物。

## Sosetta 每线程 `machine_thread` 与 `sleh.c` / `status.c` Rust FFI 异常往返

[2026-12-04 每线程异常往返与生命周期摘要](sosetta-xnu-mthread-sleh-probe-20261204.json) 记录从 SHA-256 锁定的公开 XNU `12377.121.6` 与当前补丁逐字提取的 `struct machine_thread`、`status.c`、`sleh.c` 生产代码同零浮点 `libsosetta_rt.a` 静态链接后，在 `qemu-tb371fc` `11.1.3` `cortex-a77` 及上游 QEMU `cortex-a76`、`cortex-a55` 上开启 4 KiB Stage-1 MMU 实跑 22 / 22 项检查全部通过（EL1 C/Rust `.text` 0 条 FP/SIMD、0 个旧全局表符号、65 页对齐碰撞线程零驱逐），以及升级后的 65 线程 `sosetta-el1-probe`（15 / 15）和物理 `TB371FC` 三簇 EL0 `DIT`/`SSBS` 24 / 24 `SIGILL` 取证。完整 XNU 调度器启动、Apple 用户态与真机 XNU 启动保持 `false`。

## Sosetta 实机指令重放

[2026-12-01 原生重放摘要](sosetta-native-replay-20261201.json) 记录 TB371FC CPU 0、4、7 各 8,320 个转换用例全部与源指令参考状态一致，原指令也全部在各目标核上产生预期 SIGILL。源 QEMU 10.2.2 自检通过，替代和跳过均为零；共有 24,960 次原生转换序列执行。摘要绑定 guest、用例流、参考输出、实际输出、工具与源码身份。内存比较包含完整 128 字节红区，并排除 32 字节临时 spill 区；真实 Apple 用户空间、完整共享缓存和系统启动不由这轮合成指令执行获得资格。

## 源码与补丁证据

| 记录 | 用途 |
| --- | --- |
| [CFG／缓存工具来源](../../upstream/route-a-sources.json) | 固定上游 commit、原始文件摘要及许可证 |
| [pager 来源与各阶段摘要](../../upstream/route-a-kernel-sources.json) | 四个 XNU 文件、前置补丁、本地补丁与应用／反向恢复状态 |
| [提取工具来源](../../upstream/route-a-extraction/sources.json) | ipsw、go-apfs、type 4 补丁与工具版本 |
| [内核补丁说明](../ROUTE_A_PLAIN_AUTH_PATCH.md) | 支持范围、提取 C 验证与没有覆盖的内核集成 |
| [开发验证命令](../../DEVELOPMENT.md) | 完整主机检查入口及跳过项的含义 |

CPU 翻译粒度、XNU VM 页、CodeDirectory 签名页和 dyld slide 页分别记录；表中的 4 KiB 签名页不表示完整内核已经选定同样的页大小。

## 后续审计与准备入口

- [TPRO 审计器](../ROUTE_A_TPRO.md) 对固定 24A446 原始 dyld 生成清单及四个保守局部路径结果；合成回归与真实输入执行分别记录。
- [普通 arm64 内核准备器](../ROUTE_A_KERNEL_BUILD.md) 和 [首次 builder 的 staging](../ROUTE_A_FIRST_KERNEL_BUILD.md) 实际结果保存在 CI 的 `route-a-kernel-preparation` 产物中。源码应用、配置探针、输入准备、完整编译与启动状态分别记录。
- [定制工具链](../ROUTE_A_TOOLCHAIN.md) 提供可恢复构建、19 项 compiler 语义断言和主机组件验收。成功组件 manifest 绑定源码和产物，不凭文件存在认定已通过。

## 后续记录需要包含什么

新增结果应绑定输入与产物哈希、源码提交、工具版本、命令、执行环境、成功／失败／跳过数量及实际覆盖范围。首轮 JSON 保持原样，以新文件记录后续进展。公开记录省略序列号、账号、凭据、私有路径和无关设备日志。

对于系统集成，分别标记：

- 静态分析和输入覆盖是否通过。
- 改写产物和独立哈希检查是否通过。
- 完整内核是否编译／链接，是否在设备启动。
- Darwin 进程、图形桌面与每项硬件是否实测。

任何一层成功都不自动证明后一层。当前通用内核候选已完成源码编译／链接，完整 TB371FC 板级依赖、ISA、27 用户空间和实机启动仍待集成；下一步见 [路线图](../../ROADMAP.md)。
