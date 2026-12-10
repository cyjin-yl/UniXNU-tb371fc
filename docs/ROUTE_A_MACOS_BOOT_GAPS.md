# macOS 距离在 TB371FC 启动还有哪些关口

更新：2026-12-05，Asia/Shanghai。2026-12-04 的原始构建分段历史保留。目标设备为 Lenovo TB371FC / Snapdragon 870 / Adreno 650。

## 当前结论

macOS 独立配置已完成真实源码编译、CoreCrypto、PACGA、AppleImage4／AMFI 注册和 trust-cache 初始化返回。2026-12-05 在独立 TB371FC QEMU 中新增 [VM finalizer 返回及 bsd_init 入口实测](ROUTE_A_MACOS_VM_HINT.md)，已越过此前的 contiguous hint 断言；但 BSD 后续和 Apple 用户空间仍未验证。另一个当前线程状态的板级 XNU 能经过 UFS、APFS 和签名根盘运行自写 Darwin PID1。**尚未实际启动 Apple macOS 用户空间，没有 macOS 桌面或物理平板 XNU 启动结果。**

当前最需要推进的是 BSD 初始化后续路径、匹配的根卷与真实 Apple dyld、launchd、shared cache 的运行合同；Image4／AMFI 的真实接口注册和 trust-cache 初始化返回已有独立 QEMU 证据。代码转换、内核链接、模型 PID1、Apple 用户空间、物理设备和桌面分别验收。现有证据无法给出可信的剩余百分比或天数；首次 Apple 用户空间执行尚未开始，不能用已改写指令数量换算系统完成度。

## 这轮补齐的内容

| 工作 | 真实完成的结果 | 仍需独立证明的范围 |
| --- | --- | --- |
| macOS 源码与 OS 配置 | 130 项准备补丁、3 个当前 runtime header、6,123 个源码条目；独立 `macosx` / `XNU_TARGET_OS_OSX`，真实构建到 1,107 个对象，22,559,808 B 的普通 ARM64 subtype 0 候选，未定义符号为 0 | 这是 bootstrap 候选；真实 runtime、全部平台 providers、fileset 和 Apple 用户空间不是链接自动获得的结果 |
| macOS PACGA / Rust FFI 补链 | 原 bootstrap 逐字节复链通过，再从自己的 recipes 重编 status/sleh/locore，149 项 assym 不变；22,646,008 B 候选、0 未定义符号，正常 archive 查找和严格复合 ABI 身份检查通过 | 该阶段只证明补链；下行 source-CoreCrypto 候选另有实际早期执行，完整异常往返与线程生命周期仍需运行 |
| macOS source CoreCrypto 与平台 | 529 C 单元、56 槽 ABI、两个真实平台 archive 和 CPU callback；22,984,856 B 候选、0 未定义符号；QEMU 正例完成 POST／PRNG／PACGA key／5 组消费者，坏 HMAC 负例在发布状态前拒绝 | 零尺寸显示进度条断言通过 `-noprogress` 解决，后续 Image4 注册和 VM finalizer 已在独立 QEMU 验证到 BSD init 入口；Apple 用户空间仍未运行 |
| macOS PFZ | 修复基础 Armv8-A 不支持的两条 `CASA`；PFZ 内只尝试一次 `LDAXR/STXR`，失败交回已有公开重试路径；实际原函数/替换各 2,620 检查、强制 reservation 丢失 2,635 检查通过 | QEMU 函数执行，不包含真实调度、WFE/backoff 等待分支、多核压力或 macOS 进程 |
| macOS 可选 owner/exit hooks | 修复三个真实缺失符号；共享授权状态保持 `0 / NODEV`，原验签和授权写入不变；可选 trace 显式启用才要求真实 provider | host consumer 测试未执行实际 APFS 验签或 XNU 进程退出；没有默认授权或成功 provider |
| 当前 Sosetta 线程状态 | 刷新目标 headers，重新生成 assym 并对照全部 149 项定义；修复 archive 跨成员排序和 PACGA 复合身份；板级候选 22,979,360 B、0 未定义符号，新集合回放有 54-case 完成行和 37 条 PID1 心跳 | 旧身份错误实际被拒绝并保留记录；新 owned PID1 回放不能覆盖全部 Rust trap、DIT/SSBS 线程切换或 Apple 用户空间 |
| iPadOS 完整缓存离线产物 | 全部 4,654 映像和 78 文件；32,403,094 处 PAuth、10,044 处 stub、1,432 处跳岛；全部输入 hash 和 362,125 个输出代码页独立验收 | 输入是 iPadOS 24A446；未替 macOS 完整缓存取证；保留指令、两个原 FIPS 失败和一个未证明 PAC 形字仍显式记录 |
| Stub 所有权与重复处理 | RX、对齐、全部映像/元数据范围保护；34 文件、10,044 改写的字节重建通过；第二次转换新增改写为 0 | 不因此推定其他映像或执行路径已原生可用 |
| 平板状态 | 在线 TB371FC 的 Android 报告 `flash.locked=1`、`vbmeta.device_state=locked`、verified boot 为 green | 只是只读属性观察；没有 fastboot 查询、解锁、刷写或当前 XNU 实机入口 |
| 2026-12-08 BSD pthread 观察器、macOS 27.3 ADT、PM8150 SPMI RTC 后端与实机 8 核验证（PR #84/#86/#87/#88/#89） | 合并 VM hint 修复到 `main`；补齐 `com.apple.kec.pthread` 26 槽 LP64 ABI 静态审计与 `_bsd_init`/`_pthread_init`/`_vfs_mountroot` GDB 观察器；补齐 `Mac17,11` / `26C5035r` macOS 27.3 可选 ADT 构建校验器（含 `/chosen/asmb`、`boot-uuid`、`root-matching`、UFS 与 4-aperture SM8250 SPMI v5 RTC）及 4 阶段 kext 闭包；实现并主机验证 TB371FC PM8150 SPMI v5 UTC `IORTC` 后端（`scripts/route_a_tb371fc_rtc/`，12 组 C++17 主机及实机 AArch64 单元测试通过，hook 补丁对固定 XNU 正反向应用通过）；在物理 TB371FC 全部 8 核实测 22 项 ISA 探针、固定 XNU PFZ 3 簇单核 + 8 核 160,000 次跨簇并发竞争（0 错，修补版 LL/SC 快约 18%）与 QARMA-64-5 Arm S-box 8 核 KAT/延时 | 需在持有冻结 Apple 26C5035r 输入的获准 Crater/云 CI 完成目标 XNU 编链和 26C5035r 完整 shared cache 离线转换；QEMU `bsd_init` -> `vfs_mountroot` -> Apple `dyld`/`launchd` 实跑可在 CT102 仅运行这些已构建二进制，CT102 不承担构建、重链接或转换；物理平板 XNU 启动仍需可恢复镜像与引导解锁条件 |

对应证据：[macOS 构建说明](ROUTE_A_MACOS_KERNEL.md)、[macOS runtime 补链](evidence/route-a-macos-runtime-link-20261204.json)、[macOS CoreCrypto 运行](evidence/route-a-macos-corecrypto-runtime-20261204.json)、[PFZ 执行](evidence/route-a-macos-pfz-20261204.json)、[线程重建与回放](sosetta-xnu-thread-refresh-20261204.md)、[完整缓存](evidence/sosetta-cache-fips-preservation-20261204.json)、[stub 重复处理](evidence/sosetta-cache-stub-replay-20261204.json)、[平板只读状态](evidence/tb371fc-boot-state-observation-20261204.json)、[2026-12-08 物理 8 核 ISA 与 PFZ 压力证据](evidence/tb371fc-physical-isa-and-pfz-20261208.json)、[2026-12-08 物理 8 核 QARMA5 与 AArch64 RTC 主机证据](evidence/tb371fc-physical-qarma5-and-rtc-20261208.json)。

## 下一道可验收关口

| 关口 | 目前已有基础 | 完成条件 |
| --- | --- | --- |
| K1：macOS runtime 与内核一致 | 独立 runtime ABI、149 项 assym、正常 archive 查找已核对；source-CoreCrypto POST、PRNG、PACGA key 和消费者已实际运行，负例保持拒绝 | 实际执行完整 XNU 中的新异常往返与线程生命周期；早期 key 初始化不替代 PACGA SVC 往返或调度器测试 |
| K2：macOS 系统集合与加载 | 同版本 Image4／AMFI 已完成真实依赖闭包、注册返回与 trust-cache 初始化；独立 VM finalizer 和 IOKit matching 已实际返回或进入，随后命中 BSD init 入口 | 继续验收 BSD 初始化完整结束、根卷与系统服务依赖，并独立覆盖实际 Apple 进程；不把 BSD 入口视为系统已启动 |
| U1：macOS 完整用户空间输入 | standalone macOS launchd/dyld 已有离线审计与转换；iPadOS 完整缓存转换器已实跑 | 锁定 macOS 自己的主/子缓存、版本、UUID 和根卷布局，完整输出并独立验签；为实际选择的 retained 和 FIPS 消费者路径取得证据 |
| U2：真实 Apple 首批进程 | QEMU 已运行自写静态 Darwin PID1；共享区、pager、普通指针和 TPRO 已有局部实现/观察 | 通过匹配信任条目执行 Apple dyld/launchd，记录第一个真实失败点；验证 shared region、fixups、能力键、异常处理和所需系统调用，然后启动基础服务 |
| D1：物理 TB371FC 内核入口 | 原厂 Android 可运行指令级测试；旧 V135 有历史移植材料；当前设备报告引导锁定 | 准备可重现的目标启动镜像、根卷及具体恢复方案，再核实可用入口；实际取得 XNU 早期、存储、根卷和 PID1 日志；模型设备状态不能代替实机 |
| G1：图形桌面与输入 | 已有设备驱动来源和模型组件 | 真正启动图形服务/桌面，验证 Adreno 提交与完成、显示模式、触控和键盘；后续继续完成电源、休眠、网络、音频等整机矩阵 |

K1/K2 与 U1 可以并行；U2 必须使用彼此匹配的内核和用户空间。D1 需要具体可恢复的产物和实际引导条件。G1 依赖真实系统服务与驱动，不由串口上的 PID1 心跳授予资格。完整验收定义见 [ROADMAP](../ROADMAP.md)。

## 影响“还能差多少”的几个关键事实

### 内核基线与目标系统版本不同

本路线公开源码基线是固定 XNU 12377.121.6 / Darwin 25.5，加所选 Darwin 26/macOS 兼容补丁；macOS profile 名称为 27.3 / 26C5035r。目标用户空间名称不意味着已经使用或重建了该系统原厂内核。KPI、系统调用、IOKit 布局、shared region 和 root 布局必须依实际输入逐层验证。[固定输入与配置](ROUTE_A_MACOS_KERNEL.md)。

上游 kernel 构建刻意保留 `arm64-apple-ios27.0` 平台三元组，通过 `UNIXNU_XNU_TARGET=macosx` 选择 macOS KPI。运行时 archive 的目标必须与实际 link 命令和 Mach-O 平台一致；不能仅按“macOS”名称把所有对象改成另一个平台。

### macOS 输入已知身份与实际材料分别交接

[目标配置](../configs/route-a-targets.json)与固定上游 [26C5035r profile](https://github.com/UniXNU/UniXNU/blob/8542980d02b4d2cc5c32ee3542de1760b2562aac/profiles/os/macos-27.3-26C5035r/profile.toml)已经给出官方恢复包、目标设备和图像身份，本任务不需要重新猜版本。但并非所有同版原始材料都已有可复用的提取回执：

| 输入 | 已有证据 | 下一步需要的材料 |
| --- | --- | --- |
| 26C5035r standalone launchd/dyld | [原容器和 arm64e 切片摘要](evidence/sosetta-real-inputs-20261201.json)、[转换及 verify 结果](evidence/sosetta-reservation-closure-20261202.json)已记录；dyld 保留 1,318 处 | 定位与已有 hash 匹配的私有原件，随后用于真实执行；不同 subtype 切片不能混用 |
| 26C5035r `kernelcache.release.mac17j` | [2026-12-04 同版原件提取回执](evidence/route-a-macos-provider-input-20261204.json)：官方 IPSW 的 ZIP CRC、BuildManifest 设备身份和解压后 SHA-256 `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9` 均已核对；原件 124,518,400 字节 | 用目标自身符号建立 macOS provider 绑定并验证实际注册生命周期 |
| 既有 `mac16j` 符号参考 | [提取回执](evidence/route-a-multiple-kernel-references-20261129.json)明确来自 27.0.1 / 26A434 | 继续限于原参考用途；不能填入 26C5035r 同版输入完成项 |
| 26C5035r 完整 shared cache/root | 同版 BuildManifest 已取得；profile 提供 OS、SystemOS、AppOS 图像 hash 和 APFS volume UUID | 补齐各 component 的实际提取、完整主/子缓存列表、cache UUID、逐文件 hash 与根卷布局；本轮 78 文件是 iPadOS 输入 |

这里的“尚未定位”限定在本轮已有记录和已知工作目录的检查范围，不声称所有机器都不存在这些文件。

### 文件完整与指令可执行是两个不同条件

本轮完整 iPadOS 缓存仍有 1,509,280 处 retained：架构类 1,507,323，Tier 1 1,685，Tier 2 267，独占序列阻断 5。部分代码可能属于启动时不选用的优化路径，但目前不能据此一概判为不可达；实际选择路径要么由正确能力发布绕开，要么有经验证的实现。不能用批量 NOP、人工根或改写报告消除这些台账。[完整原始分类回执](evidence/sosetta-cache-fips-preservation-20261204.json)。

两个非主 CoreCrypto 变体原有的 seal/header 与消费者 HMAC 失败均保留，主库正常重封。显式保留策略允许研究用离线文件集合完成，不授予 FIPS 自检或 Apple 信任资格。真实启动使用哪份库以及相应消费者合同，需要进一步取证。[FIPS 策略与固定 Apple 源码依据](SOSETTA_FIPS_POLICY.md)。

### 自写 PID1 证明的是有限的 Darwin 执行链

现有板级模型经过真实 IOStorageFamily 和 APFS，能加载 owner 签名根盘、执行自写静态程序、输出 `getpid=1` 和心跳。这是有用的内核/根盘/用户态基础。路径 `/sbin/launchd` 在该夹具中对应自写 init，不能据其名称记作 Apple launchd，更不能作为 macOS 桌面证据。[owned root 范围](route-a-tb371fc-owned-ufs-root.md)。

初次内核回放观察到 54-case 完成行和 40 条 PID1 心跳，但其描述符后来未通过严格 PACGA 身份准入。修正身份后重新构建、加载和运行，实际观察到同一完成行和 **37 条心跳**；[新旧结果分别保存](sosetta-pacga-runtime-identity-fix-20261204.md)。新通用诊断 adapter 仍返回 **exit 1 / failed**：外层为 debugger snapshot 不完整，内层为预设入口等待超时，没有观察到该 debugger 入口或取得寄存器快照。QEMU 窗口结束后的退出、回收及 413 个输入不变检查单独成立。有限的 owned 程序观察和诊断失败同时保留，不能用心跳替换一个全局“启动成功”字段。

### 当前物理状态需要单独处理

2026-12-04 的 Android 属性报告引导锁定。既有 Android 用户态指令测试不要求 XNU 引导入口，历史 V135 成功也没有替当前设备完成 27 的引导验收。实机接续要先具备匹配产物和恢复方案，再按实际设备工作区约定处理引导状态；此次没有修改设备引导状态。[本次只读证据](evidence/tb371fc-boot-state-observation-20261204.json)。

## 接续工作记录的要求

每次重建、转换或运行绑定实际源码提交、编译参数、输入/输出摘要和退出状态。原始失败日志和旧候选保留；新测试使用新目录。Apple 系统文件和生成镜像保留在源码仓库外，公开可重跑的脚本和摘要。下一次进展应报告新的实际终点，例如“macOS fileset 经生产 loader 通过”或“Apple dyld 首条指令已执行并定位某系统调用”，不从局部成功推断后续系统资格。
