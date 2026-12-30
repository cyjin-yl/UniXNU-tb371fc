# UniXNU-tb371fc

**Lenovo TB371FC**（联想小新 Pad Pro 12.7，2023；**Qualcomm SM8250-AC / Snapdragon 870 / Adreno 650**）上的 **macOS 27 / UniXNU** 设备适配与原生执行仓库。

![TB371FC 真机上的 macOS 登录界面](docs/images/tb371fc-macos-login-ubwc-2026-12-30.png)

*2026-12-30，平板真机截图，由 Adreno 650 上的 NativeMetal 渲染。时钟处的问号是根分区里缺字体。*

![TB371FC 真机上的 Dock](docs/images/tb371fc-macos-dock-2026-12-31.png)

*2026-12-31，自动登录后的 Dock。问号是根分区里没有的应用；会话约 20 秒后自动注销，原因见[自动登录](docs/ROUTE_A_MACOS_METAL_BUNDLE.md#automatic-login)。*

- 总索引与跨仓库进展：[`cyjin-yl/tb371fc-index`](https://github.com/cyjin-yl/tb371fc-index)（macOS 交接与追踪见 [`tb371fc-index#1`](https://github.com/cyjin-yl/tb371fc-index/issues/1)）
- 配套 QEMU 板级与 Adreno 650 模型：[`cyjin-yl/qemu-tb371fc`](https://github.com/cyjin-yl/qemu-tb371fc)
- 独立纯 Rust 指令转译器（已从本仓库抽离）：[`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta)
- 平板主线 Linux / NPU / UEFI：[`cyjin-yl/tb371fc-mainline`](https://github.com/cyjin-yl/tb371fc-mainline)

原始设备移植基础源自 [`xiuyityer/UniXNU-tb371fc`](https://github.com/xiuyityer/UniXNU-tb371fc)，完整来源与许可证均保留在 [docs/UPSTREAM.md](docs/UPSTREAM.md) 与 [NOTICE.md](NOTICE.md)。

---

## 当前进展（2026-12-26）

路线 A 采用 **公开源码 XNU 12377.121.6 普通 arm64 内核 + 离线/实时 Sosetta 转译（arm64e → Snapdragon 870 Armv8.2-A）+ NativeMetal 直驱 Adreno 650（零 Vulkan 转发层）**。

| 里程碑 / 维度 | 当前状态（2026-12-26） | 证明范围与边界 |
| --- | --- | --- |
| **QEMU macOS 27 用户态启动** | **已跑通**：真实 Apple `dyld`、`launchd`、系统守护进程、`WindowServer`、`loginwindow`、`authd` 与 `SecurityAgent` 已在 8 核并行 A650 QEMU 上运行；`WindowServer` 已通过 NativeMetal 渲染并合成真实窗口与 macOS 光标。 | QEMU `-M tb371fc`（[#171](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/171)、[#182](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/182)–[#186](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/186)）；登录界面完整渲染、`opendirectoryd` 认证与进入桌面（`Dock`/`Finder`）正在推进。 |
| **NativeMetal 直驱 Adreno 650** | **已实现并提速**：在 QEMU 上完成拷贝、清屏、计算着色器与三角形绘制（0 错像素），离线编译 672 份 Apple 系统着色器；已合入 **FC 着色器特化 SCCP 指针格点缓存**（[#191](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/191)，`-sc2-fcspec`，合成 16 特性/12 helper 负载工作量降 **96.1%**、活跃基本块降 **83.9%**）。 | QEMU 真实 A650 硬件模型（禁止宿主 API 透传）；尚未在物理平板 GPU 上运行。 |
| **SM8250 DPU 真翻页** | **已合入**（[#191](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/191)）：新增可选 `tb371fc-dpu-flip=1` 路径（`MobileFramebufferDpuFlip.h` / `MobileFramebuffer.cpp`），支持 2944px 双 LM DMA 翻页、双槽 retired 句柄防竞态释放与超时安全回退。 | 已通过主机 C11 单测并与 `qemu-tb371fc` `qcom-dpu-linear-core` 交叉验证；待物理平板验证。 |
| **零 RAMDisk UFS 正常启动 & GPT 防越界切片** | **已合入**（[#191](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/191)、[#193](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/193)）：`pack.py --ufs-root --ufs-normal-boot`、`rootdev=ufs0` 正常启动内核桥接（`RouteATb371fcUfsNormalIokitRoot`，不改动冻结的 Stage 6A 源码），以及**严格只读、失败关闭的 4 KiB GPT 分区切片读取器**（按分区 GUID / LBA 范围钳位读取，保护实机 UFS LUN0 Android 分区）。 | 主机 C11/UBSan、Python 单测与 XNU 12377 零模糊补丁重放通过（CI 10/10 绿）；待实机启动验证。 |
| **Sosetta 外部运行时** | [源码锁](upstream/sources.lock.json)固定 [`bcd6a63`](https://github.com/cyjin-yl/sosetta/tree/bcd6a6318ab2f7f075c452dd62502244c3c36215)，支持 [CSSC 标量 CNT 离线改写](docs/SOSETTA.md)。本仓通过 `SOSETTA_ROOT` 和 `SOSETTA_BIN` 使用外部 CLI、目标档案、FFI 头和运行时归档。`sleh.c` 优先走整数快路径，需要时才装载 NEON 状态。 | [页级预热](docs/SOSETTA.md)默认关闭，需编译开关、启动参数和受信任的 VM 提供方。该版本的 [W4A16 / W4A8](https://github.com/cyjin-yl/sosetta/blob/20494e55963174de75b008d1a65a0a576d37448e/docs/SM8250_W4A16.md) 属于独立的 `sosetta-accel` 库，未接入 XNU。 |
| **平板真机启动 macOS** | **已能自动登录并画出 Dock（2026-12-31）**：从 microSD 的根分区启动，八核、GPU 服务在线，约 2 分半后登录并显示 Dock。约 20 秒后会话自动注销，因为根分区缺 Finder、SystemUIServer、控制中心和菜单栏。第一次运行时文字有 16x4 像素的花块，原因是 A6xx 的 UBWC 使能位没写；驱动改好后画面干净（[修复前](docs/images/tb371fc-macos-login-2026-12-30.png)）。还没有性能数字。 | [截图](docs/images/tb371fc-macos-login-ubwc-2026-12-30.png)、[过程与原因](docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md) |
| **物理 TB371FC 验证范围** | Sosetta 在平板上的[三簇指令重放](docs/evidence/sosetta-native-replay-20261201.json)只验证指定样本。上游 Linux 用户态的矩阵微基准也不能证明 macOS 桌面或 GPU 性能。 | 首次点亮流程与硬件验收分别见 [First Light](docs/ROUTE_A_TB371FC_FIRST_LIGHT.md) 和[硬件就绪清单](docs/ROUTE_A_TB371FC_MACOS_HW_READINESS.md)。 |

---

## 仓库结构

- `drivers/AdrenoMetal/`：NativeMetal 前端、`FcSpecializationSccp.h` 与 A650 macOS 补丁集（`nativemetal-a650-macos.patch`）。
- `drivers/Adreno650`、`ArmSmmu4K`、`A650Gmu`、`AdrenoPM4`、`AdrenoFirmware`：SM8250 Adreno 650 与 SMMU 驱动源码。
- `package/Tb371fcDisplay`、`Tb371fcGpu`、`Tb371fcTouch`、`Tb371fcButtons`、`Tb371fcInput`：显示帧缓冲（含 DPU 硬件翻页）、GPU、触控与按键集成。
- `package/PlatformPower`、`Tb371fcEmbeddedFat`、`Tb371fcFastbootReturn`、`RootLog`、`UfsProducerGate`：平台供电、引导与 UFS 门禁。
- `patches/`：XNU 12377 普通 arm64 兼容补丁、Sosetta Rust FFI / 未定义指令补丁、`route-a-owner-ufs-root-12377.patch` 等。
- `scripts/`：内核源码准备与编译（`build_route_a_macos_startup.py`、`relink_route_a_fileset.py`）、`route_a_tb371fc_hw_loader/`（`pack.py`、`make_launchd_root.py`、`qemu_check.py`）、`route_a_owner_ufs_root/`（只读 GPT 切片与 `rootdev=ufs0` 桥接）、冻结的 Stage 6A `route_a_tb371fc_ufs/`，以及 `sosetta_cli.py` 纯消费适配层。
- `tests/`：主机 C11/UBSan、Python 单元测试与补丁重放校验。
- `upstream/`：上游固定源码锁定（`sources.lock.json`）与逐文件 SHA-256 清单（`source-manifest.json`）。

> 本仓库**不包含**任何 Apple 原始二进制、macOS/iPadOS 镜像、dyld 共享缓存、设备固件、个人备份、原始串口序列号或凭据。

---

## 快速校验

```sh
git clone https://github.com/cyjin-yl/UniXNU-tb371fc.git
cd UniXNU-tb371fc
python3 scripts/check_repository.py
python3 scripts/check_catalog.py
```

需要转译共享缓存或构建内核运行时时，先按[开发指南](DEVELOPMENT.md#sosetta)在仓库外检出锁定版本，设置 `SOSETTA_ROOT` 和 `SOSETTA_BIN`，再用 `"$SOSETTA_BIN" paths` 核对目标档案与头文件路径。

---

## 核心文档导航

| 文档 | 内容 |
| --- | --- |
| [DEVELOPMENT.md](DEVELOPMENT.md) / [ROADMAP.md](ROADMAP.md) | 本地与云端构建、测试套件、依赖和整机验收矩阵 |
| [docs/ROUTE_A_TB371FC_MACOS_HW_READINESS.md](docs/ROUTE_A_TB371FC_MACOS_HW_READINESS.md) | 实机就绪三路关键路径：FC Shader SCCP、DPU 真翻页、零 RAMDisk UFS 与只读 GPT 切片 |
| [docs/ROUTE_A_TB371FC_FIRST_LIGHT.md](docs/ROUTE_A_TB371FC_FIRST_LIGHT.md) | 无需刷机、从 SD 启动菜单在物理平板首次点亮 macOS 的操作手册 |
| [docs/ROUTE_A_MACOS_BOOT_GAPS.md](docs/ROUTE_A_MACOS_BOOT_GAPS.md) | 距离物理平板启动与完整桌面的剩余缺口与验收条件 |
| [docs/ROUTE_A_MACOS_METAL_BUNDLE.md](docs/ROUTE_A_MACOS_METAL_BUNDLE.md) | NativeMetal 驱动 bundle、离线着色器编译与 `WindowServer`/`loginwindow` 进展 |
| [docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md](docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md) | AIR→NIR→IR3、A6xx PM4 与 NativeAdreno 图形架构 |
| [docs/SOSETTA.md](docs/SOSETTA.md) | Sosetta 指令集审计、静态/实时转译与外部纯 Rust 仓消费边界 |
| [docs/ROUTE_A_MACOS_KERNEL.md](docs/ROUTE_A_MACOS_KERNEL.md) | XNU 12377 普通 arm64 内核配置、补丁与链接 |
| [docs/ROUTE_A_NATIVE_GICV3.md](docs/ROUTE_A_NATIVE_GICV3.md) | Native GICv3 / 架构计时器集成 |
| [docs/CROSS_PROJECT_HARDWARE.md](docs/CROSS_PROJECT_HARDWARE.md) | Linux / QEMU / XNU 共用硬件契约 |
| [docs/evidence/README.md](docs/evidence/README.md) | 历史阶段回执与可复核证据索引 |

---

## 上游历史基线与致谢

- **上游 iPadOS 17.7.11 / V135 基线**：原上游实机记录（`21H461` 桌面、8 核、UFS Data、触控与 Adreno 650）及复现入口保存在 [docs/STATUS.md](docs/STATUS.md)、[docs/BUILDING.md](docs/BUILDING.md) 和 [docs/V135-RESUME.md](docs/V135-RESUME.md)；这些记录不代表 27 路线已在实机完成同等验证。
- **官网设备目录**：根目录 `board.toml` 与 `porting.toml` 遵循 UniXNU 官网目录格式，详见 [docs/CATALOG.md](docs/CATALOG.md) 与 [docs/VALIDATION.md](docs/VALIDATION.md)。
- **致谢与许可证**：基于 UniXNU 社区工作，参考/复用 `xiuyityer/UniXNU-tb371fc`、xVanTuring（Pipa / Adreno 650）、sheng（主线）、FFT-infra（原生 UFS）及 Mesa 等项目（详见 [docs/UPSTREAM.md](docs/UPSTREAM.md)）。根目录默认许可证为 **BSD-2-Clause-Patent**，各组件保留原许可证，详见 [NOTICE.md](NOTICE.md)。
