# 开发指南

本仓库的当前工作是 TB371FC 的路线 A：离线转换 arm64e 用户空间，再以普通 arm64 指针 ABI 推进 iPadOS 27 原生运行。已完成内容见 [证据索引](docs/evidence/README.md)，下一步见 [ROADMAP.md](ROADMAP.md)。

## 1. 获取源码

```sh
git clone https://github.com/cyjin-yl/UniXNU-tb371fc.git
cd UniXNU-tb371fc
git status --short --branch
```

`main` 是成果与文档入口；`route-a/arm64e-27` 用于集成。开始新任务时从最新提交建立独立工作分支。上游设备源码来自 `xiuyityer/UniXNU-tb371fc`；不要把其中的 V135 结果算作本仓库的 27 实测。

## 2. 开发环境

主机检查需要 Python 3.11+、Git、能生成并加载本机共享库的 C 编译器，以及 [requirements-route-a.txt](requirements-route-a.txt) 中的依赖。建议在独立 Linux 开发容器里运行。准备固定 XNU 源文件的步骤需要访问公开的 GitHub raw 文件；其余单元测试使用合成输入及已准备源码。

真实 Mach-O / 共享缓存分析还需要 LLVM 的 `llvm-mc`；独立指令编码复核需要 GNU AArch64 binutils。这些检查工具与完整 XNU 构建工具链不同，安装普通 LLVM 不代表已经具备完整内核构建环境。

大体积镜像、缓存、构建树和结果放在仓库外。以下示例使用仓库旁的独立工作目录；路径变量不改变系统环境变量：

```sh
ROUTE_A_WORK="$(mktemp -d ../route-a-work.XXXXXXXX)"
ROUTE_A_WORK="$(cd "$ROUTE_A_WORK" && pwd)"
python3 -m venv "$ROUTE_A_WORK/venv"
"$ROUTE_A_WORK/venv/bin/python" -m pip install -r requirements-route-a.txt
```

### Sosetta

从 UniXNU 仓库根目录执行。使用上一步新建的 `ROUTE_A_WORK` 和稳定版 Rust，在仓库外构建与 [CI](.github/workflows/source-check.yml) 相同的 [Sosetta 源码](upstream/sources.lock.json)。

```sh
set -eu
export SOSETTA_ROOT="$ROUTE_A_WORK/sosetta"
export SOSETTA_BIN="$SOSETTA_ROOT/target/release/sosetta"
rev=$(python3 -c 'import json; print(next(s["commit"] for s in json.load(open("upstream/sources.lock.json"))["sources"] if s["name"] == "sosetta"))')
git init -q "$SOSETTA_ROOT"
git -C "$SOSETTA_ROOT" fetch --depth=1 --no-tags https://github.com/cyjin-yl/sosetta "$rev"
git -C "$SOSETTA_ROOT" checkout -q --detach "$rev"
test "$(git -C "$SOSETTA_ROOT" rev-parse HEAD)" = "$rev"
cargo build --offline --release --manifest-path "$SOSETTA_ROOT/Cargo.toml" -p sosetta-cli
"$SOSETTA_BIN" paths
```

`v0.6.0` 标签的 `Cargo.lock` 少了工作区成员 `sosetta-opt`，首次构建需允许 Cargo 在外部检出目录更新锁文件。上游 [#7](https://github.com/cyjin-yl/sosetta/pull/7) 已补齐。`SOSETTA_BIN` 只指定可执行文件，目标档案与头文件仍取自 `SOSETTA_ROOT`。生成 Mach-O 运行时还需 `rustup target add aarch64-apple-ios`。

## 3. 完整主机验证

从仓库根目录执行：

```sh
"$ROUTE_A_WORK/venv/bin/python" scripts/check_repository.py
"$ROUTE_A_WORK/venv/bin/python" scripts/check_catalog.py

"$ROUTE_A_WORK/venv/bin/python" scripts/prepare_route_a_xnu.py \
  --output "$ROUTE_A_WORK/xnu-pager"

"$ROUTE_A_WORK/venv/bin/python" scripts/probe_route_a_loader.py prepare-sources \
  --output "$ROUTE_A_WORK/loader-sources"

ROUTE_A_XNU_PREPARED_DIR="$ROUTE_A_WORK/xnu-pager/tree" \
ROUTE_A_LOADER_SOURCES="$ROUTE_A_WORK/loader-sources" \
  "$ROUTE_A_WORK/venv/bin/python" scripts/check_route_a.py

"$ROUTE_A_WORK/venv/bin/python" scripts/route_a.py targets
```

`prepare_route_a_xnu.py` 只下载四个固定版本的公开 XNU VM 文件与前置补丁，核对长度及 SHA-256，并验证应用、反向恢复、再次应用。它的 `--output` 必须是仓库外的新目录，成功后可重用其 `tree`。

`ROUTE_A_XNU_PREPARED_DIR` 让回归测试编译并调用修改后的真实 pager C 函数。**没有准备该源码树时，相关 C 测试会跳过；这不能复现首轮“120 项通过、0 跳过”的完整结果。** 首轮 120 是历史快照，之后新增测试应以本次输出为准。检查终端最后的通过、失败和跳过数量，不以进程返回 0 单独代表全覆盖。

这些 C 测试替换了部分内核类型和诊断依赖，覆盖普通指针解码、分块边界、调用顺序及错误传播；没有编译或启动完整 XNU。[CI](.github/workflows/source-check.yml) 使用同一准备步骤与测试入口。

`probe_route_a_loader.py prepare-sources` 另准备六份固定 DarwinBoot／XNU 声明与许可证文件。`ROUTE_A_LOADER_SOURCES` 让 loader 测试实际编译原样提取的 parser、段复制循环和 boot_args 声明；缺少此变量时该 C 测试类明确跳过。这些自写 Mach-O fixture 的 host 检查与[真实候选加载合同](docs/ROUTE_A_LOADER_CONTRACT.md)分别记录，均不执行内核入口。

可选的独立编码复核：

```sh
"$ROUTE_A_WORK/venv/bin/python" scripts/route_a_checks/verify_fixture.py \
  --fixture tests/fixtures/route_a_instruction_vectors.json \
  --out "$ROUTE_A_WORK/assembler-oracle"
```

## 4. 真实输入和改写

目标版本与官方地址在 [configs/route-a-targets.json](configs/route-a-targets.json)。真实输入的提取和来源记录方法见 [ROUTE_A_EXTRACTION.md](docs/ROUTE_A_EXTRACTION.md)。`BuildManifest.plist` 校验版本和设备身份，但不能单独证明任意文件来自该镜像。

以准备好的 `launchd` 为例：

```sh
"$ROUTE_A_WORK/venv/bin/python" scripts/route_a.py audit \
  --profile ipados27 \
  --build-manifest "$ROUTE_A_WORK/input/BuildManifest.plist" \
  --input "$ROUTE_A_WORK/input/launchd" \
  --report "$ROUTE_A_WORK/launchd-audit.json"

"$ROUTE_A_WORK/venv/bin/python" scripts/route_a.py rewrite \
  --profile ipados27 \
  --build-manifest "$ROUTE_A_WORK/input/BuildManifest.plist" \
  --input "$ROUTE_A_WORK/input/launchd" \
  --output "$ROUTE_A_WORK/launchd.arm64" \
  --report "$ROUTE_A_WORK/launchd-rewrite.json" \
  --plain-pointer-abi
```

输入需先按提取文档取得；这些命令不会自动下载系统。所有输出必须是新文件，审计发现阻塞时先解释原因再修改实现。改写产物的状态是 `staged_userland_binary`，签名代码页通过校验也不表示已安装系统信任条目或能运行 Darwin 进程。

完整共享缓存需同时提供主缓存和全部子缓存，并通过源码、工具版本、覆盖与 edit 绑定检查。诊断性的部分 image 分析不能获得完整改写资格。

已提取的多个 standalone 文件可使用[可恢复批处理入口](docs/ROUTE_A_BATCH.md)。它串行复用上述转换器，保留逐项失败，并在输入、工具和产物身份一致时恢复成功项；整批的 PACGA exclusive-state 组合仍需通过。全树扫描继续使用现有 `rewrite-zeta-userland-tree.py`，共享缓存仍走独立管线。

## 5. 继续进行集成验证

集成入口按实际依赖顺序使用：

- [TPRO 审计](docs/ROUTE_A_TPRO.md)：对固定的原始 24A446 `dyld` 统计 TCHANGE、重点寄存器与静态引用，并保守核验四个局部分支；apple 向量检查同时包含硬件与 pager 两类能力键。实际重跑结果见 [局部路径证据](docs/evidence/route-a-tpro-local-paths-20261123.json)。
- [普通 arm64 内核准备](docs/ROUTE_A_KERNEL_BUILD.md)：从固定的两个公开 Git 源仓库建立 XNU 12377 候选，逐项应用完整所选补丁，再编译普通 arm64 配置探针。它不链接完整内核。
- [定制工具链](docs/ROUTE_A_TOOLCHAIN.md)：实际构建带 XNU type builtins 的 Clang，执行 19 项语义断言；cctools/MIG/IIG/lzfse 可并行构建，最终安装时重新核验组合工具链。
- [第一次完整编译](docs/ROUTE_A_FIRST_KERNEL_BUILD.md)：`stage` 固定公开 reference 与缺失 headers，保留已适配文件；`run` 调用实际 upstream builder，记录退出码、部分对象及候选 Mach-O。一次构建使用一个新工作树，失败产物保留。
- [平台组件实验](docs/ROUTE_A_PLATFORM_RESULT.md)：基于真实成功 kernel recipe 编译固定的 `ArmDTPlatform` / `ArmCpu`，保留源码与依赖身份、失败诊断及归档成员摘要。独立链接实验先要求逐字节重现原内核，再核验新成员及构造函数实际进入候选；全部输出使用新目录。
- kernel callback 接线实验使用 `build_route_a_kernel_callback.py`：只选择固定上游的三个 `cpu.c` hunk，用原 C 配方编译外部副本；`link_route_a_platform.py --kernel-callback-report` 在通过原 baseline SHA 后替换唯一对象。完整睡眠策略、唤醒和设备运行分别验收。
- [DarwinBoot 加载合同](docs/ROUTE_A_LOADER_CONTRACT.md)：固定实际平台候选及其成功 link report，执行原样 parser／复制代码、独立段边界与补零核对、单条入口 B trampoline 和 boot_args／真实 assym 偏移核验。所有输出位于新目录，物理分配与设备 entry 另验。
- [独立 QEMU 入口诊断](docs/ROUTE_A_QEMU_ENTRY.md)：消费已验证的候选及内存映像，用标准 `virt` 的合成启动输入与硬件断点／单步，观察真正的入口分支和首异常；不获得 TB371FC 或 OS 启动资格。
- [TB371FC QEMU 主核启动](docs/ROUTE_A_TB371FC_QEMU.md)：`probe_route_a_corecrypto.py --machine tb371fc` 使用板级 RAM、GENI UART、GICv3 和 19.2 MHz，处理 EL2→EL1h，并观察同一普通 ARM64 候选的真实 CoreCrypto/PACGA 初始化；完整 SMP、Darwin userland 与物理平板另验。

CI 的 `Prepare ordinary arm64 kernel sources` 作业实际执行 71 项 patch 准备及 source/header staging；它不在每次提交时编译整个 LLVM 或 XNU。准备报告、源码摘要和编译器诊断保存在该次 Actions 产物中。[191 项回归对应的实际 staging 报告](docs/evidence/route-a-kernel-staging-20261123.json) 记录了 7 份公开源码、21 个保留 header 和 5 个新增 header。

[Sosetta](docs/SOSETTA.md) 在等长改写之后对已证明代码做全指令集分类和静态转译。用[外部 CLI](#sosetta) 的 `audit` 生成报告，`translate` 产出新文件，`verify` 重新计算并逐字节比对。转译规则的差分执行用 `scripts/sosetta_probe/run.py`，需要 `clang`、`lld` 与 `qemu-aarch64`。本项目 QEMU 提供 `cortex-a77` 模型，自带 8.2.2 的两处模拟错误由探针自检并计数。

`scripts/sosetta_probe/replay.py prepare` 导出同一静态 guest、原指令和转换后输入以及源模型参考状态；`verify` 比较外部原生执行记录与结果。TB371FC CPU 0、4、7 的首轮各 8,320 例已通过，范围见 [实机重放摘要](docs/evidence/sosetta-native-replay-20261201.json)。Standalone 批处理可在 manifest 的 `options` 中选择 `sosetta_target` / `sosetta_retained`；恢复时重新转换并核对产物，跨 image 的独占状态与跳岛也会组合检查。

安装组件后可执行 `scripts/check_route_a_host_tools.py`，用自写样本核验归档／链接、MIGCOM 输出和 LZFSE 往返。它不改动工具 prefix，每次输出目录必须新建；命令见工具链文档。组件检查与定制 Clang、SDK、完整 XNU 的验证分别记录。

[Android 实机 EL0 验证](docs/route-a-android-el0.md)可在原厂系统中运行公开 QARMA / saved-state 矩阵与 Linux x18 系统调用对照；它不需要 root，也不替代 XNU 实机启动或异常返回验收。

## 6. 文件导航

| 路径 | 工作范围 |
| --- | --- |
| `scripts/arm64_lowering/` | 指令、Mach-O、普通指针、改写与 proof 校验 |
| `scripts/route_a_zeta/` | 固定来源的 CFG、用户空间及共享缓存工具 |
| `scripts/route_a.py` | 目标、审计与改写 CLI |
| `scripts/prepare_route_a_xnu.py` | 局部 pager 源准备与补丁往返验证 |
| `scripts/prepare_route_a_kernel.py` | 71 项源码候选和普通 arm64 配置探针 |
| `scripts/prepare_route_a_toolchain.py` | 定制 Clang、语义验证、主机组件与安装 |
| `scripts/run_route_a_kernel_build.py` | source/header staging 和实际首次 XNU builder |
| `scripts/build_route_a_platform.py` | 固定平台源码、真实 C++ 配方重放与独立归档 |
| `scripts/build_route_a_kernel_callback.py` | 真实 `cpu.c` 配方重编译、来源绑定的接线与有限生成代码检查 |
| `scripts/link_route_a_platform.py` | 原候选字节一致重放、平台成员装载与输入保护核验 |
| `scripts/probe_route_a_loader.py` | 固定生产 loader parser／复制代码、真实候选 heap 装载与 boot_args 合同 |
| `scripts/probe_route_a_qemu_entry.py` | 标准 QEMU virt 的真实入口单步与有界首异常诊断 |
| `scripts/check_route_a_host_tools.py` | 已构建主机工具的实际语义小样本 |
| `scripts/sosetta_cli.py`（`SOSETTA_ROOT` → [`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta)） | Sosetta 独立纯 Rust 工作区客户端（版本锁定在 `upstream/sources.lock.json`） |
| `scripts/sosetta_probe/` | 转译序列与原指令的 QEMU 差分执行 |
| `$SOSETTA_ROOT/configs/sosetta-targets.json` | 目标 CPU 的特性、实机观察与文档来源（由独立仓库 `cyjin-yl/sosetta` 提供） |
| `tests/test_route_a_*.py` | 回归检查；由统一入口发现 |
| `patches/route-a-*.patch` | 本轮提取工具与内核补丁 |
| `configs/` | 实验目标及准备配置 |
| `upstream/route-a-*` | 固定来源、长度、哈希与许可证 |
| `docs/evidence/` | 可公开的结果摘要；不含系统二进制 |
| `package/`、`drivers/` | 继承的设备移植源码与驱动参考 |

## 7. 提交和继续开发

每次提交说明具体问题、修改后的行为、实际验证和仍未覆盖的范围。源码或工具复用保留固定 commit、原始摘要与许可证；`upstream/source-manifest.json` 描述原始 229 份源码／许可证，不能为了让检查通过而重写成修改后的值。

完整内核构建、内核启动、`launchd` 启动、图形桌面和硬件验收是不同状态。新增记录绑定实际 Git 提交、输入哈希、工具版本、运行命令、测试数量和跳过项。历史证据保留原样，新结果新增文件；原始私有日志在公开前只提取所需事实。

Apple 系统文件、设备固件、账号数据、原始恢复备份和生成镜像留在仓库外。源码仓库不承担这些输入的分发。

优先任务以 [ROADMAP.md](ROADMAP.md) 为准。当前从非 TPRO 启动约定、普通 arm64 内核准备和真实完整共享缓存三处继续推进；不从旧 `build_v135.py` 推导出 27 内核已经可用。
