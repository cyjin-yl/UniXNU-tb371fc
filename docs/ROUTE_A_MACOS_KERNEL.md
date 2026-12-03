# macOS 27 独立内核源码准备

`configs/kernel-route-a-macos27.json` 为 macOS 27.3 / 26C5035r 选择独立源码和内核 OS 目标。它复用普通 arm64 路线的源码准备与构建入口，**不把 iPadOS 的编译、测试 PID1 或 QEMU 证据算作 macOS 启动**。完整 TB371FC 平台闭包、Apple dyld/launchd、图形界面和实机仍需分别验证。

## 固定输入和内核目标

| 项目 | 固定值 |
| --- | --- |
| UniXNU | [`8542980d02b4d2cc5c32ee3542de1760b2562aac`](https://github.com/UniXNU/UniXNU/tree/8542980d02b4d2cc5c32ee3542de1760b2562aac) |
| 上游 OS 配置 | `profiles/os/macos-27.3-26C5035r/profile.toml` |
| XNU | [`ac9718fb1af618d5ce8678d0dc6e8a58f252216f`](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f)，12377.121.6 / Darwin 25.5.0，加所选 Darwin 26/macOS 补丁 |
| 内核 OS 选择 | `UNIXNU_XNU_TARGET=macosx` → `XNU_TARGET_OS_OSX` |
| 编译架构和平台 | `arm64-apple-ios27.0`、`-march=armv8-a`、普通指针 ABI |
| 准备结果 | 130 个补丁、3 个固定摘要头文件、6,123 个源码清单项 |
| 源码清单 SHA-256 | `fa3f24f108bc42dc8c9195942ee03d001524c2597c2e5973ab914baa62cb6a51` |

平台三元组沿用固定上游 [`build-xnu-4k-baseline.sh`](https://github.com/UniXNU/UniXNU/blob/8542980d02b4d2cc5c32ee3542de1760b2562aac/scripts/build-xnu-4k-baseline.sh) 的 iOS-platform kernel 约定；`macosx` 选择实际 macOS KPI、IOKit vtable、容器布局和 OS 条件路径。把三元组任意换成 macOS 会改变另一个维度，不能代替内核 OS 选择。构建器依据独立源码摘要拒绝把旧 iPadOS 准备目录重新命名后当作 macOS。

独立 OS 补丁包含 macOS 机器配置、Darwin 26 KPI、用户地址空间、8 GiB shared region、Data/firmlinks、单卷 union 和 App cryptex 等路径。与上游系列对应的源码变化可在其 [`patches/xnu/series`](https://github.com/UniXNU/UniXNU/blob/8542980d02b4d2cc5c32ee3542de1760b2562aac/profiles/os/macos-27.3-26C5035r/patches/xnu/series) 中逐项查看。这些代码是否满足实际 Apple 输入，仍需运行时证据。

## 准备行为

准备器读取固定 Git commit 的 blob，不采用源仓库未提交工作文件。它排除要求硬件 PAC 密钥的两项补丁，使用既有 context-only PAN 适配，并按固定顺序追加普通指针、fileset intrinsic 修复、PACGA SVC 和当前每线程 Sosetta FFI 补丁。

macOS 的 root/exec 补丁依赖 `zzz-boot-progress.patch` 添加的声明和调用位置，因此不能照搬 iPadOS 的整项 deferral。新适配仅删除围绕不存在的板级 `sheng_pmgr_run()` 的一个观测 hunk，保留其他全部原始字节；准备器同时校验原件摘要、被省略 hunk 的摘要、派生文件摘要和精确差异。`XNU_BOOT_PROGRESS=0` 仍是强制值，没有补造或启用 PMGR/watchdog provider。

准备器还复制下面三个已固定摘要的头文件，禁止覆盖已有目标。当前 `machine_thread` 的 `sosetta_virt_pstate` 字段也在本次完整准备的源码内。

| 仓库源码 | 准备树目标 |
| --- | --- |
| `scripts/arm64_lowering/runtime/pacga_qarma5.h` | `osfmk/arm64/route_a_pacga_qarma5.h` |
| `scripts/arm64_lowering/runtime/route_a_pacga_abi.h` | `osfmk/arm64/route_a_pacga_abi.h` |
| `scripts/sosetta_runtime/sosetta_rt_ffi.h` | `osfmk/arm64/sosetta_rt_ffi.h` |

## 执行

固定上游对象仓库、所有生成目录、Apple 输入和生成镜像应保留在设备仓库外。下列变量都是绝对路径，`MACOS_PREPARED` 和 `MACOS_BUILD` 必须为全新目录；`LLVM_REPOSITORY` 是保留其对象库的固定 LLVM 工作仓库。完整编译需要 [`ROUTE_A_TOOLCHAIN.md`](ROUTE_A_TOOLCHAIN.md) 中已验证的自定义 Clang 和宿主工具。

```sh
python3 scripts/prepare_route_a_kernel.py \
  --config configs/kernel-route-a-macos27.json \
  --unixnu-repository "$UNIXNU_REPOSITORY" \
  --xnu-repository "$XNU_REPOSITORY" \
  --output "$MACOS_PREPARED" \
  --clang "$ROUTE_A_CLANG"

python3 scripts/run_route_a_kernel_build.py stage \
  --profile macos27 \
  --unixnu-repository "$UNIXNU_REPOSITORY" \
  --prepared-kernel "$MACOS_PREPARED" \
  --work-dir "$MACOS_BUILD" \
  --llvm-repository "$LLVM_REPOSITORY" \
  --native-gicv3

python3 scripts/run_route_a_kernel_build.py run \
  --work-dir "$MACOS_BUILD" \
  --toolchain-work "$ROUTE_A_TOOLCHAIN_WORK" \
  --jobs 2
```

macOS 的 `stage` 会按 `upstream/route-a-macos-build-fixes.json` 应用固定摘要的 PFZ try-lock 与可选 owner/trace hook 修复。`--native-gicv3` 可省略；选用时还应用现有 Group 0 architectural timer 修复，核验新的 macOS/PACGA/FFI 源码 before/after 摘要。fileset intrinsic 修复已在 130 个准备补丁中，不会重复应用。省略 `--profile` 仍选择原有 iPadOS 71 补丁入口。

`stage` 固定公开头文件和构建输入；`run` 的首轮采用 `XNU_BOOTSTRAP=1`，从本次源码生成 headers、assym、对象和链接清单。不复用旧 iOS 或 PR #68 以前的对象。它记录实际退出状态、首批编译错误及产物摘要，不能将 linker candidate 自动提升为完整内核或启动成功。

首轮没有启用 `CONFIG_ROUTE_A_PACGA_SVC` 或 `CONFIG_ROUTE_A_SOSETTA_RUST_FFI`，也不会注入外部 runtime/provider archive。后续完整链接必须显式启用匹配的 PACGA QARMA5 与 Rust FFI，构建普通 arm64、zero-FP 的 `libsosetta_rt.a`，绑定 QARMA5 实现摘要并审核所有 retained provider。头文件与每线程字段已经进入源码，只解决一致重建所需的输入，不证明 runtime closure 已完成。

## macOS PFZ 的普通 Armv8-A 修复

首次真实 macOS 构建在 993 个编译对象文件后停在 `osfmk/arm/commpage/commpage_asm.s` 的两条 `CASA`：汇编器报告 `instruction requires: lse`。macOS 机器配置启用了 `CONFIG_ARM_PFZ`，因此编译到了此前 iPadOS 候选没有启用的 commpage FIFO 代码。

`patches/route-a-macos-pfz-armv8-trylock.patch` 把两个内部 try-lock 改为**单次** `LDAXR` / `STXR` 尝试。读取到已占锁或 exclusive store 失败时清除 reservation，并返回原有失败路径；公开 enqueue/dequeue 函数在 PFZ 外处理延迟抢占、retry 和 backoff。PFZ 内没有新循环，原有 release `STLR`、NZCV 和内核使用的 `x15` 保持不变，公开跳表入口位置也保持不变。

这项修复针对内部 try-lock 的完整调用关系，不是一般 strong-CAS 指令替换：把 STXR 重试循环放进 PFZ 会违反该区域不能有后向分支的约束；强行启用更高 `-march` 则不能满足本候选的普通 Armv8-A 编译合同。修复作为独立 build-fix 记录，原 130 补丁的 prepared 库存以及首次失败证据均保留。

## 未选择 provider 时的授权与观测边界

PFZ 修复后的真实构建生成了 1,107 个编译对象文件和 `link.filelist`，随后链接报告 `_native_owner_root_accepted`、`_native_owner_root_mount_device` 与 `_native_exit_trace` 三个缺失符号。VFS 对 owner-root 状态的读取是 macOS 通用代码，但上游只给 `bsd_init.o` 传递 AUDIT/TRUST 选项；两项状态的定义又被 AUDIT 条件包住。另一个符号是尚未选择的板级 exit 观测函数。

`patches/route-a-macos-optional-owner-hooks.patch` 把两项真实授权状态的定义移到 AUDIT 条件外，保持初值为 **0 / NODEV**。原挂载验签、状态写入、AUDIT/TRUST 条件和 VFS 函数都保持原样。无 owner verifier 时，authenticated-open 仍返回 `EAUTH`；有真实 provider 时，原授权路径仍能更新这些状态。没有加入接受根卷的桩函数或默认成功值。

可选观测调用由 `XNU_NATIVE_EXIT_TRACE=1` 显式选择；默认没有该调用，选用时必须链接真实函数定义。回归从实际准备源码抽取完整 VFS fallback 和公开 open wrapper，在 AUDIT/TRUST 的四种组合下执行初始拒绝、只读根设备匹配、NODEV、错误设备和可写卷等情况；同时检查 exit 观测默认关闭、缺失 provider 时链接失败、真实测试 provider 被调用。该 host C 检查不替代 APFS、块验签或 XNU 实际进程启动。

## 可复现验证范围

以下回归会从真实固定上游新建临时 XNU 树，实际应用全部 130 个补丁和三个头文件，对照独立库存摘要，并应用、核验 macOS native GIC 修复。还检查错误 OS 选择、路径越界、缺失 macOS 关键补丁、额外 progress 语义变动、旧 iOS 库存重命名、头文件摘要变更和重复覆盖的拒绝行为。

```sh
ROUTE_A_UNIXNU_REPOSITORY="$UNIXNU_REPOSITORY" \
ROUTE_A_XNU_REPOSITORY="$XNU_REPOSITORY" \
  python3 -m unittest discover -s tests -p 'test_route_a_macos_kernel.py' -v
```

未提供对象仓库时，真实源码集成项明确跳过。该测试不调用编译器、不运行内核，也不使用 Apple 系统文件。准备入口另行记录普通 arm64 编译探针与自定义 XNU builtin 能力；完整首轮构建和后续平台、root、真实 dyld/launchd、物理设备证据必须单独保存。
