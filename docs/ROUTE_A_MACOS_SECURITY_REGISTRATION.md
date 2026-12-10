# macOS 安全 provider 接入与注册验收

> 后续实测（2026-12-05）：[新版 VM finalizer 返回并进入 BSD init 入口](ROUTE_A_MACOS_VM_HINT.md)。本页保留此前原始失败历史，不重写。完整 OS 和 Apple 用户空间尚未启动。

本入口将目标 macOS 自己的 AppleImage4／AMFI provider 接到独立普通 arm64 内核。前置的 source CoreCrypto 正常路径见 [macOS CoreCrypto 接入](ROUTE_A_MACOS_CORECRYPTO.md)。本页记录真实构建阶段、原件验收、依赖闭包、原始 AMFI 入口审查及保留的失败尝试。collection004 发现的缺失 stack ABI 已完成真实源码补入、编译与重链：startup002、native002 均通过各自准入。collection005 已实际完成闭包转换、最终 HMAC 检查和 production loader 准入。runtime002、runtime003 均在主机工具版本查询阶段超时，未执行 guest。随后修正主机工具时间预算，runtime004 使用同一已准入候选，在真实 QEMU 中观察到 Image4、AMFI 注册及 trust-cache 初始化返回。下一停止点是 VM 页表 contiguous hint 断言，完整 macOS 未启动。

## 本次执行状态

2026-12-04 的构建阶段历史摘要见 [原始注册准备证据](evidence/route-a-macos-security-registration-20261204.json)；随后实际执行的 runtime004 和完整 hostgate004 结果保存在 [独立追加证据](evidence/route-a-macos-runtime004-and-hostgate-20261204.json)。原始报告在仓库外保留并由 SHA-256 绑定，不覆盖此前失败报告。

| 阶段 | 实际结果 | 验收范围 |
| --- | --- | --- |
| startup001 | 成功；仅重编 1 个 OSKext translation unit，复用 529 个 source-provider 对象；原 baseline 重链逐字节相同 | 完整链接、seal 与 production loader 通过；强未定义符号为 0 |
| native001 | 成功；实际加入 kernel、split-segment 与 chained-fixup 链接选项 | 原生输入拥有 split-segment v2、pointer format 6 和 117,399 个 rebase site；不是已转换 collection |
| collection001 | 失败：`KeyError: 'functions'` | 错用面向 stripped 输入的 code matcher；未写候选 |
| collection002 | import 前置失败：旧模块缺少 `MACOS_AMFI_SOURCE_SHA256` | 部分 overlay 被导入路径覆盖；保留 traceback 与独立失败回执，后续改用完整独立源码快照 |
| collection003 | 名称匹配完成，随后 parser 拒绝 retained `nundef` metadata | 3,430 个函数、287 个 data symbol、0 conflicts；未写候选 |
| collection004 | 复用同一名称 map 成功，随后 reviewed-site 校验失败 | `_unixnu_kernel_stack_shift` 不存在于该 native；未写候选，输入复核保持不变 |
| startup002 | 成功；实际重编 OSKext 和 stack 两个 translation unit，复用 529 个 source-provider 对象 | baseline 重链逐字节相同；完整链接、seal、production loader 通过，强未定义符号为 0；11,751 个输入不变 |
| native002 | 成功；消费 startup002 的真实对象和链接合同，重新产生 fileset 元数据 | 11,755 个输入不变；新 native 需要重新名称匹配 |
| collection005 | 成功；真实闭包转换及 production loader 通过 | 7 个 provider 加 native kernel；最终 HMAC 通过，输入保持不变；注册运行另行验收 |

collection003/004 的 map SHA-256 均为 `fec5201d5992342bbb6ebcb764a27367f450d9d613a06ae1848639ec981c7d6f`。名称匹配统计还包括所选闭包之外的 kext 引用；这不是整个 collection 转换成功的声明。collection004 峰值 RSS 为 819,351,552 字节，失败发生在实际 reviewed-site 检查，未执行内核。

startup002 的 sealed kernel 为 **22,984,912 字节**，SHA-256 `88b6602390e1e4e86645f224bbd106a0ba852d18d739f79b0a1cee8665d58963`；native002 为 **23,510,184 字节**，SHA-256 `57711c89677e1be029108caac9f9974d2bce787b737949cfcc80c287063d1421`。源码提交为 `a2fe4ec93dae11e6506893c47dea4ce033f459a6`；实际运行的 source004 由 `6bac251d513cbc4595b3d1a02fe99dcc98f96339` 加冻结 overlay 组成，manifest SHA-256 为 `2efe76130f7c38686bc251e9a9f97f3ee62ee70814d48e2292e06a029deb35fd`。

最新本机定向测试 **120 项通过、0 跳过**，包括新增 7 项真实 C 栈语义测试与 11 项增量构建回执测试；repository 检查 **697 项通过**。先前的 102 项定向、695 项 repository 和 13 项 catalog 结果也保留在摘要中。

此前完整 `check_route_a.py` 运行 1,484 项，结果为 **1 failure、15 errors、35 skipped**；16 个失败项均由本机缺少工具触发，其中 4 项需要 `llvm-mc`、12 项需要 Rust Sosetta CLI。该次完整回归未通过。随后在独立容器输出目录成功执行离线、locked 的 Rust Sosetta CLI release build，并验证 target catalog；CLI SHA-256 为 `9d45d88d0000ed2a297f086911c60198b1a1688bf3f5bef0895354b47edda387`，155 个受保护输入复核不变，命令和进程组均正常回收。此工具准备不代表完整回归已通过；工具齐备环境中的 hostgate004 已结束：运行 1,513 项，1 failure、1 error、3 skipped，完整回归仍未通过。Clang 19 的 arm64e ptrauth 检查失败；固定 Clang 24 的原四项测试全部通过。IOService RPC 的 C++ 编译在内部 30 秒超时，仍需修复。

## collection005 的实际转换与装载

本次选择的 7 个真实 provider 与 native kernel 已组成 **141,983,744 字节**的 collection。名称 map 已因 native002 改变而重新生成；全局名称配对表中闭包外的 missing 项与本次闭包准入分别记录，emission 对所选闭包给出 `mapping_complete=true`、`missing={}`。

| 产物 | SHA-256 |
| --- | --- |
| collection | `6b9304d637ed1a5c7521f3187d72c36ab18617521e824247c8e9aa8c871c139d` |
| 同大小的 loaded RAM image | `2570da2d6c25e1b52ed2e827f0dbb27b9f6f544fed704e863ecc2872c4860b0d` |
| collection 报告 | `f1304a618b746d60036456698a26ad3a1eaf432749baa63a5fd1d1f3fc66e8f5` |
| emission 报告 | `b96bb0aa6b10d0fdfa8e8461c90f808dfe7ec00eee7a0d7327ba8ac595835c33` |
| production loader 报告 | `8b5d08763edb889c77369c2af3c575d011cf9a8333203d72f7a8d4bc456e1f01` |
| native002 对应的新 name map | `04186a9d71651339184705b9c5e3321da6633042e9f29394b2a7dab7cc28e904` |

转换在 **251,271 条已证明指令**中改写 8,789 条，PACGA 策略保持 reject，unsupported 列表为空。代码根由实际 linker starts、指针、stub 和自动 CFG 识别取得；early AMFI 接入没有添加人工转换根。最终保留 130,763 个 chain site，其中 117,399 个来自 native；writer 重绑 5,024 个 kext pointer，移除 8,217 个认证 site，输出认证指针数为 0。collection 中 corecrypto member 与 native kernel 的最终 HMAC 都已复核通过。

生产 DarwinBoot parser 和原始 zero/copy block 实际完成 heap 装载，独立 geometry 相符，destination guard 未变，13 个声明零填充 section 已检查。loader 保留 XNU `arm_init` 对 fixup 的所有权。writer 实际移除了 CoreAnalyticsFamily 与 `com.apple.security.Image4` 的 IOKit personalities，两个成员本身仍在闭包和 collection 中；此行为保留在 emission 摘要。

该阶段已获得 ordinary-pointer 转换与 host 装载资格。原始报告中的 `target_isa_audited=false` 仍保留，注册、trust-cache 初始化、完整 OS 和物理设备资格继续由后续实际运行分别决定。collection005 峰值 RSS 为 1,309,958,144 字节，输入复核保持不变。runtime002、runtime003 与已执行的 runtime004 均绑定上述同一 collection、RAM image 和 loader 报告。

## runtime002/003 的前置工具失败

| 尝试 | 实际主机阶段结果 | Guest 结果 |
| --- | --- | --- |
| runtime002 | 原 probe 的 `/usr/bin/clang --version` 超过 30 秒后退出 | QEMU 未启动，`kernel_executed=false`；仅确认安全观察器输入身份有效 |
| runtime003 setup | 同一 lease 内实际执行 clang、ld.lld、llvm-objcopy、QEMU 四次版本查询，全部 exit 0、reaped，进程组均已回收；14 个输入不变 | 尚未进入 guest |
| runtime003 probe | setup 成功后执行原 probe，其固定 30 秒 clang 版本查询再次超时 | QEMU 未启动，`kernel_executed=false`；仍没有注册事件 |

runtime002 原报告为 9,572 字节，SHA-256 `e72c24727360de1fa8c3d79a8b7c8d57f47557d437ae331c71cdb54af2b891b2`；runtime003 原报告同为 9,572 字节，SHA-256 `8833ea9716c84516cc6eee73369f4245fe7341f9c6c62402a4741bc57009d67c`。成功的 runtime003 setup 报告为 8,934 字节，SHA-256 `e9cfbb9163501de53cc0668a81a7e4eeb6bab12be522eecc4ea8b4b1726fd162`。runtime003 的输入复核与 adapter 输入均保持不变。

两次 probe 失败都发生在主机前置工具检查，未产生 guest 执行或 provider 注册结果，guest 实验计数未增加。真实工具预热的成功没有解决 probe 自身固定 30 秒的预算。原始失败和成功 setup 报告分别保留。

主机工具版本查询与入口编译现可用显式 `--host-tool-timeout`，默认 30 秒、上限 600 秒。runtime004 实际采用 600 秒主机预算和原 55 秒 guest 观察预算，复用原 collection、RAM image 和 loader 报告，已验证六个注册事件。hostgate004 独立运行，结论为未通过，不与注册成功混同。

## runtime004 注册完成与新的启动阻断

source005 对 23 个变化文件进行了逐文件 SHA-256 复核。runtime004 的真实 QEMU 报告为 **98,887 字节**，SHA-256 `1f051c7333aa97a58ee02a087d7e7fbe8dc786d1f0d6cb722bea0f88e380eead`，状态为 `qemu_debugger_snapshot_observed`；`kernel_executed=true`，输入与 adapter 的前后校验未变化，QEMU 已回收。

| 真实事件 | 核验结果 |
| --- | --- |
| `_img4_interface_register` 入口及返回 | 实际 AppleImage4 参数表位于 `0xfffffff00813dee0`；`_img4if` 由 0 变为该地址 |
| `_amfi_interface_register` 入口及返回 | 实际 AMFI 参数表位于 `0xfffffff0081ce0a0`；`_amfi` 返回后指向 native 接口表副本 `0xfffffff007e30f78` |
| `_trust_cache_runtime_init` 入口及返回 | 入口与实际 LR 返回点 `0xfffffff00b99b678` 均读到两个非零注册接口，且内存读取成功 |

共观察到 **6 个入口／返回事件**，每个 PC 的实际指令与同一 collection 中的代码匹配；断点已全部移除。运行在 `tb371fc`、TCG、native GICv3、合成 firmware 输入下完成。该验收证明接口发布和初始化控制流，不证明签名校验、trust-cache 内容、macOS 完整启动或真机可用。

注册后的新停止点为 `_arm_vm_page_granular_helper+0x360`（PC `0xfffffff00bb64758`），指令 `BRK #0xbffc`，ESR `0xf200bffc`。从该版本 `arm_vm_init.c` 和停止点的实际代码对应到已有活跃 PTE 的 contiguous hint 与新 PTE 不一致断言。该异常发生在上述注册返回之后；**尚未证实具体哪次页表更新造成冲突，不应绕过断言**。独立静态停止点分析为 **24,018 字节**，SHA-256 `f9eaf687e9866ec79124380c4f22e1cd1b37124753d2d21be3640460ceac7545`，未重复运行 guest。当前 `os_boot_verified=false`，`userland_execution_observed=false`。

完整主机回归报告为 **332,614 字节**，SHA-256 `868f390e627439dce4b3fa6c77a2e551371f8835c9f55abcd26504e33aa87eb7`，运行 1,513 项测试，结果为 **1 failure / 1 error / 3 skips**。独立失败复验报告 SHA-256 `7b3a4132f0c135cde34d4229d4b5dda658e8eb5f0709a103cb8643dcee202fd6`；固定 Clang 24 原四项通过的回执 SHA-256 `c8f236d55d67a10342305409f2f333dc2034870d61433d775fe278f65ef5639f`。完整回归不能因局部复验通过而改记为通过。

## 同版本输入

目标是 macOS **27.3 / 26C5035r** 的 `kernelcache.release.mac17j`。从固定官方 IPSW 按 HTTP Range 取得 BuildManifest 与所需 kernelcache member，核对 ZIP CRC 并解出 IM4P／LZFSE 内容；未下载完整 IPSW。详见 [输入回执](evidence/route-a-macos-provider-input-20261204.json)。

| 输入 | 字节数 | SHA-256 |
| --- | ---: | --- |
| 解压后的 `kernelcache.release.mac17j.raw` | 124,518,400 | `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9` |
| `BuildManifest.plist` | 36,512,180 | `58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a` |

该 collection 的 kernel 与 kext 保留符号。构建入口先检查原始 `com.apple.kernel` 的符号数量，再调用固定 XnuPrelink 的 `fileset_names.match_by_names()`。产物必须是 `symbol-names`，绑定原始 collection、本次 native 和 kernel entry；emitter 继续检查 matcher version、名称匹配器签名和输入身份。

`--map` 可复用同一对输入已经生成的名称 map。旧 map 必须通过上述相同身份检查，源文件另记为 `mapping_input`，本次输出记为 `mapping`。完整输入复核包括原 map；这允许在修正后续解析器时复用已经完成的符号配对。

## 实际依赖闭包与导入布局

显式选择 `com.apple.security.AppleImage4` 和 `com.apple.driver.AppleMobileFileIntegrity`，按固定上游原样 `dependency_closure()` 遍历实际 `OSBundleLibraries`，得到 14 个 identifier。其中 7 个是实际 Mach-O member，另 7 个是内核 KPI 项。没有排除依赖。完整 metadata 与审查方法见 [静态输入审查](evidence/route-a-macos-security-registration-20261204.json)。

| 实际 member | `nundef` | 16 字节 stub 数 | GOT slot 数 |
| --- | ---: | ---: | ---: |
| `com.apple.driver.AppleMobileFileIntegrity` | 644 | 291 | 319 |
| `com.apple.iokit.CoreAnalyticsFamily` | 417 | 63 | 78 |
| `com.apple.iokit.IOCryptoAcceleratorFamily` | 386 | 50 | 59 |
| `com.apple.kec.corecrypto` | 37 | 35 | 37 |
| `com.apple.kext.CoreTrust` | 36 | 34 | 35 |
| `com.apple.security.AppleImage4` | 464 | 124 | 144 |
| `com.apple.security.Image4` | 413 | 79 | 92 |

全部 676 个 stub 均为 `ADRP x17; ADD x17,x17,#imm; LDR x16,[x17,#0]; BRAA x16,x17`。实际 LDR word 均为 `0xf9400230`，ADD 的 shift bit 均为零。764 个 GOT slot 均属于 type 6 section，原始 word 均非零。2,397 个 undefined metadata entry 的 `n_type` 均为 1，section/value 均为零；`n_desc` 仅包含 `0xfe00` 和 `0xfe40`。

这些 undefined entries 是原始已链接 collection 中保留的导入名称，不能仅凭非零 `nundef` 判断未完成链接；实际导入仍须由 root chains、间接符号表及对应 stub 使用共同核对。普通 native 的强未定义符号检查保持独立。

## 原始 AMFI 初始化入口

macOS 使用独立固定值，原有 24A446 的 AMFI pins 和通用入口默认值保持原样。新的 `--early-amfi` 必须显式包含 AMFI 根，emitter 还要求其位于实际依赖闭包中。

| 真实符号 | 原始地址 | 完整函数长度 |
| --- | --- | ---: |
| `_amfi_register_mac_policy` | `0xfffffe0009840dd4` | 32 |
| `__ZL35_initializeAppleMobileFileIntegrityv` | `0xfffffe00098401a4` | 1,940 |
| `_initializeCoreEntitlementsSupport` | `0xfffffe000983aebc` | 232 |

第一个函数是原有 int wrapper：调用完整 void initializer，正常返回后执行 `MOV W0,#0`，再恢复原帧并返回。原 initializer 保留 once lock、`OSCompareAndSwapPtr`、完整 CoreEntitlements 初始化、MAC policy 注册和错误 panic。CoreEntitlements helper 实际调用 `_amfi_interface_register` 和 `_amfi_core_entitlements_register`。三个完整函数的 SHA、linker-authored 边界、原始符号和调用位置均进入静态审查回执。

early metadata 仍由现有 OSKext security startup owner 在成功 kmod startup 后、`mac_late` 前调用。它不增加 CFG 代码根，也不替换原始初始化结果。

## stack ABI 修复与已有来源

collection004 请求的 `_unixnu_kernel_stack_shift` 来自固定 reviewed-site fixture。实际 AMFI reader 是完整 `_CEElementIterate`，函数始于 `0xfffffe000985461c`，长 552 字节，SHA-256 为 `539023cc6621e8c2beb5f8b483c88eb1952580d3d357b15f3714ce80635b611b`。fixture 所列 `0xfffffe0009854668` 是函数内读取 GOT 的指令地址。下一条 `LDR W9,[X9]` 读取 32 位 shift，随后以 32 位 LSL/MVN 得到 mask，并将当前 SP 与 mask 相与；余数小于 `0x80` 时进入原始错误返回 2。此处 ABI 要求来自真实指令。

只读追溯找到了历史 `native-stack002` 已使用的原始 patch，来源回执标为 `qusno1/UniXNU-vermeer@2b350fb0ed773978e59f5fceb595ca0edf93648a`。patch SHA-256 是 `64b94c8f529dd52d6a3aac2ea5aed763e0c55321a4bdb340a55f56ba4b9a86c1`；其原 `stack.c` 与本次 macOS source/staged inventory 完全相同。该 patch 同时将 allocation alignment 改为 `roundup_pow2(kernel_stack_size + 3 * PAGE_SIZE)`，再导出其 log2 的 `uint32_t`；不能只导出旧 stack-size mask。

guard alignment 必须按实际 allocator 理解：现有 `vm_kern.c` 的原测试要求 `(addr + PAGE_SIZE) % alignment == 0`，`stack.c` 随后将 usable base 推进两页。因此在 4 KiB 页、16 KiB stack、32 KiB alignment 下，usable 区间相对 aligned address 为 **4–20 KiB**，没有模运算跨零。历史 patch 注释中的“至少 8 KiB”不作为本次 allocator 或运行事实。该 guard 关系来自源码与原件的静态核对。startup002 已实际构建新的 macOS stack 对象，并从 linked kernel 核对 4 字节 `_unixnu_kernel_stack_shift` 和完整 `_stack_init`；变量的运行时初始化值仍待观察。当前修正注释后的 patch 为 1,912 字节，SHA-256 `523b5fc41eadf8f616116ee5ae9f1ef3ee3a28d3c3f7e93e8f1cbfdd575b7ae1`；派生 `stack.c` 为 11,964 字节，SHA-256 `275f7a8978195edd40e231d94cfe9539dc9c5b43bc9e5578290952107e20c829`。完整 patch、recipe、390 个依赖输入、对象及 linked contract 均由本次 startup002 报告绑定。native002 已改变，因此 collection005 重新生成与其 SHA 绑定的 name map。实际 emission 也已将该 provider GOT 绑定到最终 native 的 `0xfffffff007dcd808`；变量运行值仍待观察。

## 构建与运行入口

所有产物放在仓库外的新目录，并使用既有开发容器及重型任务资源准入。`build_route_a_macos_startup.py` 从前一轮 macOS source-provider 报告复用 529 个 provider 对象，重编实际 OSKext owner；显式选择 `--with-amfi-stack` 时再用原 macOS recipe 重编 stack 对象；再加 `--with-vm-hint` 时还重编带 [VM hint 修复](ROUTE_A_MACOS_VM_HINT.md) 的 `arm_vm_init` 对象，启动需要它。随后单独重链出 genuine split-segment／chained-fixup 元数据。

```sh
python3 scripts/build_route_a_macos_startup.py \
  --build-root "$MACOS_BUILD" --build-report "$MACOS_CRYPTO_REPORT" \
  --loader-sources "$LOADER_SOURCES" --nm "$LLVM_NM" \
  --with-amfi-stack --with-vm-hint --output "$NEW_STARTUP"

python3 scripts/relink_route_a_fileset.py \
  --build-report "$NEW_STARTUP/report.json" --output "$NEW_NATIVE"

python3 scripts/build_route_a_macos_fileset.py \
  --native-report "$NEW_NATIVE/report.json" \
  --kernelcache "$MAC17J_RAW" --build-manifest "$BUILD_MANIFEST" \
  --xnuprelink "$PATCHED_XNUPRELINK" --loader-sources "$LOADER_SOURCES" \
  --root com.apple.security.AppleImage4 \
  --root com.apple.driver.AppleMobileFileIntegrity --early-amfi \
  --output "$NEW_COLLECTION"
```

如需复用同一输入的已完成 map，在最后一条命令增加 `--map "$PRIOR_NAME_MAP"`。不传 `--root`／`--early-amfi` 时默认仅显式选择 AppleImage4，并保留它自己的完整闭包。

只有 emission 和 production loader 均通过，才将该次产物交给实际运行观察器：

```sh
python3 scripts/probe_route_a_fileset_entry.py \
  --kernel "$NEW_COLLECTION/kernelcache.macos.plain.macho" \
  --loaded-image "$NEW_COLLECTION/ordinary-loader/kernel.load.bin" \
  --loader-report "$NEW_COLLECTION/ordinary-loader/report.json" \
  --seed-file "$SEED_FILE" --machine tb371fc --native-gicv3 \
  --command-line '-v serial=3 debug=0x14e -noprogress' \
  --observe-lifecycle --observe-security-registration --timeout 55 \
  --host-tool-timeout 600 \
  --clang "$CLANG" --linker "$LLD" --objcopy "$LLVM_OBJCOPY" \
  --qemu "$TB371FC_QEMU" --output "$NEW_REGISTRATION_RUN"
```

## 注册运行证据的填写口径

运行回执必须绑定实际 collection、loaded image、loader 报告、observer 源码和输入复核。runtime004 已实际观察到以下事件；每项都由真实 guest PC、返回地址、GDB 内存读取以及文件身份交叉核对。

| 验收项 | 实际观察要求 | 对应事实 |
| --- | --- | --- |
| Image4 注册 | 到达真实 `_img4_interface_register`；参数来自实际 AppleImage4 member；调用返回后 `_img4if` 从零变成该参数；同一表的地址和 owner 归属一致，前 8 字节前后相同 | `image4_registration_observed` |
| AMFI 注册 | 到达真实 `_amfi_interface_register`；观察实际返回和非零已发布接口，并核对接口表归属 | `amfi_registration_return_observed` |
| trust-cache 初始化入口 | 到达真实 `_trust_cache_runtime_init` 时读到两个已发布接口 | `interfaces_available_at_trust_cache` |
| trust-cache 初始化返回 | 使用入口实际 LR 观察返回，两个接口仍可用 | `trust_cache_runtime_init_return_observed` |
| 后续停止点 | 保留原 panic／异常／等待及其真实位置，分别记录 `bsd_init` 是否到达 | 独立后续进度 |

注册成功只确认接口发布及真实初始化控制流。签名验证、trust-cache 内容验收、Apple 用户空间、完整 macOS 启动和物理设备资格仍有各自的执行证据。历史失败报告保持原状，新结果使用新输出目录和独立摘要。
