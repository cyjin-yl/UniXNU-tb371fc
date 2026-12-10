# TB371FC macOS VM hint 修复及 BSD 初始化入口

本次独立 macOS 27.3 / 26C5035r / mac17j 工作基于主线 f66e3b101c84aaf631427d012589c8e500cef8f0，与旧原厂 Android QEMU native010、原有 owner、实机与旧 NPZ 完全隔离。详细真实收据及固定 SHA-256 见 [2026-12-05 证据](evidence/route-a-macos-vm-hint-20261205.json)。原始 Apple 系统文件、完整二进制及 QEMU 原始日志都保存在仓库外。

## 原故障和拒绝的第一版

原本真实 TB371FC QEMU 停在 XNU arm_vm_page_granular_helper +0x360 的 BRK #0xbffc：虚拟页 0xfffffff007010000 的旧 PTE 为 0x0070000090010683，新 PTE 为 0x0060000090010683，两者只差 ARM64 contiguous hint 位 52。原 3512 个 prelink 页中，native __TEXT 重叠区的 400 页／25 个完整 64KiB 组带 hint，其他 3112 页不带 hint。

第一版尝试在 finalize 中给重叠区重新带 hint：真实编译、重链和 QEMU 均执行，但随即命中 +0x36c 的另一条断言——禁止对活跃 PTE 重新应用 contiguous hint。因此**这版失败，没有纳入最终补丁**。旧失败收据原样保留，也没有解除原 XNU 安全断言。

## 正式修复与构建证据

[正式源补丁](../patches/route-a-macos-vm-no-hint-before-activation.patch) 仅修改原始 arm_vm_init.c：如果 native __TEXT 与 coalesced __PRELINK_TEXT 区间重叠，**在页表激活前的 arm_vm_prot_init 初次映射中不设置 contiguous hint**，保持 block 选项；若不重叠则保留上游原有 hint 优化。arm_vm_prot_finalize 和所有活跃页表一致性断言未修改。

原 C SHA-256 eb7e453b45e89639ba23828b15b3f020ce83e538d8d7d12a90c9d6d24d8b160f；正式补丁 SHA-256 85f54cc617a6002b265935951eb91b73a016247e51ce0ce9e3a2c74607506c14；衍生 C SHA-256 830c6b2a381686ea0e4f99f9a2884caa0fc0019dee9fd6fbb0f30cf749f3e54a。

真实 Clang 24 单独重编 arm_vm_init.o，266440 字节，SHA-256 f5f78dbd388deb64d96a04ca7dba9fc1810894e1e84f4ae845dadd7ff8affbb6，374 个编译依赖在运行前冻结，384 个受保护输入不变。只替换链接列表中唯一一个 arm_vm_init.o，复用真实 OSKext、stack 和 529 个 CoreCrypto 对象；封印的 macOS 内核 22984912 字节，SHA-256 5a1886e718af3e7a645901354da964f616d95f061117bb690c41de163d1b074f，强未定义符号零，1102 个链接输入不变。

原有两个真实编译单元和本次 VM 单元共三项累积收据通过独立验收，新 native fileset 23510184 字节，split segment v2、chained fixup format6、117399 rebases，11776 输入不变。从新 native **重新**匹配原件符号（3430 函数、287 数据、0 冲突），生成并生产加载了含 7 个实际 Image4／AMFI provider 的 141983744 字节集合，SHA-256 23e3a91e1626235f9ab937a1ec6e38a7b4a1df4c22a1df254d0145bcab5176c9。

## 真实 QEMU 分层结果

新的真实 TB371FC QEMU 再次通过 Image4、AMFI 注册及 trust_cache_runtime_init 返回；**VM finalizer 入口与返回均命中**，前后 3512 页的 hint 均为 0，目标页 RNX、native 页表描述符未改。该原始通用探针在后续等 DebuggerTrap 达 55 秒观察预算时超时，所以总报告仍记录为 failed；**没有将它改成成功状态**。

同一 sealed 候选另做独立的有界里程碑观测，真实 CPU/GDB 依次命中：

| Guest elapsed | 事件 | 实际 PC |
|---|---|---|
| 2.637 s | kernel_bootstrap_thread | 0xfffffff00b99b2c8 |
| 3.662 s | arm_vm_prot_finalize 返回 | 0xfffffff00bb719dc |
| 3.676 s | StartIOKitMatching | 0xfffffff00c0a2fb8 |
| 3.940 s | **bsd_init 入口** | 0xfffffff00be6a1cc |

QEMU 正常退出回收，断点只用于观测。该结果**仅证明 BSD init 入口到达**，未证明 bsd_init 返回、同版 Apple 根卷挂载、Apple dyld／launchd、图形桌面或真实平板启动。使用 TB371FC QEMU 合成 firmware，无原厂 6LUN 存储；全 4654/34 缓存的新闭合验证也保持独立。

## 接入、测试与剩余目标

[严格收据组合](../scripts/build_route_a_macos_vm_hint_increment.py) 只组合先前实际 OSKext／stack 编译、本次单对象 Clang 编译和真实封印重链的独立回执，不宣称重新编译 CoreCrypto。[消费端验证器](../scripts/verify_route_a_macos_vm_hint.py) 精确回放补丁并检查源码 SHA、真实 linker filelist 唯一替换、编译／seal、PACGA、OSKext 和 stack 身份，拒绝不匹配输入。[新增回归测试](../tests/test_route_a_macos_vm_hint.py) 共 8 项通过，0 跳过。整体主机回归未在本轮被证明全部通过。

2026-12-10 起，公开构建器可以直接编出这个对象：`build_route_a_macos_startup.py --with-amfi-stack --with-vm-hint` 在 OSKext 和 stack 之后，按 `verify_route_a_macos_vm_hint` 的固定摘要核对 `arm_vm_init.c` 和补丁、精确回放、检查派生源码，再用本次构建自己的 recipe（规范化摘要固定）和内核编译器重编，并在 linker filelist 里唯一替换 `arm_vm_init.o`。报告的 `build_kind` 为 `retained-startup-amfi-stack-and-vm-hint-increment`，`relink_route_a_fileset.py` 用 `verify_vm_hint` 复核。同一份收据不能同时带旧的 `vm_hint_increment` 和新的 `vm_hint`。本容器的实际运行见 [本地原生链记录](evidence/route-a-macos27-local-native-chain-20261210.json)：对象 266,560 字节，374 个依赖输入。

下一个明确门槛是 BSD 初始化内部后续阶段以及匹配的根卷与真实 Apple 用户空间；所有 OS、桌面、设备 gate 在取得实际证据前保持 false。
