# PACGA 运行时描述符：冻结源码身份修复

首轮 Sosetta 每线程 XNU 增量构建确实完成了链接和自写 PID 1 回放，但它的 PACGA 描述符使用了错误的摘要来源。严格 `pacga.runtime_kernel()` 复核实际拒绝了首轮通用和板级内核。当前执行器已修复，新的板级内核通过同一严格合同，并在新目录重新生成 provider 集合，运行原签名自写 PID 1，实际记录 54-case 完成行与 37 条 PID 1 心跳。

原始内核、完整报告和串口留在仓库外。所有公开身份、真实正负例和后续回放见 [本次证据](evidence/sosetta-pacga-runtime-identity-fix-20261204.json)。[首轮证据](evidence/sosetta-xnu-thread-refresh-20261204.json) 的原始字节保持不变，首轮 54-case 完成行与 40 条心跳继续绑定其原先的内核和集合 SHA。

## 错误与修复

旧执行器把 `pacga_qarma5.h` 的 SHA-256 填入 `ROUTE_A_PACGA_IMPLEMENTATION_SHA256`。该头文件摘要为 `402aabd6dbf2faf61b036610d8ef717a9572acd2f3856795ba518d109337c695`，它只标识一个源文件。

现有 ABI 合同需要的是 `pacga.implementation()` 的组合摘要，输入包括 `contract()`、固定 XNU commit，以及 QARMA5 头文件、PACGA 异常补丁、ABI 头文件三项来源摘要。对冻结源码 `212aab580c1f8f50c62fce6bbf7daf63c1b64d8d`，正确结果为 `bed008530e4f96999ee8a9440011fe7c726a2cda6c15acdf8baf2e4e72bb680d`。

修复后的 `refresh_route_a_sosetta_kernel.py` 用 `git show` 从指定 `--source-commit` 导出合同模块、Mach-O 解析器和全部三项来源。在启用 `-I -B` 的独立 Python 进程中载入这些文件，避免运行执行器的较新 checkout 或 Python 模块缓存混入。编译宏使用组合摘要；链接后，`runtime_kernel()` 必须对实际内核的 `__DATA_CONST,__unixnu_pacga` 文件内容完成严格比对。最后再次校验冻结文件未变化。

集合执行器在昂贵的匹配工作前，也从该次冻结源码对 native 内核重新运行 `runtime_kernel()`，并要求结果与 native build report 完全相同。缺少严格绑定的首轮报告不能通过当前入口。

## 实际候选正负例

| 候选 | SHA-256 前缀 | 实际严格验收 |
| --- | --- | --- |
| 首轮 generic 增量内核 | `49cb18c7eaab` | 拒绝：`PACGA runtime implementation identity differs` |
| 首轮板级内核 | `caa8b00167c6` | 同一原因拒绝 |
| 修正后板级内核 | `db834cee9a89` | 通过；严格绑定组合合同 `bed008530e4f…` |

修正后内核为 22,979,360 字节，完整 SHA-256 为 `db834cee9a89f224c037a1a951ee5a64ea0833685a3bf4139c23025a647c7ecb`。重新生成的 149 项 assym 定义与保留构建一致；`status`、`sleh`、`locore` 均重新编译，链接和符号检查全部退出 0，未定义符号为零。两个真实 Rust 成员通过正常 archive 查找加载。

独立比较旧、新板级内核的三个可执行候选区域：几何位置一致，共 9,158,744 字节逐字节相同。这说明本次已观察到的代码区没有变化；错误发生在描述符身份和相关链接元数据中。它不取消旧回放事实，也不能把旧回放摘要改记为新内核的运行证据。

## 新集合与独立回放

新集合重新计算 native/provider 绑定，耗时 219.76 秒，峰值 RSS 为 1,640,108,032 字节。选定依赖闭包有 23 项，未解析引用为零，137,576 个链位置最终使用普通指针，认证位置剩余数为零。9 个 IOStorageFamily import 和 190 个 provider vtable 槽全部通过检查，最终 HMAC 与 DarwinBoot copy loop 均通过。

新集合为 95,059,968 字节，SHA-256 为 `d2c5fde2d995fd3baa0f1adcf377d3032442efd50956950a93253c0898fae205`；RAM image 同样大小，SHA-256 为 `af03e8a62a6c7f54f113f9e3cdca0c98d43e33e91b35e4dc3af89a04e2924b9c`。匹配器保留被拒候选的冲突统计；选定闭包发射成功不表示所有原始函数都一一匹配。

回放沿用原签名自写 PID 1、只读 root、trust cache 和 owner manifest，且在启动前再次实际验证修正后的 PACGA 绑定。新旧运行各有独立目录和输入摘要，所有新输出只能归属新的集合。

该新集合实际输出一次 PID 1、一次 54-case 完成行，以及 **37 条 PID 全为 1 的心跳**。原始串口为 11,922 字节，SHA-256 为 `87c1b67fc09cd152aced5da877e8a83f4a9a01f24664aa52d581788a3e77dc75`；父级审查独立复核了计数与身份。该结果与首轮 40 条心跳属于不同运行。

QEMU 使用 896 MiB RAM、8 个模型 CPU、1 个启动 CPU和 `instruction-4ns` 时钟。300 秒窗口结束后以 SIGTERM 停止，实际耗时 301.511218 秒，退出码为 0，已回收；外层总耗时 320.107872 秒，未留下所属子进程。预检冻结 413 个文件，驱动与 adapter 的事后输入复核均为 unchanged。

通用 adapter 仍为 `failed`、退出码 `1`。外层错误为 `EntryError: debugger snapshot was not complete; inspect partial evidence`；内层 debugger snapshot 错误为 `EntryError: entry observation timed out`，`debugger_entry_observed=false`、`registers_captured=false`。这些诊断失败如实保留；单独成立的观察是修正后内核进入了自写静态 PID 1。程序的 54-case 完成行不替代专用寄存器返回链 proof。


## 回归与边界

本次增加两项有针对性的回归：带有 header-only 摘要的合成 Mach-O 必须被拒绝，组合摘要才被接受；单独改变冻结 PATCH 会改变组合摘要，而当前 checkout 和 QARMA5 头文件保持不变。加上原先三项 genassym 解析回归，共五项通过。合成解析测试与上表真实内核验收分开记录。仓库 690 份来源/许可证检查、13 个 catalog 区域检查和 `git diff --check` 均通过。

重现时使用 [首轮构建文档](sosetta-xnu-thread-refresh-20261204.md#重现命令) 的原始输入与固定源码，调用当前修复后的两个执行器，并使用全新的输出目录。代码修复 commit 为 `654fb48f01871d9a7df105eda40fb306a290be7a`；大型生成文件和原始系统输入不进入源码仓库。

本项仍属于 iOS 保留对象集的板级增量构建。严格 `runtime_kernel()` 返回中的 `runtime_boot_verified=false` 保持原样；自写 PID 1 的观察单列。它不授予完整寄存器返回链 proof、新 Rust FFI 异常指令覆盖、DIT/SSBS 线程生命周期、Apple dyld/launchd/shared-cache、完整 macOS 或物理平板启动资格。
