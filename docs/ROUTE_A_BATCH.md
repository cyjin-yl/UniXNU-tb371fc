# 可恢复的 standalone 转换批次

`scripts/route_a_batch.py` 把已提取的具名 Mach-O 输入串行交给现有
`audit_userland` / `rewrite_userland`。它适合反复处理一组 `launchd`、`dyld`
和其他受支持的单文件输入，提供逐项失败记录与中断后恢复。
现有 `rewrite-zeta-userland-tree.py` 继续负责全树扫描与并行转换；本入口不替代它，
也不处理 IPSW 提取、共享缓存、安装、trust-cache 安装或刷机。

## 使用

在仓库外保存 `batch.json`；路径相对该 JSON 所在目录，也可使用绝对路径：

```json
{
  "schema": "route-a-standalone-batch-v1",
  "profile": "ipados27",
  "build_manifest": "input/BuildManifest.plist",
  "inputs": [
    {"name": "launchd", "path": "input/launchd"},
    {"name": "dyld", "path": "input/dyld"}
  ]
}
```

```sh
python3 scripts/route_a_batch.py \
  --manifest /absolute/path/batch.json \
  --work /absolute/new/path/standalone-batch \
  --plain-pointer-abi

# 相同输入、参数、源码和工具下恢复；成功项验签后复用，失败项另建 attempt。
python3 scripts/route_a_batch.py \
  --manifest /absolute/path/batch.json \
  --work /absolute/path/standalone-batch \
  --plain-pointer-abi --resume
```

`build_manifest` 可以省略；此时与单文件 CLI 一样，版本匹配没有获得验证。
即使 manifest 匹配，也不证明每个输入属于该恢复包。`apple_trust_caches` 可提供
`trst` / `trcs` IM4P 路径数组，由原单文件逻辑查找旧 cdhash 的属性并准备新条目；
条目仍未安装。`options` 可包含 `platform_identifier`、`hardened_runtime`、
`pacga_policy` 和 `pacga_kernel`，约束与单文件入口相同。
默认 PACGA 策略是 `reject`；显式 `qarma5-svc-v1` 仍要求匹配的内核与原转换器的
全部准入条件，候选扫描不替代 CFG 检查。

## 输出和恢复约定

`job.json` 固定 manifest 原始内容、输入文件、可选 manifest/kernel/trust-cache
的 SHA-256，以及转换源码、目标配置、Python、Capstone、NumPy 和 LLVM decoder 身份。
Capstone/NumPy 除版本号外绑定实际导入包的 Python/原生库文件内容；没有 wheel
`RECORD` 的系统包也会扫描实际导入目录。发行版目录链接会有界展开并绑定链接目标，
目标代码变化、链接改指和目录循环不会静默通过；wheel 的包外运行库仍由文件清单绑定。
LLVM 复用现有的二进制与动态库绑定。输入、选项、源码或依赖变化都需使用新工作目录。

每项的 `attempt-000001/` 保存 `audit.json`，成功后保存 `output.arm64` 与
`rewrite.json`；失败保存 `failure.json`。完成记录 `success.json` 只在两个完整
产物发布后创建，并绑定条目名称、原始路径、原始输入摘要及 audit、输出和转换报告的摘要。
不能互换两个条目的完整成功目录来复用不同文件。job/success JSON 先写完整临时文件，
再无覆盖地发布，避免中断留下半份完成标记。恢复先核验所有已完成项的
摘要、普通 arm64 几何和全部代码页签名，再复用；损坏产物会明确报错，不覆盖修补。
没有成功记录的旧 attempt 保留，重试另建目录。每次完成生成新的
`summary-000001.json`，历史摘要保持不变。同一工作目录只允许一个批处理进程。

每次批次还会将所有成功文件的 `exclusive_edit_admission` 交给现有
`exclusive_domain_admission` 组合检查。某文件有未闭合的 exclusive monitor escape、
另一个引入 PACGA SVC 时，单文件通过不会使整个批次通过；恢复复用也重新组合检查。
任一输入失败时 `supplied_inputs_complete` 与 `supplied_domain_qualified` 保持 false。
即使该输入集合通过，`omitted_external_owners_qualified` 和 `whole_process_qualified`
仍为 false，独立缓存或其他运行代码未被自动覆盖。

单项失败不阻止后续输入处理。批次有失败或组合检查失败时退出 2；全部暂存且组合检查
通过时退出 0。`failed` 是单文件失败数，组合准入另见 `complete` 和
`exclusive_domain_admission`，不能只看 `failed=0`。
输入计划或恢复身份不匹配会在转换前退出 2，终端给出原因。

所有产物都是 `staged_userland_binary`。等长转换、CFG 和独立代码页校验完全复用
现有实现；未支持的指令/格式仍按原实现失败，未新增人工根或残留指令豁免。
dyld 的 `retained_isa_requirements` 原样进入摘要；FEAT_S1POE2/TCHANGE 的保留和
未验证 runtime dispatch 不会被改写为已在 Cortex-A77 可运行。
`native_execution_verified`、`target_isa_audited` 和 `os_boot_verified` 始终为 false。

## 验证范围

`tests/test_route_a_batch.py` 使用原创签名 Mach-O，调用真实转换器和签名检查。
覆盖多输入成功、保留 TCHANGE、显式 PACGA、单项失败后继续、失败重试、成功恢复、
输出/报告/输入/manifest/依赖身份变化、完整目录错配、跨 owner PACGA 组合、
重复或越界名称、共享缓存拒绝、原子 JSON 发布和符号链接。
这些测试不读取 Apple 文件，不执行目标指令，不构成系统启动证据。

## 真实输入批次：2026-12-01

[公开记录](evidence/route-a-standalone-batch-20261201.json)绑定实际执行源码
`4a56980154edcdb1c3d28f282c45206673e75f0c`、原始输入、依赖与各次收据摘要。
同一份 24A446 输入完成失败重试后，再次 `--resume` 独立验签并复用两个成功项，
两轮均退出 0，批次组合准入通过；成功项没有再次改写。

| 输入 | 等长指令改写 | 独立校验的 4 KiB 代码页 | 与历史 v3 输出逐字节比较 |
| --- | ---: | ---: | --- |
| launchd | 2,409 | 150 | 相同 |
| dyld | 5,385 | 347 | 相同 |

实际重试转换耗时 137.280 秒，随后验证复用耗时 23.045 秒；这些墙钟时间包含
解释器启动、输入／源码／依赖身份检查和共享开发主机的 I/O 等待，不能作为纯指令
转换性能基准。首次两轮分别暴露系统 NumPy 缺少 `RECORD` 和目录链接布局不兼容；
修复后的首次执行又因 decoder 观察到系统目录变化而拒绝。三次失败记录保留，
最后用未修改的源码和输入执行 `--resume`，原失败项留在 `attempt-000001/`，
成功项位于 `attempt-000002/`；没有放宽解码器身份检查。

20 项批处理测试无跳过地通过；上述源码的 CI 三项作业通过，主检查执行
1,226 项测试、0 失败、1 项因缺少单独准备的固定 XNU 源码树而跳过。
两份新 cdhash 的 trust-cache 条目信息已准备，尚未安装。
dyld 的 236 条 TCHANGE 保持原样，`runtime_dispatch_verified=false`；
完整共享缓存、外部 owner、实际进程执行、iPadOS 27 与 macOS 27 启动均未获得本轮资格。
