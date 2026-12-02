# 可恢复的 standalone 转换批次

`scripts/route_a_batch.py` 把已提取的具名 Mach-O 输入串行交给现有
`audit_userland` / `rewrite_userland`。它适合反复处理一组 `launchd`、`dyld`
和其他受支持的单文件输入，提供逐项失败记录与中断后恢复。
显式选择 Sosetta 目标后，每项再经过同一个全指令集分类与静态转译入口；
默认批次保留原来的等长转换行为。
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

### 启用 Sosetta

在同一份 manifest 的 `options` 中选择目标：

```json
"options": {
  "sosetta_target": "sm8250-kryo585",
  "sosetta_retained": "report"
}
```

`sosetta_retained` 默认是 `report`：没有静态改写规则的指令保持原样并进入逐项报告。
选择 `reject` 时，任何保留指令都使该项失败，后续输入继续处理。仅填写
`sosetta_retained` 而没有目标、未知目标和未知策略均在创建工作目录前拒绝。
两项选项可与已有的签名和 PACGA 选项合用；Sosetta 调用原等长转换器，保留
原始 Mach-O／CFG／PACGA 准入和独立代码页验证，然后应用自己声明的等长或跳岛改写。
`audit.json` 仍是输入的原始候选扫描，`rewrite.json.sosetta` 才是已证明代码的 ISA 结论。

Sosetta 批次的条目摘要包含目标身份、按规则的改写数、跳岛地址、保留特性与原因、
未审计字数和 exclusive-state 诊断。`target_isa_audited=true` 只表示已证明指令完成分类；
`sosetta.native_on_target=false` 表示仍有保留指令。两个字段都不代表实际执行或系统启动。

## 输出和恢复约定

`job.json` 固定 manifest 原始内容、输入文件、可选 manifest/kernel/trust-cache
的 SHA-256，以及转换源码、目标配置、Python、Capstone、NumPy 和 LLVM decoder 身份。
Capstone/NumPy 除版本号外绑定实际导入包的 Python/原生库文件内容；没有 wheel
`RECORD` 的系统包也会扫描实际导入目录。发行版目录链接会有界展开并绑定链接目标，
目标代码变化、链接改指和目录循环不会静默通过；wheel 的包外运行库仍由文件清单绑定。
LLVM 复用现有的二进制与动态库绑定。输入、选项、源码或依赖变化都需使用新工作目录。
启用 Sosetta 时，身份另包含 Rust CLI 的绑定（`scripts/sosetta_cli.py` 的 `binding()`：
二进制及其构建读取的全部源文件摘要，其中有 `configs/sosetta-targets.json`）、
`scripts/sosetta_cli.py` 本身、验证后的目标摘要以及所选保留策略。批处理前先构建
CLI：`cd sosetta && cargo build --release -p sosetta-cli`。修改其中任何一项
都不能复用旧批次。

每项的 `attempt-000001/` 保存 `audit.json`，成功后保存 `output.arm64` 与
`rewrite.json`；失败保存 `failure.json`。完成记录 `success.json` 只在两个完整
产物发布后创建，并绑定条目名称、原始路径、原始输入摘要及 audit、输出和转换报告的摘要。
不能互换两个条目的完整成功目录来复用不同文件。job/success JSON 先写完整临时文件，
再无覆盖地发布，避免中断留下半份完成标记。恢复先核验所有已完成项的
摘要、普通 arm64 几何和全部代码页签名，再复用；损坏产物会明确报错，不覆盖修补。
Sosetta 成功项还会从原输入重新计算转换，逐字节核对保存的输出，并比较完整核心报告：
原始 CFG、PACGA admission、签名、跳岛归属、保留指令和 runtime requirements 都在其中。
验证不会覆盖已有产物；因重新计算，Sosetta 的恢复耗时包含转换与证明检查。
没有成功记录的旧 attempt 保留，重试另建目录。每次完成生成新的
`summary-000001.json`，历史摘要保持不变。同一工作目录只允许一个批处理进程。

每次批次还会将所有成功文件的 `exclusive_edit_admission` 交给现有
`exclusive_domain_admission` 组合检查。某文件有未闭合的 exclusive monitor escape、
另一个引入 PACGA SVC 时，单文件通过不会使整个批次通过；恢复复用也重新组合检查。
任一输入失败时 `supplied_inputs_complete` 与 `supplied_domain_qualified` 保持 false。
即使该输入集合通过，`omitted_external_owners_qualified` 和 `whole_process_qualified`
仍为 false，独立缓存或其他运行代码未被自动覆盖。

Sosetta 批次另外组合每个 image 的 exclusive-state 结果。即使第一份 image 本身
没有跳岛，它也可能带着活跃的 exclusive monitor 调用第二份 image。逃逸出去的
reservation 只有被某条 store-exclusive 消费才有害，Sosetta 报告每个 image 的
store-exclusive 是否全部闭合（只能从它自己的 load-exclusive 沿已证明的边到达，
途中没有入口和调用返回点，见 [Sosetta 文档](SOSETTA.md)）。批次同时满足三条时
`sosetta_exclusive_domain_admission.admitted` 为 false，整批不通过：有任意跳岛；
任一已提供 image 有 exclusive-state escape；任一已提供 image 有未闭合的
store-exclusive（列在 `open_store_exclusive_owners`）。报告里没有闭合结果的 image
（`--legacy-v1` 产出）按未闭合处理，此时规则与旧版相同：有 escape 且有跳岛即拒绝。
所有单项产物仍按实际状态记录为 staged。没有跳岛时，诊断保留且不因此阻止等长转换。
该检查在恢复时重新组合，PACGA `reject` 策略也不会跳过 Sosetta 的跨 image 检查。
未提供的 image 里的 store-exclusive 不在检查范围内，
`omitted_external_owners_qualified` 始终为 false。

单项失败不阻止后续输入处理。批次有失败或组合检查失败时退出 2；全部暂存且组合检查
通过时退出 0。`failed` 是单文件失败数，组合准入另见 `complete` 和
`exclusive_domain_admission`，以及启用时的 `sosetta_exclusive_domain_admission`，
不能只看 `failed=0`。
输入计划或恢复身份不匹配会在转换前退出 2，终端给出原因。

所有产物都是 `staged_userland_binary`。等长转换、CFG 和独立代码页校验完全复用
现有实现；原等长阶段不支持的 PAuth 形式或文件格式仍失败，未新增人工根或
PAuth 残留豁免。其他 ISA 特性按所选 Sosetta 保留策略处理。
dyld 的 `retained_isa_requirements` 原样进入摘要；启用时的 `sosetta.retained` 另记录
全指令集分类的保留特性。FEAT_S1POE2/TCHANGE 的保留和
未验证 runtime dispatch 不会被改写为已在 Cortex-A77 可运行。
`native_execution_verified` 和 `os_boot_verified` 始终为 false。
`target_isa_audited` 仅在实际经过 Sosetta 的条目上为 true。

## 验证范围

`tests/test_route_a_batch.py` 使用原创签名 Mach-O，调用真实转换器和签名检查。
覆盖多输入成功、保留 TCHANGE、显式 PACGA、单项失败后继续、失败重试、成功恢复、
输出/报告/输入/manifest/依赖身份变化、完整目录错配、跨 owner PACGA 组合、
重复或越界名称、共享缓存拒绝、原子 JSON 发布和符号链接。
Sosetta 回归另覆盖原创签名 fixture 的跳岛和验签、保留策略、目标与代码身份变化、
重新封装成功收据也无法伪造的报告复算、跨 image exclusive escape 与跳岛组合、
以及已有 kernel-bound PACGA 准入。Sosetta 测试需要 `llvm-mc`；缺失时明确跳过。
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
