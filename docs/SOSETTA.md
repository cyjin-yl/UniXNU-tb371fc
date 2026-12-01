# Sosetta：面向骁龙 870 的稀疏静态转译

更新：2026-12-01。Sosetta 是 Snapdragon Rosetta 的缩写，它是路线 A 的指令集层：先回答“这份 arm64e 程序里，每一条已证明的指令骁龙 870 能不能执行”，再把其中有规则的那部分离线改写成这颗 CPU 的原生指令。

它接在现有的 PAuth 等长转换之后运行，不改动那一段的任何解析、CFG、proof 和签名检查。

## 当前结果和边界

| 项目 | 状态 |
| --- | --- |
| 目标 CPU 档案 `sm8250-kryo585` | 已实现；声明的特性必须同时等于实机 `AT_HWCAP` 和 Arm 文档里两种核心的交集，否则拒绝加载 |
| 全指令集分类 | 已实现；真实 27.0.1 `launchd` 95,991 条、`dyld` 162,106 条已证明指令全部得到结论 |
| 等长改写与跳岛改写 | 已实现 5 个特性族；合成输入通过，真实的这四个文件里没有需要它们的指令 |
| 差分执行 | 8,320 例与原指令状态完全一致，使用本项目 QEMU 的 `cortex-a55`、`cortex-a77` 模型 |
| 保留指令台账 | 已实现；真实 `dyld` 有 1,346 处，分 7 类，原样保留 |
| 共享缓存 | **未接入** |
| JIT 与运行时生成的代码 | **未处理**；静态工具看不到它们 |
| 保留指令的内核运行时 | **未实现** |
| 平板实机指令执行 | CPU 0、4、7 各 8,320 例全部一致，源模型无替代、无跳过；见下方原生重放结果 |
| standalone 可恢复批处理 | 已接入 `route_a_batch.py`；目标、保留策略、转换代码和配置纳入恢复身份 |
| Apple 用户空间或系统启动 | **未验证** |

`target_isa_audited` 现在由 Sosetta 置为 `true`，含义限定为：CFG 证明到达的每一条指令都已分类。它不表示程序能运行，`native_on_target` 才说明有没有保留指令。

## 为什么不是一个完整的翻译器

Rosetta 2 把 x86-64 整体翻译成 arm64，地址全变，所以需要间接跳转表和运行时。这里的源和目标都是 A64，真实输入里 99% 以上的指令骁龙 870 本来就能执行。因此 Sosetta 只处理目标 CPU 没有的那些指令，其余字节一个不动，代码地址不变。地址不变意味着返回地址、跳转表、展开信息都继续有效，静态改写只需要现有 CFG 证明给出的“这个字确实是指令”。

每一条目标 CPU 不认识的指令只有三种去向：

- **inline**：换成一条等长的原生指令。
- **island（跳岛）**：原位置换成 `B island`，在岛里执行等价的原生指令序列，再 `B` 回下一条。
- **retained（保留）**：一个字节不改，连同所属特性、所在函数和原因记入报告。它被执行时仍然是未定义指令异常。

没有第四种。Sosetta 不会把看不懂或处理不了的指令改成 NOP。

## 设计取舍

**接在等长阶段之后，而不是改它。** `rewrite-zeta-userland.py` 在固定清单里，批量转换和检查点恢复都建立在它的输出上。Sosetta 调用它得到第一阶段产物，再在其上工作，并逐字节核对两者的差异只落在自己声明的范围内。没有需要转译的指令时，输出与第一阶段完全相同：真实 `launchd`、`dyld` 的输出 SHA-256 和 cdhash 与 [11 月 23 日的记录](evidence/route-a-launchd-27.0.1-20261123.json)一致。代价是 CFG 证明要跑两次，单个文件约多 1 秒。

**跳岛放在可执行段尾部已有的零填充里。** 段按 16 KiB 对齐，最后一个节之后到段末是文件里实际存在的零字节。使用它不改任何 load command、地址、段大小和文件长度，只有代码页哈希变化，而等长改写本来就要重算哈希。真实 `launchd` 的头部填充只剩 48 字节，放不下一个 80 字节的节头，所以岛区不建新节；新增段需要移动 `__LINKEDIT` 并重排链式修正表，留到确实不够用时再做。可用空间见下表，放不下时该处指令转为保留，原因记为 `island_pool_exhausted`。

**原生与否用许可名单判定。** 一个字只有在“只打开目标特性”的 LLVM 解码器下能解码才算原生；解不出的再用全特性解码取名字并归到缺失的特性，仍解不出的记为 `unknown`，按不原生处理。LLVM 对系统指令类一律打印成通用 `MSR`/`MRS`/`SYS`，不受特性约束，所以这一类由 [system.py](../scripts/sosetta/system.py) 逐编码列出 EL0 可用的形式，其余全部上报。

**目标档案必须三方一致。** [sosetta-targets.json](../configs/sosetta-targets.json) 里的特性列表要同时等于两样东西：平板上观察到的 `AT_HWCAP=0x119fff` 解码结果，以及 Arm 技术参考手册里 Cortex-A77、Cortex-A55 的 ID 寄存器字段取交集。取交集是因为线程会在大小核之间迁移。任何一方对不上，档案加载失败。Linux 4.19 没有为 SB、PACA、PACG 定义 HWCAP 位，这些特性的缺失来自手册字段，证据等级分别标注。

## 转译规则

规则只在目标缺少该特性、且替换序列需要的特性目标都具备时启用。

| 特性 | 指令 | 处置 |
| --- | --- | --- |
| FEAT_LRCPC2 | `LDAPUR*`、`STLUR*`，偏移为 0 且不需要符号扩展 | inline，换成 `LDAPR*` / `STLR*` |
| | 读取，目的寄存器不是 ZR | 岛 2–3 条：目的寄存器在读取前已无用，先用它装地址 |
| | 写入，或读取到 ZR | 岛 3 条：基址寄存器加偏移、访问、减回 |
| | 基址是 SP，或写入的正是基址寄存器 | 岛 6 条，借栈保存一个临时寄存器 |
| FEAT_JSCVT | `FJCVTZS` | 岛 34–36 条，借栈 |
| FEAT_FlagM2 | `AXFLAG`、`XAFLAG` | 岛 10–13 条，只用条件分支和 `CCMP`，不占寄存器和栈 |
| FEAT_FlagM | `CFINV`、`RMIF`、`SETF8`、`SETF16` | 岛 7–11 条，借栈；`RMIF` 掩码为 0 时 inline 成 NOP |
| FEAT_SHA3 | `EOR3`、`BCAX`、`RAX1`、`XAR` | 能避开别名时 2–4 条不借栈，否则借栈保存一个向量寄存器 |

`LDAPUR` 换成 `LDUR` 是不对的：普通读取没有 acquire 顺序保证，所以规则一律落到目标已有的 `LDAPR` / `STLR` 上。

`FJCVTZS` 的做法是先清空 FPSR 再执行一次饱和的 `FCVTZS`，这一次转换产生的异常标志与 `FJCVTZS` 的规定相同，同时用来区分“精确”“在范围内但不精确”“超出 int32”三种情况；最后 FPSR 写回为“旧值或上新值”。超出范围时从位模式直接取截断整数的低 32 位。

没有规则的特性（SHA512、FCMA、FRINTTS、MTE、DIT、SB 等）一律保留。新增规则前先看真实输入里有没有、是否受能力位保护。

## 跳岛的约定

- 岛内序列结束时的体系结构状态与原指令相同，包括 NZCV 和 FPSR。
- 需要借栈的序列先把 SP 下移 160 字节再写，SP 之下 128 字节的红区保持不动。128 来自 XNU 发送信号时跳过的长度（`bsd/dev/arm/unix_signal.c` 的 `C_64_REDZONE_LEN`，xnu-12377.121.6）。
- 岛内没有调用，不产生新的返回地址和展开条目。
- 落在 load-exclusive 与 store-exclusive 之间的指令不搬进岛，保留并记为 `inside_exclusive_sequence`：多出来的分支和栈访问可能让 store-exclusive 永远失败。分析同时进入直接调用的函数并跟踪调用后的路径，不能漏掉 helper 内的指令。
- 活跃独占状态遇到未证明返回目标的 `RET`、未知间接转移或离开已证明指令范围时，记录 escape，并将本 image 的其他跳岛候选保留为 `unresolved_exclusive_state_escape`。报告区分实际到达的 live 站点和因 escape 而保守保留的站点。批处理还拒绝“一个 image 输出未闭合独占状态、另一个 image 引入跳岛”的组合；没有提供的外部 image 不因此获得资格。
- 基于 SP 且落在红区以下的访问会与借栈区域重叠，拒绝并保留。

两件事只有调试器或故障处理代码能看到：执行岛内序列时 PC 在岛里；读取类指令如果在地址已写入目的寄存器之后发生缺页，该寄存器的值与原程序不同。不发生故障的代码观察不到差别。

## 证据

### 差分执行

[sosetta_probe](../scripts/sosetta_probe/run.py) 对每个用例从同一份完整状态出发执行两次：原指令在实现它的 CPU 模型上，转译器实际产出的站点字和岛内字在目标模型上。比较 x0–x30、SP、PC、NZCV、V0–V31、FPCR、FPSR、结束信号和内存哈希，内存哈希包含红区。状态通过信号帧装入和取出，测试程序不占用任何寄存器。

| QEMU | 目标模型 | 用例 | 一致 | 原指令在目标模型上 SIGILL |
| --- | --- | ---: | ---: | ---: |
| 本项目 [qemu-tb371fc](https://github.com/cyjin-yl/qemu-tb371fc) `c45c8d25`，11.1.3 | `cortex-a55`、`cortex-a77` | 8,320 | 8,320 | 8,320 |
| Ubuntu 24.04 自带 8.2.2 | `cortex-a55`、`cortex-a76` | 8,310 | 8,310 | 8,310 |

本项目 QEMU 的 `cortex-a77` 模型 MIDR 为 `0x411fd0d0`，`ID_AA64ISAR0/1_EL1` 与档案一致。自带 QEMU 没有这个模型，用寄存器相同的 `cortex-a76` 代替并在报告里写明。

探针查出自带 QEMU 8.2.2 的两处模拟错误：`LDAPUR`/`STLUR` 的 9 位偏移被当成无符号数；`FJCVTZS` 在 FPCR.FZ 把次正规数冲成零时仍然置 Z。探针先测这两点再决定是否信任源模型。在 8.2.2 上，896 个负偏移用例改与数据行为相同的 `LDUR`/`STUR` 对照，10 个次正规数用例不比较，数量都写在报告里。11.1.3 没有这两个问题，全部用例与原指令直接对照。记录见 [sosetta-differential-20261201.json](evidence/sosetta-differential-20261201.json)。

这是 QEMU CPU 模型上的结果，不是平板上的执行。

### 平板原生重放

2026-12-01 在 TB371FC 原厂 Android 的 Linux `4.19.157-perf+` 下，使用同一份静态 AArch64 guest 原生执行转译后的序列。原指令的参考状态来自通过两项自检的 QEMU 10.2.2 `max,sve=off,sme=off`，没有替代指令或跳过项。guest 及两份输入在传输后、各核执行后均核对 SHA-256，实际 affinity 由执行 guest 的同一个 shell 在 `exec` 前记录。

| 固定 CPU | MIDR_EL1 | 转译后状态一致 | 原指令在原位置 SIGILL |
| --- | --- | ---: | ---: |
| 0，小核 | `0x51df805e` | 8,320 / 8,320 | 8,320 / 8,320 |
| 4，大核 | `0x411fd0d0` | 8,320 / 8,320 | 8,320 / 8,320 |
| 7，Prime 核 | `0x411fd0d0` | 8,320 / 8,320 | 8,320 / 8,320 |

这是 8,320 个不同用例在三个核上的 24,960 次转译序列执行。每核包括 LRCPC2 2,080 例、JSCVT 1,920 例、FlagM/FlagM2 1,760 例和 SHA3 2,560 例。比较 x0–x30、SP、PC、NZCV、V0–V31、FPCR、FPSR、结束信号及 8 KiB arena 的 FNV-1a 哈希；arena 中仅排除 `SP-160..SP-128` 的 32 字节临时 spill 区，完整 128 字节红区仍在比较范围内。操作系统特定的信号地址和 `si_code` 按原探针约定不参与比较。

公开摘要及输入、输出、工具、源码身份见 [sosetta-native-replay-20261201.json](evidence/sosetta-native-replay-20261201.json)。这些结果覆盖合成单指令转换及其寄存器和局部内存效果，尚未执行转译后的 Apple 程序，也不证明并发内存顺序、XNU 异常路径或系统启动。

### 真实输入

四个文件都来自官方恢复镜像，按[既有方法](ROUTE_A_EXTRACTION.md)分段读取；iPadOS 两个文件的 SHA-256 与原提取记录相同。macOS 的通用二进制只取 arm64e 切片。

| 输入 | 已证明指令 | PAuth 等长改写 | 保留 | 岛区可用 | 方式 |
| --- | ---: | ---: | ---: | ---: | --- |
| iPadOS 27.0.1 `launchd` | 95,991 | 2,409 | 0 | 3,824 B | 转译并复核 |
| iPadOS 27.0.1 `dyld` | 162,106 | 5,385 | 1,346 | 2,224 B | 转译并复核 |
| macOS 27.3 `launchd` | 96,485 | 2,372 | 0 | 12,224 B | 仅审计 |
| macOS 27.3 `dyld` | 169,832 | 5,653 | 1,321 | 15,264 B | 仅审计 |

macOS 的两个文件只做审计：等长阶段的签名器目前只接受 4 KiB 页的 ad-hoc CodeDirectory，这两个文件不是。审计不需要签名，按与等长阶段相同的逐指令策略计算改写后的字。

iPadOS `dyld` 的 1,346 处保留指令：

| 特性 | 处数 | 函数数 | 指令 |
| --- | ---: | ---: | --- |
| IMPLEMENTATION_DEFINED | 630 | 119 | `S3_6_C15_C1_5` 读 348、写 280；`S3_4_C15_C10_6` 读 2 |
| FEAT_S1POE2 | 540 | 104 | `TCHANGEF` 116、`TCHANGEB` 120、读 `TINDEX_EL0` 304 |
| FEAT_SHA512 | 144 | 1 | `SHA512H`/`H2` 各 40、`SU0`/`SU1` 各 32 |
| FEAT_MTE | 26 | 12 | `IRG` 5、`LDG` 7、`STG` 11、`MSR TCO` 3 |
| FEAT_DIT | 3 | 2 | `MRS DIT`、`MSR DIT, #0`、`MSR DIT, #1` |
| FEAT_ECV | 2 | 2 | 读 `CNTVCTSS_EL0` |
| FEAT_SB | 1 | 1 | `SB` |

此前文档只记录了其中的 236 条 TCHANGE。144 条 SHA-512 指令在同一个函数里，只被一个尾调用跳板直接引用。两个含 DIT 的函数都测试了 commpage 能力字的第 57 位（`kHasFeatDIT`），其中一个还测试第 45 位（`kHasFeatSB`）后才调用只有 `SB; RET` 的那个函数。这是对函数内代码的观察，不是支配关系的证明，也不说明内核实际发布什么值。macOS `dyld` 里含 DIT 和 SB 的函数没有观察到这类测试。

四个文件里都没有编译器生成的 v8.4 及以后的指令，也就是没有任何一处需要跳岛。跳岛规则目前只有合成输入和差分执行的证据。完整摘要见 [sosetta-real-inputs-20261201.json](evidence/sosetta-real-inputs-20261201.json)。

## 使用

依赖与路线 A 相同：Python 3.11+、[requirements-route-a.txt](../requirements-route-a.txt) 和 `llvm-mc`。

```sh
python3 scripts/sosetta.py targets

python3 scripts/sosetta.py audit --target sm8250-kryo585 \
  --input /work/input/dyld --report /work/results/dyld-sosetta-audit.json

python3 scripts/sosetta.py translate --target sm8250-kryo585 --plain-pointer-abi \
  --input /work/input/dyld \
  --output /work/results/dyld.arm64 --report /work/results/dyld-sosetta.json

python3 scripts/sosetta.py verify --target sm8250-kryo585 --plain-pointer-abi \
  --original /work/input/dyld \
  --translated /work/results/dyld.arm64 --report /work/results/dyld-sosetta.json
```

`audit` 不写出程序，可直接读通用二进制并自动取 arm64e 切片；加 `--strict` 时有保留指令返回 2。`translate` 的输出必须是新文件，其余选项与 `route_a.py rewrite` 相同；`--retained reject` 在存在保留指令时拒绝产出。`verify` 重新转译并逐字节比对已有产物和报告。产物状态仍是 `staged_userland_binary`。

差分执行需要 `clang`、`lld` 和 `qemu-aarch64`，输出目录必须是仓库外的新目录：

```sh
python3 scripts/sosetta_probe/run.py --output /work/sosetta-probe \
  --qemu /absolute/path/to/qemu-aarch64
```

不带 `--qemu` 时使用 PATH 里的版本。报告的 `source_model_sound` 为 `false` 表示源模型没通过自检，此时看各特性族的 `source_model_exceptions`。

原生重放使用 [replay.py](../scripts/sosetta_probe/replay.py)。先在主机生成新目录：

```sh
python3 scripts/sosetta_probe/replay.py prepare --output /work/sosetta-native-bundle
```

把其中的 `sosetta-guest`、`lowered.cases`、`original.cases` 复制到目标设备的独立目录，固定 CPU 后分别从标准输入执行两份用例并保存标准输出。执行记录需要绑定实际 guest、两份输入、两份输出的 SHA-256、退出码以及 `bundle.json` 的 SHA-256；字段说明在脚本的 `--help` 中。然后在主机比较：

```sh
python3 scripts/sosetta_probe/replay.py verify \
  --bundle /work/sosetta-native-bundle \
  --lowered-outcomes /work/cpu0-lowered.outcomes \
  --original-outcomes /work/cpu0-original.outcomes \
  --execution-record /work/cpu0-execution.json \
  --report /work/cpu0-new-report.json
```

`native_original_semantics_verified` 要求实际 native 记录匹配、全部状态一致、所有原指令在原位置 SIGILL、源模型自检通过且没有替代或跳过。执行记录保留调用方观察的设备及 affinity 信息，不提供远程硬件证明。用于 QEMU 对照的记录必须标为 `qemu-control`，不会成为物理执行结果。

需要批量转换 standalone Mach-O 时，按 [批处理文档](ROUTE_A_BATCH.md) 在 manifest 的 `options` 中选择 `sosetta_target` 和 `sosetta_retained`。恢复成功项会重新转换原输入，核对完整产物和核心报告；这一入口仍不处理共享缓存。

## 已知限制

- **FEAT_LSE2 是行为差异，审计看不到。** 没有 LSE2 的 CPU 上，`LDAR`、`STLR`、`CAS` 这类指令访问未对齐地址会产生对齐异常，Apple 芯片上不会。指令本身是原生的，所以不会出现在任何清单里。
- **只审计 CFG 证明到的指令。** 未证明的字不分类，数量记在 `unproven_words_not_audited`。
- **保留指令没有语义实现。** 它们要么不被执行，要么需要内核在未定义指令异常里处理；后者还不存在。能力位观察不能替代对内核发布值和所有调用路径的核对。
- **岛区容量有限**，且每个站点各占一份序列，没有做相同指令共用一份的优化。
- **没有性能数据。**

## 下一步

1. 接入共享缓存：各 image 的 `__TEXT` 尾部同样有零填充，岛区分配可以沿用；需要先有完整缓存输入（ROADMAP A03）。
2. 为保留指令确定运行时约定：内核按实际 ID 寄存器发布能力位，并在 EL0 未定义指令异常里处理剩余情况，JIT 代码也走这条路。
3. 在已通过的平板原生指令重放基础上，继续验证真实转换程序及 XNU 异常路径；新增规则也需要进入同一重放矩阵。
4. 让等长阶段的签名器支持 16 KiB 页，之后 macOS 输入才能从审计进到转译；macOS `dyld` 里未见能力位保护的 DIT、SB 需要先定处置。
