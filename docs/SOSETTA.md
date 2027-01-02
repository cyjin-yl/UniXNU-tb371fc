# Sosetta：面向骁龙 870 的稀疏静态转译

> **独立纯 Rust 仓库**：Sosetta 已拆分为零 Python、零外部 crate 依赖的独立公开仓库 [`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta)（锁定于 `upstream/sources.lock.json` `f15eb335e81e7047bbc3b45e0e66f5df3627b71b`，含纯 Rust `cache-cut --report-sizes` / `cache-translate --threads` / `cache-seal` / `cache-soft-links` / `build-macho-rt`、`sosetta-tables` 建表器，以及单一真相源 `configs/sosetta-targets.json` 与 `crates/sosetta-rt/include/sosetta_rt_{emulate,ffi,jit}.h`；内核/核心库与头文件保留 `BSD-2-Clause-Patent`，CLI 与建表工具为 `AGPL-3.0-only`）。本仓库作为纯消费侧通过 `SOSETTA_ROOT` / `SOSETTA_BIN` 消费该锁定仓库，原仓内重复的 Sosetta 源码、目标目录、运行时头文件、Python Mach-O 归档脚本与重复翻译夹具均已移除。

下一步的方向是[透明转译](ROUTE_A_SOSETTA_TRANSPARENT.md)：程序文件和签名不变，读入代码页时才转译。

更新于 2027-01-02。Sosetta 是 Snapdragon Rosetta 的缩写，它是路线 A 的指令集层：先回答“这份 arm64e 程序里，每一条已证明的指令骁龙 870 能不能执行”，再把其中有规则的那部分离线改写成这颗 CPU 的原生指令。

它在普通指针 PAuth 转换的基础上处理目标 CPU 缺少的指令，并保留严格的解析、代码边界、CFG 证明和签名检查。

当前版本在扫描指令时累计完整分类结果，只把需要继续处理的指令按原顺序放入规划队列。不属于系统指令类、且目标表直接判为原生的指令只累加计数。系统指令继续逐条统计运行要求，其他判定仍按指令字缓存。核对两版 `audit` 输出时，应比较完整报告和摘要，包括原生指令要求、指令总数和共享辅助代码的选择。队列长度只反映中间存储需求，不能用来推算应用加速倍数。

共享缓存审计现在复用上述分类过程。代码边界证明在发现新目标时只跟进新增依赖，避免每一轮都重扫已知指令。复数运算的离线改写减少了部分 NEON 指令和栈访问。运行时先按指令类别分派，页内 JIT 检查按需读取相邻指令。内核仍不执行浮点指令，页级预热仍默认关闭。

## 用户态性能复现

在锁定的 Sosetta 源码目录下运行以下命令。

- `cargo run --release -p sosetta-core --example cache_pools` 构造带独立代码段的合成镜像。每行依次给出镜像数、解析时间、搜索可用间隙的时间、创建分配器的时间和总时间，单位为纳秒。程序逐个检查文件偏移、虚拟地址、大小和所属镜像。该计时只覆盖共享缓存转译的准备阶段。
- `cargo run --release --locked -p sosetta-core --example cache_pools -- --audit` 对比重复和不同指令字的合成镜像审计。
- `cargo run --release --locked -p sosetta-core --example proof_frontier -- 16384 3` 分别测量独立函数和长依赖链的代码边界证明。长链是压力测试，只反映该阶段在这类输入上的开销。
- `cargo run --release -p sosetta-accel --features std --example projection` 测试两种权重布局下的小批量半精度矩阵乘法。程序用标量有序乘加核对每个输出，再报告每次投影耗时。AArch64 用户态可运行时检测 FP16。调用方需要显式使用矩阵库，内核异常处理不调用它。

## XNU 12377 透明运行时（f15eb33）

工作流从锁文件读取外部仓库和完整提交，校验 checkout 后设置 `SOSETTA_ROOT` 和 `SOSETTA_BIN`。内核只暂存外部 `sosetta_rt_ffi.h`，链接 `sosetta build-macho-rt` 审计过的归档。准备清单、头文件和运行时导出必须属于同一代。下文旧版探针的计数与整核链接记录只覆盖各自的历史输入。

- **Tier 0** 在 exec 或 dyld 加载前用 `scripts/sosetta_cli.py` 的 `aot_cache_path(cdhash)` 查询签名映像。它调用 `sosetta aot-cache-key --target sm8250-kryo585 --cdhash <40位十六进制值> --raw-path`，返回 `/var/db/sosetta/<aa>/<bb>/<hash>.aot`。前两级目录取摘要首四位。路径只用于查找，加载方仍须验证签名、映像身份和策略。异常处理器不访问磁盘。
- **Tier 1** 在未定义指令和系统寄存器陷阱中先传入 272 字节整数状态。只有 `SOSETTA_RT_NEEDS_FP` 且有有效 NEON 保存区时才构造 800 字节完整状态。对齐异常只用 `sosetta_rt_emulate_align_int_only_rs`。未对齐 CAS 按 Rn 或 SP 的 `(addr >> 6) & 63` 选择一把可睡眠锁。锁组和互斥锁分别在 XNU LOCKS 第二、第四阶段初始化。相隔 4 KiB 的地址会碰撞，锁只协调同条带的仿真操作，不保证与原生访问之间的原子性。
- **Tier 2** 默认关闭。编译启用 `CONFIG_ROUTE_A_SOSETTA_JIT=1`、传入 `sosetta-jit=1` 并由受信任的 VM 层在 lockdown 前安装 `route_a_sosetta_jit_begin` 后才可预热。当前内核没有默认 VM 提供方，单独传启动参数不会改变用户页。对 Tier 1 已完成的指令，预热只供后续执行。

若额外编译启用 `CONFIG_ROUTE_A_SOSETTA_JIT_FCMA=1`，未被 Tier 1 处理的 `FCADD` 与 `FCMLA` 可以单独申请发布 EL0 跳岛。此选项默认关闭，也要求启用 Tier 2 并安装 VM 提供方。内核先确认代码位置和事务中的指令，再只为复数运算生成代码。仅当回调确认发布成功时，才保持原始 PC 和用户寄存器返回，让 EL0 首次执行该运算。事务未提交、位置未经确认或指令已变化时，保持未处理状态。内核不执行浮点运算。测试用模拟 VM 回调检查这些条件，尚未验证实际页映射或完整内核启动。

当前版本的 Rust 和 C 实现使用相同的跳板索引。升级时要用同一提交重建运行时和头文件，并重新初始化跳板池。256 个槽位用完后，已缓存的跳板仍可复用。新指令在空间与跳转距离允许时使用独立跳岛。

[`sosetta_transparent.c`](../tests/sosetta_transparent.c) 用模拟的 VM 回调和实际的 Rust 静态库测试 XNU 异常处理代码。首次执行 `CNT X3, X3` 后核对结果、程序计数器和条件码，再检查 `SMAX X0, X0, X1` 只分配 16 字节并复用已预热的代码。两项都要求相邻的未证明数据保持原样。完整 XNU 启动和实机性能需要另行验证。

VM 接口必须独占并固定进程的私有 COW 快照，核对 PC、指令与映射版本，提供 4 或 16 KiB 代码页和可回滚的池。进程初始化时调用 `sosetta_jit_init_rs` 和 `sosetta_jit_prewarm_helpers_rs`。Rust 直接向池基址写入并以它计算分支位移，提供方须保证该地址可安全写入且对应最终执行地址，不能传裸 EL0 指针或不同地址的别名。无法满足时 begin 必须拒绝。成功的 begin 必须提供 finish、限界读写和指令缓存同步回调。代码证明回调 `is_code_site` 只返回 0 或 1，缺省时仅可显式允许从 fault PC 出发的页内有界 CFG 和字面量排除。实际 ABI 使用保留策略掩码的 `sosetta_jit_warmup_page_policy_rs`。仅在返回 PATCHED 且 `fault_site_patched == 1` 后允许 finish 复核版本并按 W^X 发布，先同步跳岛、最后发布故障点。其余结果或版本变化须丢弃整批修改和池状态。

## 当前结果和边界

| 项目 | 状态 |
| --- | --- |
| 目标 CPU 档案 `sm8250-kryo585` | 已实现并经实机 8 核 CPUID 校验；声明的特性同时等于实机 `AT_HWCAP`、实机 EL0 可见 ID 寄存器（58/58 字段一致）与 Arm 文档里两种核心的交集，否则拒绝加载 |
| 全指令集分类 | 已实现；真实 27.0.1 `launchd` 95,991 条、`dyld` 162,106 条全部得到结论。只读审计记录覆盖完整共享缓存 4,654 个映像，按整份缓存代码范围证明 **906,503,130 条指令**（未证明的字由 35,468,945 降至 2,640,147；参照模式 873,674,332 条）；另一次严格写入记录选择 4,652 个映像、873,393,074 条已证明指令，各记录绑定各自执行版本 |
| 等长改写、跳岛与共享跳板 | 已实现 8 个特性族（`LRCPC2`、`JSCVT`、`FlagM`、`FlagM2`、`SHA3`、`SB`、`ECV`、`CSSC CTZ/ABS/CNT`）及可选 4 字共享跳板（`--share-helpers`）；12 月 1 日旧证明路径的 8 框架规划 1,232 处跳岛，12 月 3 日全量只读审计规划 1,248 处（27,060 B）并在缓存级代码覆盖下增至 **1,704 处（35,256 B）**，严格写入的限定运行实际生成 985 处（21,584 B）。真实 standalone `dyld` 已直接下沉 3 处跳岛（1 `SB` + 2 `CNTVCTSS_EL0`，36 B） |
| macOS 静态转译适配 | 已支持 4 KiB 与 16 KiB CodeDirectory 重算与独立校验、`--universal-slice` 通用二进制切片提取，以及 `--strip-cms-to-adhoc` 显式等长 ad-hoc 暂存（不改动固定的 `rewrite-zeta-userland.py`） |
| QEMU 差分执行 | 8,320 例与原指令状态完全一致，使用本项目 QEMU 的 `cortex-a55`、`cortex-a77` 模型 |
| 平板实机 EL0 静态规则验证 | **已验证**（TB371FC / SM8250 Android Linux 4.19）：原生重放（CPU 0、4、7 各 8,320 例）与全矩阵验证共 **34,515 次位级一致**（8,320 直接跳岛 + 3,185 共享跳板 × 3 簇）、24,960 次原指令实机 `SIGILL`、55×3 边界/保留指令实测 0 失败；真实共享缓存缓存级覆盖规划用到的全部 **133 种指令字**另在 3 簇各执行 **2,704 例（共 8,112 例）**，全部位级一致（初版 128 种 / 每簇 2,544 例记录同步保留） |
| 实时转译运行时（Tier 1 仿真 + Tier 2 懒自修补 JIT） | **已实现并经 QEMU + 物理 TB371FC 3 簇验证**（[`sosetta-rt`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-rt) 与 [`scripts/sosetta_runtime/`](../scripts/sosetta_runtime/)）：Tier 1 覆盖全部 14 类 macOS 缺失特性与 `FEAT_LSE2` 未对齐 `SIGBUS` 回退（每簇 2,413/2,413 位级一致，真机实测拦截 `FEAT_SSBS` 16/16 `SIGILL` 与 `FEAT_LSE2` 315/315 `SIGBUS`）；Tier 2 懒自修补 JIT 覆盖可下沉指令族（每簇 802 对冷/热执行：冷态 1 次陷阱自修补、热态 0 陷阱原生速度、共享 helper 复用与独占序列保护 100% 通过）；RIIR 与缓存级闭合合并后的纯 Rust 静态 `musl` `sosetta rt-bench` 在 TB371FC 三簇复测 **14/14 全部通过** |
| 保留指令台账与 XNU 内核补丁 | 真实 iPadOS `dyld` 保留由 1,346 降至 **1,343 处**（5 类），macOS `dyld` 预计由 1,321 降至 **1,318 处**；已准备面向 XNU 12377.121.6 `osfmk/arm64/sleh.c` 的 Tier 1 未定义指令与对齐异常补丁 [`patches/route-a-sosetta-undef-12377.patch`](../patches/route-a-sosetta-undef-12377.patch)（零模糊应用，EL1 纯整数 + PAN 安全 `copyin`/`copyout`） |
| standalone 可恢复批处理 | 已接入 `route_a_batch.py`；目标、保留策略、转换代码、独占逃逸检查和配置纳入恢复身份 |
| 共享缓存 | 2026-12-04 的完整离线运行覆盖 **4,654 映像、78 文件、362,125 个代码页**，全输入 hash 和全输出签名页独立验收通过；不可变输入的代码证明中，**3,631,841 条跨映像边、539,245 个直接 stub** 全部闭合。实际写入 **32,403,094 处 PAuth、10,044 处 stub、1,432 处跳岛**。使用明确选择的原有 FIPS 失败保留策略；仍有 **1,509,280 处 retained** 及 1 个未证明 PAC 形字。2026-12-09 在加入跨文件池借用后的主分支上以同一命令重取：跳岛 **1,699 处**，Tier 2 候选由 267 降为 **0**，retained **1,509,013 处**，完整目录再次独立验收通过（[记录](evidence/sosetta-complete-cache-lending-20261209.json)）。默认严格策略、FIPS 自检和真实用户空间运行资格分别记录 |
| Apple 用户空间或系统启动 | **未验证**（`os_boot_verified=false`） |

真实缓存的三份记录分别绑定各自执行版本：[初版全量审计](evidence/sosetta-real-cache-audit-20261203.json)绑定 CLI SHA-256 `e366f9cbe470ce348cccb352b7f31c3470a7c1838be60b0d7947db9b5b8ded7a`；[缓存级代码覆盖与闭合审计](evidence/sosetta-real-cache-coverage-20261203.json)绑定提交 `8ad3420`（CLI SHA-256 `48cf46d156f34c69b43db3a2901d1fa15dc500b7506d926399057aa98b7f2b34`）；[严格写入验收](evidence/sosetta-cache-snapshot-20261203.json)绑定实际代码提交 [`586224e9`](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/586224e9c2d23cafe33674acd6ff1c5681ece9ca)，证据文档收录于 [`b7c5ab6`](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/b7c5ab6d133fcaeb2fb55bd847ad416c3208536e)。各份记录不能互相替代，也不自动为合并版本取得新的真实输入写入资格。

新的[完整离线回执](evidence/sosetta-cache-fips-preservation-20261204.json)绑定 `d34fa44` 及 CLI SHA-256 `9d45d88d0000ed2a297f086911c60198b1a1688bf3f5bef0895354b47edda387`，重新处理全部映像和文件，没有把上述限定写入改名为完整缓存。它使用 `--complete-cache --apply-pauth --leave-unproven-pac --preserve-unsealed-fips`；两份原始变体继续保留消费者 HMAC 失败，主库正常重封。[策略](SOSETTA_FIPS_POLICY.md)和[独立验收器](evidence/sosetta-unsealed-fips-20261204-verify.py)给出原始来源、判断合同和具体资格边界。完整文件集合仍是离线产物，没有执行 Apple 用户空间。

`target_isa_audited` 现在由 Sosetta 置为 `true`，含义限定为：CFG 证明到达的每一条指令都已分类。它不表示程序能运行，`native_on_target` 才说明有没有保留指令。

## 为什么不是一个完整的翻译器

Rosetta 2 把 x86-64 整体翻译成 arm64，地址全变，所以需要间接跳转表和运行时。这里的源和目标都是 A64，真实输入里 99% 以上的指令骁龙 870 本来就能执行。因此 Sosetta 只处理目标 CPU 没有的那些指令，其余字节一个不动，代码地址不变。地址不变意味着返回地址、跳转表、展开信息都继续有效，静态改写只需要现有 CFG 证明给出的“这个字确实是指令”。

每一条目标 CPU 不认识的指令只有三种去向：

- **inline**：换成一条等长的原生指令。
- **island（跳岛）**：原位置换成 `B island`，在岛里执行等价的原生指令序列，再 `B` 回下一条。
- **retained（保留）**：一个字节不改，连同所属特性、所在函数和原因记入报告。它被执行时仍然是未定义指令异常。

没有第四种。Sosetta 不会把看不懂或处理不了的指令改成 NOP。

## 设计取舍

**保留等长阶段的检查合同。** 当前 standalone CLI 使用 Rust [`stage1.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/stage1.rs) 执行 plain-pointer PAuth 转换，再由 [`stage2.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/stage2.rs) 分类、下沉和核对写回范围；解析、CFG、proof 与签名拒绝门禁随 Python 退役一起移植。路线 A 其他工具使用的固定 `rewrite-zeta-userland.py` 仍保留，当前 Sosetta CLI 不再调用它。无第二阶段改写时输出保持第一阶段字节；历史 `launchd` 的 SHA-256 和 cdhash 对照见 [11 月 23 日记录](evidence/route-a-launchd-27.0.1-20261123.json)，当前 `dyld` 的 3 处 `SB` / `ECV` 跳岛则会改变输出。

**跳岛放在可执行段尾部已有的零填充里，并支持共享跳板。** 段按 16 KiB 对齐，最后一个节之后到段末是文件里实际存在的零字节。使用它不改任何 load command、地址、段大小和文件长度，只有代码页哈希变化，而等长改写本来就要重算哈希。真实 `launchd` 的头部填充只剩 48 字节，放不下一个 80 字节的节头，所以岛区不建新节；新增段需要移动 `__LINKEDIT` 并重排链式修正表，留到确实不够用时再做。对于重复出现的长指令体（如 `JavaScriptCore` 中的 561 处 `FJCVTZS`，仅含 31 种寄存器编码），启用 `--share-helpers` 时，同一指令字只放一份带 `RET` 的 33 字共享核心体，每个站点只占 4 字（16 字节）跳板 `str x30, [sp, #-160]! ; bl helper ; ldr x30, [sp], #160 ; b site+4`，仍严格避开 128 字节信号红区且仅对不读写 `x30`、不触碰 `[sp, #0..#15]` 的编码启用。可用空间见下表，放不下时该处指令转为保留，原因记为 `island_pool_exhausted`。

**原生与否用许可名单判定。** Rust 运行时使用编译进二进制的判定表；表的目标许可名单来自“只打开目标特性”的 LLVM 解码结果，其他编码按全特性结果归到缺失特性，仍无法识别的记为 `unknown`，按不原生处理。表的固定来源与验证边界见下文“Rust 与 Python 的等价性”。LLVM 对系统指令类一律打印成通用 `MSR`/`MRS`/`SYS`，不受特性约束，所以这一类由 [system.rs](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/system.rs) 逐编码列出 EL0 可用的形式，其余全部上报。

**目标档案必须三方一致。** [`sosetta-targets.json`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/configs/sosetta-targets.json) 里的特性列表要同时等于两样东西：平板上观察到的 `AT_HWCAP=0x119fff` 解码结果，以及 Arm 技术参考手册里 Cortex-A77、Cortex-A55 的 ID 寄存器字段取交集。取交集是因为线程会在大小核之间迁移。任何一方对不上，档案加载失败。Linux 4.19 没有为 SB、PACA、PACG 定义 HWCAP 位，这些特性的缺失来自手册字段，证据等级分别标注。

## 转译规则

规则只在目标缺少该特性、且替换序列需要的特性目标都具备时启用。

| 特性 | 指令 | 处置 |
| --- | --- | --- |
| FEAT_LRCPC2 | `LDAPUR*`、`STLUR*`，偏移为 0 且不需要符号扩展 | inline，换成 `LDAPR*` / `STLR*` |
| | 读取，目的寄存器不是 ZR | 岛 2–3 条：目的寄存器在读取前已无用，先用它装地址 |
| | 写入，或读取到 ZR | 岛 3 条：基址寄存器加偏移、访问、减回 |
| | 基址是 SP，或写入的正是基址寄存器 | 岛 6 条，借栈保存一个临时寄存器 |
| FEAT_FRINTTS | `FRINT32Z/X`、`FRINT64Z/X` | 标量 S、D 和向量 2S、4S、2D。保留负零、舍入模式和累计异常标志。 |
| FEAT_FCMA | `FCADD`、`FCMLA` | 支持向量和合法索引形式。用整数重排和符号翻转选择实部与虚部。乘加只舍入一次。 |
| FEAT_JSCVT | `FJCVTZS` | 岛 34–36 条，借栈 |
| FEAT_FlagM2 | `AXFLAG`、`XAFLAG` | 岛 10–13 条，只用条件分支和 `CCMP`，不占寄存器和栈 |
| FEAT_FlagM | `CFINV`、`RMIF`、`SETF8`、`SETF16` | 岛 7–11 条，借栈；`RMIF` 掩码为 0 时 inline 成 NOP |
| FEAT_SHA3 | `EOR3`、`BCAX`、`RAX1`、`XAR` | 能避开别名时 2–4 条不借栈，否则借栈保存一个向量寄存器 |
| FEAT_SB | `SB` | 岛 2 条：`DSB SY ; ISB`（Arm DDI 0487 投机屏障回退，消除 macOS/iPadOS `dyld` 无能力位保护的 `SB`） |
| FEAT_ECV | `MRS Xt, CNTVCTSS_EL0` | 岛 2 条：`ISB ; MRS Xt, CNTVCT_EL0`，自动在 `native_requires` 记录 `CNTKCTL_EL1.EL0VCTEN` |
| FEAT_CSSC | `CTZ Rd, Rn`（32/64 位） | 岛 2 条：`RBIT ; CLZ`；目的为 ZR 时 inline 成 NOP |
| FEAT_CSSC | `ABS Rd, Rn`（32/64 位，Rust AOT 和 Rust Tier 2） | `MOV`、`TBZ`、`NEG` 后回跳。零源或零目标单字处理。保留 NZCV，负数分支依赖数据，无等时性声明 |
| FEAT_CSSC | `CNT Rd, Rn`（32/64 位） | 通常用 12/13 条整数指令，另计进出跳岛的分支。保留 NZCV，在 128 字节红区下方保存临时寄存器。零源或零目标单字处理。 |

`scripts/sosetta_probe/run.py` 单列 `cssc_cnt`，覆盖两种位宽和全部寄存器组合，共 2,048 种编码。每个用例用 NOP 保留对照状态，再按位宽计算 `int.bit_count()` 作为目标寄存器的期望值。源模型缺少标量 CNT 时记录 `source_cnt_executed=false`。原指令须在目标上触发 SIGILL，改写后须与期望状态一致。

锁定版本也优化了跳板查找和已证明页面的预热。XNU 的预热开关和 VM 接入条件保持原样。[上游位图基准](https://github.com/cyjin-yl/sosetta/blob/f15eb335e81e7047bbc3b45e0e66f5df3627b71b/docs/SM8250_CNT.md) 记录了 Linux 用户态 QEMU 的首轮和热态结果，以及按历史数据推算的单条指令成本。物理平板和 macOS 应用仍需单独测量。

`scripts/sosetta_probe/run.py` 单列 `cssc_abs`，用有符号整数绝对值和位宽截断独立核对执行结果。若源模型对全部 ABS 均报告 SIGILL，记录 `source_abs_executed=false`，此时只有整数语义对照。测试仍要求各目标模型实际执行转译结果，且原指令均触发 SIGILL。历史计数和 C 运行时数据不包含这条 Rust 新规则。

`LDAPUR` 换成 `LDUR` 是不对的：普通读取没有 acquire 顺序保证，所以规则一律落到目标已有的 `LDAPR` / `STLR` 上。

`FJCVTZS` 的做法是先清空 FPSR 再执行一次饱和的 `FCVTZS`，这一次转换产生的异常标志与 `FJCVTZS` 的规定相同，同时用来区分“精确”“在范围内但不精确”“超出 int32”三种情况；最后 FPSR 写回为“旧值或上新值”。超出范围时从位模式直接取截断整数的低 32 位。

这两类新跳岛只在 EL0 执行浮点指令。离线翻译受跳岛空间、分支范围和独占区间约束。开启运行时修补时，XNU 可先用整数模拟器完成 `FRINTTS`，再为已确认的代码位置发布跳岛。默认 EL1 策略仍排除 `FEAT_FCMA`。未能静态翻译的复数指令需要单独处理，不能依赖内核模拟。

`scripts/sosetta_probe/run.py` 默认每种形式生成 160 项，新增 3,200 项取整和 9,920 项复数运算。每项都要求源模型完成原指令、两个目标模型的原指令触发 SIGILL、转译后寄存器和内存对照通过。历史数据保留原测试范围。QEMU 的 A76 用于兼容性验证，不能据此推断 A77 的物理时延。

其余 macOS / Apple Silicon 特性（`FEAT_SHA512`、`FEAT_DIT`、`FEAT_SSBS`、`FEAT_CSSC` 其余算子、`FEAT_LSE2` 未对齐访问）在静态侧保持原字并记入台账，由下述实时转译运行时负责语义执行；涉及硬件安全或专有协处理器的特性（`FEAT_MTE`、`FEAT_S1POE2`、`IMPLEMENTATION_DEFINED`、`APPLE_AMX`）继续显式保留，不伪造语义。

## 实时转译运行时（两级架构）

静态改写看不到运行时生成的 JIT 代码（如 macOS WebKit/JavaScriptCore、V8/Electron、动态 trampoline），也无法用短跳岛覆盖全部重型保留指令（如 `dyld` 中的 144 处 `SHA512`、无能力位保护的 `DIT`、`FEAT_LSE2` 未对齐原子访问）。外部 Sosetta 提供以下两级运行时，[`scripts/sosetta_runtime/`](../scripts/sosetta_runtime/) 保留消费侧探针。

1. **Tier 1：陷阱仿真器（[`sosetta_rt_emulate.h`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-rt/include/sosetta_rt_emulate.h)）**
   - 覆盖全部 14 类 macOS 缺失特性：`FEAT_LRCPC2`、`FEAT_JSCVT`（纯整数 IEEE-754）、`FEAT_FlagM`、`FEAT_FlagM2`、`FEAT_SHA3`、`FEAT_SHA512`、`FEAT_FRINTTS`（标量 S/D 与向量 2S/4S/2D 纯整数 IEEE-754）、`FEAT_FCMA`（FP16/FP32/FP64 向量与索引，EL0 硬件 FP 精确 FMA）、`FEAT_SB`、`FEAT_ECV`、`FEAT_DIT`（每线程虚拟位 24）、`FEAT_SSBS`（每线程虚拟位 12）、`FEAT_CSSC` 全算子（`ABS`/`CNT`/`CTZ`/`SMAX`/`SMIN`/`UMAX`/`UMIN` 寄存器与立即数），以及 `SIGBUS`/`FSC_ALIGNMENT_FAULT` 下的 `FEAT_LSE2` 未对齐 `LDAR*`/`STLR*`/`LDAPR*`/`CAS*` 回退。
   - 抽象出 `sosetta_rt_ops` 内存与锁回调，开启 `-DSOSETTA_RT_NO_HW_FP -DSOSETTA_RT_REQUIRE_MEM_OPS` 时完全不触碰硬件 FP/NEON 寄存器，已在 [`patches/route-a-sosetta-undef-12377.patch`](../patches/route-a-sosetta-undef-12377.patch) 中通过 PAN 安全的 `copyin`/`copyout` 接入 XNU 12377.121.6 `osfmk/arm64/sleh.c`（独立应用或叠在 `route-a-pacga-svc-12377.patch` 之后均零模糊通过）。
2. **Tier 2：懒自修补 JIT 跳岛翻译器（[`sosetta_rt_jit.h`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-rt/include/sosetta_rt_jit.h)）**
   - 对可写 JIT 代码区首次触发 `SIGILL` 的可下沉指令（`LRCPC2`、`JSCVT`、`FlagM`、`FlagM2`、`SHA3`、`SB`、`ECV`、`CSSC CTZ`，另有 Rust 版 `ABS`）实时生成原生代码（单字 inline、直接跳岛或 4 字共享 helper 跳板）。
   - **严格发布顺序**：先写出跳岛与共享 helper，执行 `DC CVAU; DSB ISH; IC IVAU; DSB ISH; ISB` 完成指令缓存同步，再原子写入原站点的 `B island` 并同步站点缓存，恢复在原 PC 继续执行——此后每次执行均为 **0 陷阱原生速度**。
   - **安全护栏**：扫描站点前后窗口的 `LDXR`/`STXR` 独占序列，命中时拒绝自修补并无感回退至 Tier 1；所有借栈跳岛与共享跳板均下移 `SP - 0xA0`，完整保留 128 字节 XNU 信号红区。

### 实时转译差分验证（QEMU + TB371FC 3 簇实机）

[`scripts/sosetta_runtime/verify_rt.py`](../scripts/sosetta_runtime/verify_rt.py) 将独立 20 KiB 无 libc 客体 [`rt_guest.c`](../scripts/sosetta_runtime/rt_guest.c) 同时在 QEMU（`cortex-a55`、`cortex-a76`）与物理 TB371FC 全部 3 个物理核心簇上与 QEMU `max` 逐位对照（完整记录见 [sosetta-realtime-20261201.json](evidence/sosetta-realtime-20261201.json)）：

| 目标 | Tier 1（14 类指令族） | Tier 2 懒自修补 JIT（冷→热） | 共享 Helper（4× `FJCVTZS`） | 独占序列保护 | `FEAT_ECV` 单调计数 |
| --- | ---: | ---: | --- | --- | --- |
| QEMU `cortex-a55` | 2,413 / 2,413 | 802 对（冷 1 陷 / 热 0 陷） | 1 体 / 196 B / 热 0 陷 | 拒绝修补并回退 Tier 1 | 通过 |
| QEMU `cortex-a76` | 2,413 / 2,413 | 802 对（冷 1 陷 / 热 0 陷） | 1 体 / 196 B / 热 0 陷 | 拒绝修补并回退 Tier 1 | 通过 |
| TB371FC Silver (`cpu0`) | 2,413 / 2,413（含 `SSBS` 16 `SIGILL`、`LSE2` 315 `SIGBUS`） | 802 对（冷 1 陷 / 热 0 陷） | 1 体 / 196 B / 热 0 陷 | 拒绝修补并回退 Tier 1 | 通过 |
| TB371FC Gold (`cpu4`) | 2,413 / 2,413（含 `SSBS` 16 `SIGILL`、`LSE2` 315 `SIGBUS`） | 802 对（冷 1 陷 / 热 0 陷） | 1 体 / 196 B / 热 0 陷 | 拒绝修补并回退 Tier 1 | 通过 |
| TB371FC Prime (`cpu7`) | 2,413 / 2,413（含 `SSBS` 16 `SIGILL`、`LSE2` 315 `SIGBUS`） | 802 对（冷 1 陷 / 热 0 陷） | 1 体 / 196 B / 热 0 陷 | 拒绝修补并回退 Tier 1 | 通过 |

以上覆盖 QEMU 与物理 SM8250 合计 **20,120 次位级一致执行（0 失败）**；此为 EL0 指令与自修补运行时的硬件级证明，不代表完整 XNU 内核编译或 macOS 启动（`os_boot_verified=false`、`xnu_kernel_boot_verified=false`）。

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

公开摘要及输入、输出、工具、源码身份见 [sosetta-native-replay-20261201.json](evidence/sosetta-native-replay-20261201.json)。

### 平板实机全矩阵、CPUID 与共享跳板验证（TB371FC / 骁龙 870）

[sosetta_probe/hardware.py](../scripts/sosetta_probe/hardware.py) 在同一原厂 Android Linux `4.19.157-perf+` 下通过 ADB 无 root 运行未改动的 `guest.c` 与新增的 `silicon_id.c`，按 `taskset` 绑定全部 3 个物理核心簇（Silver `cpu0` `MIDR 0x51df805e` 1.80 GHz、Gold `cpu4` `MIDR 0x411fd0d0` 2.42 GHz、Prime `cpu7` `MIDR 0x411fd0d0` 3.19 GHz）。完整记录见 [sosetta-hardware-20261201.json](evidence/sosetta-hardware-20261201.json)。

- **8 核 CPUID 核对**：`AT_HWCAP=0x119fff`、`AT_HWCAP2=0`、`AT_PAGESZ=4096`，EL0 可见的 `ID_AA64ISAR0_EL1=0x0000100010211120`、`ID_AA64ISAR1_EL1=0x0000000000100001`、`ID_AA64PFR0_EL1=0x0000000000110011`、`ID_AA64PFR1_EL1=0x0000000000000010`、`ID_AA64MMFR2_EL1=0` 与档案中全部 58 个核心字段一致，并与本项目 `qemu-tb371fc` 的 `cortex-a77` 模型一致（Linux 4.19 `HWCAP_CPUID` 对系统级 ID 字段返回净化值，各簇物理译码由下方实测独立确认）。
- **55 条边界与保留指令实测（× 3 簇 = 165 次，0 失败）**：真实 `dyld` 全部 7 类保留指令（`FEAT_DIT`、`FEAT_ECV`、`FEAT_MTE`、`FEAT_S1POE2`、`FEAT_SB`、`FEAT_SHA512`、Apple `IMPLEMENTATION_DEFINED`）及 `FEAT_SSBS`、`FEAT_FRINTTS`、`FEAT_FCMA`、`APPLE_AMX`、非 HINT PAuth 在全部 3 簇均触发真实硬件 `SIGILL`；PAuth/BTI HINT 空间指令按 NOP 执行；未对齐的 `LDAR`、`STLR`、`LDAPR`（64/32/16 位）与 `CAS` 在全部 3 簇均触发 `SIGBUS`（`BUS_ADRALN`），实证 `FEAT_LSE2` 缺失。
- **全量直接跳岛 + 共享跳板实机差分**：全部 8,320 例直接跳岛/等长用例 + 3,185 例共享跳板用例在全部 3 簇共完成 **34,515 次实机执行**，与通过自检的 QEMU `max` 参照模型 100% 位级一致；24,960 次原指令实机执行全部在 `CODE_VA` 处触发硬件 `SIGILL`。

以上覆盖物理骁龙 870 上的 EL0 指令级验证，尚未执行转译后的 Apple 程序，也不证明并发内存顺序、XNU 异常路径或系统启动。

### 历史真实共享缓存审计（2026-12-01，legacy proof）

使用当时的 Python `sosetta.py cache-audit --share-helpers` 对官方 iPadOS 27.0.1 `dyld_shared_cache_arm64e` 拆分共享缓存（78 个子缓存、4,654 个映像，子缓存可执行映射尾部零填充总计 785,152 B）中全部命中的 8 个真实框架执行 CFG 证明、分类与子缓存岛区规划，记录见 [sosetta-shared-cache-20261201.json](evidence/sosetta-shared-cache-20261201.json)。以下数字保留为旧证明路径（legacy proof）的历史结果，未用本轮严格证明与 selected-domain 独占门禁重新取得；这里的跳岛数是审计规划数，不能作为当前完整目录发布、整份缓存全原生或启动成功的证据。

| 框架 | 子缓存 | 已证明指令 | 真实跳岛 | 岛区占用（未共享） | 子缓存可用 | 保留指令 |
| --- | --- | ---: | --- | ---: | ---: | --- |
| `JavaScriptCore` | `.07` | 4,730,941 | 561 `FJCVTZS`（26 共享体） | 13,028 B（78,540 B） | 15,984 B | MTE 5,337、IMPL 4 |
| `WebCore` | `.09` | 8,866,163 | 124 `FJCVTZS`（4 共享体） | 2,636 B（17,360 B） | 4,960 B | **0（完全原生）** |
| `libcorecrypto.dylib` | `.21` | 142,849 | 128 `SHA3` | 2,696 B（2,696 B） | 7,136 B | SHA512 144、DIT 62、SB 1 |
| `libcorecrypto_noasm.dylib` + `_trace.dylib` | `.73` | 281,258 | 256 `SHA3` | 5,392 B（5,392 B） | 5,392 B | 各 SHA512 144、DIT 62、SB 1 |
| `libMobileGestalt.dylib` | `.11` | 109,886 | 64 `SHA3` | 1,348 B（1,348 B） | 2,960 B | SHA512 144、DIT 3、SB 1 |
| `MobileAssetDaemon` | `.42` | 622,545 | 64 `SHA3` | 1,348 B（1,348 B） | 8,192 B | **0（完全原生）** |
| `libwebrtc.dylib` | `.69` | 1,341,484 | 35 `EOR3` | 420 B（420 B） | 5,216 B | SHA512 144 |

当时规划的全部 **1,232 处跳岛** 均落入所在子缓存既有零填充（总占用 26,868 B，较未共享 107,104 B 压缩 4.0×，0 溢出、0 独占序列冲突、最大分支跨度 126.5 MiB < 128 MiB），`libsystem_m` 与 `AudioCodecs` 的原始位型命中经当时的 CFG 证明均为字面量池数据（0 条代码指令）。这 8 个框架用到 120 种不同的指令字（31 种 `FJCVTZS`、89 种 `SHA3`）；逐字列出并在平板 3 个核心簇上执行的记录是 2026-12-03 的那一份，见下面“全缓存全部 133 种真实编码与 RIIR 后 `rt-bench` 的平板实机执行”。指令序列语义验证不替代当前写入器的缓存级准入证明。

#### 上游 Rust 复算与全量只读审计（2026-12-03，独立执行版本）

上游审计环境此前只有 `launchd` 和 `dyld`。2026-12-02 用同一个固定版本的分段提取工具，从官方 IPSW 的 SystemOS cryptex 取得完整的 arm64e 共享缓存：78 个文件、5,945,524,224 字节（命令与来源见[提取文档](ROUTE_A_EXTRACTION.md)，文件不入库）。完整记录见 [sosetta-real-cache-audit-20261203.json](evidence/sosetta-real-cache-audit-20261203.json)。本节的“参照模式”“默认模式”及全部计数专指该记录绑定的审计二进制，不是后文 `586224e9` 写入器的运行结果，也未在合并后的代码上重取。

**与 Python 证据一致。** 对上表 8 个映像用 Rust `sosetta cache-audit --legacy-v1 --pacga-policy qarma5-svc-v1 --share-helpers` 重做，17 秒完成：16,095,126 条已证明指令、分类计数和等长改写数全部相同，`JavaScriptCore`、`WebCore`、`MobileAssetDaemon`、`libwebrtc.dylib` 四个映像的记录逐字段相同。另外四个映像的差异都来自 12 月 1 日之后才加入的 `sb` 规则：各多 1 处 12 B 的 `SB` 跳岛，`.73` 的池因此少放 1 处 `BCAX`。用一份让 `sb` 规则不生效的临时构建（与提交的源码只差这一处开关，未提交）重跑，整份报告除 `decoder` 字段外与 Python 证据完全相同。

**全量审计结果。** 整份缓存 4,654 个映像（4,519 个有代码），单线程，参照模式 409 秒，默认模式 704 秒（后者在容器重启后的冷页缓存下运行，两个时间不可比）。下表的编辑、跳岛与无保留映像数均为规划结果，没有写出对应产物：

| | 参照模式（`--legacy-v1`） | 默认模式 |
| --- | ---: | ---: |
| 已证明指令 | 873,674,332 | 相同 |
| 未证明的字 | 35,468,945 | 相同 |
| PAuth 等长改写规划 | 31,797,694 | 相同 |
| 目标原生 / 非原生 / 特权 | 872,171,512 / 1,502,819 / 1 | 相同 |
| 跳岛规划 | 1,242 | 1,248 |
| 岛区占用 / 可用 | 26,972 B / 785,152 B | 27,060 B / 29,650,672 B |
| 因独占保留而不放跳岛 | 5 | 0 |
| 因池满而不放跳岛 | 1 | 0 |
| 保留指令 | 1,501,578 | 1,501,572 |
| 按规划后已证明代码无保留的映像 | 4,606 | 4,606 |

保留的 1,501,572 处里，Apple AMX 775,590、SVE/SME 639,997、未归类 40,067（均为 SVE 谓词与计数指令，如 `whilelt`、`ptrue`、`addvl`）、FCMA 25,273、SME 8,764、MTE 5,789、BF16 1,599、SHA512 864，其余各类合计 3,629。按运行时分层：`architectural_unlowerable` 1,499,887、`tier1_emulate_only` 1,685、其余两层为 0。AMX 与 SVE/SME 集中在 `libBLAS`、`libLAPACK`、`libBNNS` 和几个视觉框架里；这些代码是否会在目标上执行取决于能力位的分支，审计不回答。

**独占保留的缓存级结论。** 整份缓存只有 6 个映像含 store-exclusive，共 28 条（`dyld` 1、`libsystem_platform.dylib` 3、`WebKit` 15、`libsystem_kernel.dylib` 3、`MIL` 4、`TuriCore` 2），全部闭合。9 个映像有保留逃逸（`dyld`、`WebKit`、`libdispatch.dylib`、`libsystem_kernel.dylib`、`libBNNS.dylib`、`libSparse.dylib`、`libSparseBLAS.dylib`、`MIL`、`TuriCore`），没有任何映像存在不闭合的 store-exclusive，所以 `exclusive_domain.islands_admitted` 为真。参照规则下被逃逸拦住的 5 处跳岛（`dyld` 3 处、`libsystem_kernel.dylib` 2 处；这两个映像各只有一处逃逸，即 libsyscall `__getpid` 的提前返回）在默认模式下可以放。其余有逃逸的映像本来就没有需要跳岛的站点。

逃逸有两个来源。一是 `__getpid` 提前返回时不清保留。二是只有 load-exclusive 而没有 store-exclusive 的等待循环：`libdispatch`、`libBNNS`、`libSparse` 等用 `LDXR`/`LDXP` 给监视器上标记，再执行 `WFE`，别的核写这个地址时被唤醒；循环转若干次后带着标记去调用内核等待。这类保留没有消费者。`WFE` 本身随时可能返回，跳岛改变不了它的正确性；而且循环内的站点本来就在活跃集合里，不会放跳岛。

**池。** 真实缓存的 78 个文件各有一个可执行映射：34 个放映像的 `__TEXT`，34 个是 stub 子缓存（整个映射都是缓存自己的 stub 代码，合计 9,650,176 字节），其余 10 个是主文件（头、映像表和路径，770,048 字节）和只有一页头的文件。映像的 `__TEXT` 段在最后一节结束处就结束，段内几乎没有尾部填充（全缓存合计 5,496 字节）；段内节与节之间的间隙合计 1,357,277 字节，全是零。映像与映像之间以及最后一个映像之后、不属于任何段和节的间隙共 4,647 处、29,252,211 字节，也全是零（`.73` 里 `libobjcMsgSend33.dylib` 之前有一段 12 MB 的对齐填充）。放映像的文件里，第一个映像之前只有 16 KiB 的头页。默认模式因此新增一类池：两侧都以映像自有范围为界、且全部为零的间隙；第一个映像之前的范围和含非零字节的间隙一律不取。参照的映射尾部池仍排第一，并且裁到最后一个映像自有字节之后（参照规则从最后一个非零字节之后算起，可能落进最后一节内部）。可用池由 785,152 B 增至 29,650,672 B，共 4,632 个跨度；此前 `.73` 放不下的那处 `BCAX` 有了位置，不再有因池满而保留的站点。

**等长阶段的缺口。** 未证明的字里有 605,401 个编码形似非 hint 的 PAC 指令。它们要么是数据，要么是证明没有到达的代码；路线 A 的整包改写规则要求这个数为零，所以真实缓存目前还不能按该规则整包改写。另外，固定版本的 `prove-zeta-dyld-cache.py` 在这份缓存上直接拒绝：它为声明入口设了 4,000,000 条的预算，真实缓存超出（`Mach-O declared executable entries exceed cache address budget`）。也就是说，真实缓存上没有可用的 Python 整包参照，目前只有上面 8 个映像的 Python 证据可供对照。

本节默认模式的数字是当天早些时候单映像外部范围下的结果；这 605,401 个字的来历与缓存级覆盖后的数字见下一节。本节记录只有主机审计与规划，没有写出任何映像或执行 guest：它使用多跨度池并按审计侧闭合消费者判据放行上述 5 处，而后文的严格写入验收仅选择 4,652 个映像、使用 tail-only 池并保留每映像逃逸阻断，因此规划数不能当成 985 处实际跳岛的应有写入数量，审计通过也没有核准原始 FIPS seal 或完整目录发布。

#### 缓存级代码覆盖与跨映像闭合（2026-12-03）

上一节留下 605,401 个形似 PAC 指令的未证明字。在 `WebCore` 等几个映像上按编码形式统计，它们大多是 `RETAB`、`BLRAA`、`AUTDA`、`PACDA` 这类很难凑巧出现在数据里的指令，也就是证明没有到达的真代码。完整记录见 [sosetta-real-cache-coverage-20261203.json](evidence/sosetta-real-cache-coverage-20261203.json)。

**原因。** 真实缓存里映像之间的调用不是直接 `BL` 到对方，就是经过 34 个 stub 子缓存。此前审计只把映像自己的指令节告诉证明。证明对低于 unwind 级的根（没有 unwind 覆盖的函数起点、指针目标、stub、终止指令后的间隙）要先做一次严格的试探遍历，路径上任何一步离开已知代码就整条拒绝；于是凡是调用了别的映像的这类根全被拒绝。`WebCore` 有 39% 的代码字未证明，`libicucore` 82%，`libfire9` 94%。12 月 1 日的 Python 单映像审计用的是同一条规则，所以 8 个框架的对照里看不出这个缺口。

**改法。** 默认模式把整份缓存所有映像的指令节和 stub 岛区一起作为“别的证明拥有的代码”交给证明，与固定版本的 Python 整包证明器的 `Coverage` 相同。路径走到那里就在那里结束，并记下地址（`Proof::reached`）。参照模式（`--legacy-v1`）不变：用同一个二进制重跑，全量报告的摘要与上一节记录的相同。

**闭合核对。** 接受一条走出映像的边，只说明目标落在别人的指令节里；那里是不是一条指令的开头，要由对方的证明来说。所有映像证明完之后，审计逐条核对：目标必须是所属映像自己证明到的指令，或是一个形态已知的 stub 岛入口；直接跳转的 stub 再跟到它的目标，同样核对。结果在报告根部的 `code_closure`：

| | 数量 |
| --- | ---: |
| 走出映像的边（映像 × 目标） | 3,631,841 |
| 不同的目标地址 | 2,209,665 |
| 目标是对方已证明的指令 | 2,189,524 |
| 目标是 stub 岛入口 | 1,442,317 |
| 开放的边 | 0 |
| 直接跳转的 stub，目标是已证明的指令 | 539,245 |
| 直接跳转的 stub，目标不是已证明的指令 | 0 |

真实缓存完全闭合。只要有一条边不闭合，`closed` 就是 `false`，并点名前 16 条；合成用例 `driver-chain` 就是这种情况（唯一的根跳进另一个映像里没有任何根的地址：参照模式拒绝这个根，默认模式接受它，同时报告它依赖的地址没有人证明）。Python 整包证明器此时会把这些目标当作 `call` 级的根重新证明，直到不动点。真实缓存上没有一条开放的边，所以这一步没有实现；将来遇到不闭合的缓存，报告会直接指出来。

**stub 岛区。** 34 个岛区共 9,650,176 字节，除去每个文件开头一页的头，是 568,320 个 16 字节的入口，只有五种形态：`adrp x16; add x16; br x16; brk #1` 487,364 个；`adr x16; mov x17, #imm; add/sub x16, x16, x17, lsl #21; br x16`（`adrp` 够不着的目标，加 3,862 个、减 48,019 个）；`adrp x17; add x17; ldr x16, [x17]; braa x16, x17` 10,044 个；全零 19,031 个。只有带 `braa` 的那一种需要写入端改写。

**结果。** 默认模式，单线程 460 秒：

| | 此前 | 现在 |
| --- | ---: | ---: |
| 已证明指令 | 873,674,332 | 906,503,130 |
| 未证明的字 | 35,468,945 | 2,640,147 |
| 未证明的 PAC 形字 | 605,401 | 1 |
| PAuth 等长改写 | 31,797,694 | 32,403,094 |
| 跳岛 | 1,248 | 1,704 |
| 岛区占用 | 27,060 B | 35,256 B |
| 保留指令 | 1,501,572 | 1,509,008 |
| 改写后完全原生的映像 | 4,606 | 4,605 |

已证明的指令按根的等级：unwind 848,684,754、指针 35,749,026、landing pad 13,512,900、stub 4,981,125、间隙 1,908,140、无 unwind 的起点 1,667,185。增加最多的是 `WebCore`（5,620,385）、`JavaScriptCore`（4,692,036）、`CoreRE`（3,698,654）、`WebKit`（1,632,569）。

新证明到的代码带来 456 处新的 `FJCVTZS` 跳岛（685 → 1,141），其余规则的站点数不变；不同的指令字由 128 种增至 133 种，新增的 5 种都是 `FJCVTZS`（`0x1e7e0011`、`0x1e7e001b`、`0x1e7e004a`、`0x1e7e0057`、`0x1e7e0068`）。这全部 133 种指令字现已在物理 TB371FC 三个核心簇上完成实机执行，见下一节。保留指令增加的部分是 MTE 5,789 → 12,999、S1POE2 573 → 681、实现自定义 713 → 831。`libANGLE-shared.dylib` 因新证明到 8 处 MTE（`irg`、`ldg`、`st2g`、`stg`） 而不再是完全原生的映像。

**剩下的 1 个 PAC 形字是数据。** 它在 `libsystem_m.dylib` 的 `0x2c28fe578`，字是 `0xf8e397b6`，编码上像一条 `LDRAB`。读缓存文件可见，它是两个函数之间一张多项式系数表里 double `0x3efa0005f8e397b6`（约 1/8!）的低半部分，后面两个 double 约为 1/6! 和 1/4!；附近 1 MiB 内只有一条 `adr x0` 指向这张表。这个判断是人工读出来的，审计本身只计数、不给它定性（地址记在映像记录的 `unproven_records` 里）。

**仍未证明的 2,640,147 个字**没有再归类。被拒绝的根有 87,039 个间隙、431 个起点和 218 个指针目标；unwind 级的遍历有 276 次走到无法解码的字。最多的是 `GeoServices`（432,266）、`libLLVM.dylib`（217,532）、`libGPUCompilerImplLazy.dylib`（99,156）、`JavaScriptCore`（75,743）。除上面那一个之外，其中没有 PAC 形的字，所以它们不妨碍等长阶段；里面如果还有代码，其中目标不支持的指令不会被审计看到。

这些仍是主机上的审计与规划：没有写出任何映像，没有执行任何 guest。

#### 全缓存全部 133 种真实编码与 RIIR 后 `rt-bench` 的平板实机执行（2026-12-03）

此前的实机差分用的是每个规则族里随机生成的编码。审计报告新增逐字清单（每个映像的 `lowered.unique_words` 和根部的 `lowered_unique_words`）：初版全缓存审计规划了 1,248 处跳岛、128 种指令字（[128 字计划](evidence/sosetta-real-words-plan-20261203.json)、[128 字结果](evidence/sosetta-real-words-tb371fc-20261203.json)，3 簇各 2,544 / 2,544 通过）；按上一节缓存级代码覆盖重新证明后增至 **1,704 处跳岛、133 种不同的指令字**：**36 种 `FJCVTZS`**（补齐新增的 5 种编码 `0x1e7e0011`、`0x1e7e001b`、`0x1e7e004a`、`0x1e7e0057`、`0x1e7e0068`）、**89 种 `SHA3`**（`EOR3` 35、`BCAX` 25、`XAR` 24、`RAX1` 5）、**7 种 `MRS Xt, CNTVCTSS_EL0`**、**1 种 `SB`**。

[`real_words.py`](../scripts/sosetta_probe/real_words.py) 使用合并后的纯 Rust `sosetta` CLI 把这全部 **133 种指令字**逐一拿到物理 `TB371FC` 上执行，每种覆盖规划器会用的全部形式（自己的跳岛；36 种 `FJCVTZS` 另有共享跳板），共 **169 行**，每行 16 组随机寄存器状态，单簇 **2,704 例**（3 簇合计 **8,112 例**）。原指令参照结果来自 QEMU `max,sve=off,sme=off`（两项参照模型自检通过）。用合并 PR #72（严格池归属与 DICE）与 PR #75（缓存级覆盖闭合）后的同一版本二进制重跑整份 4,654 映像真实缓存只读审计（报告 SHA-256 `73351667bf127e232448f40cd82a370244f859cc43badc1470d4229f8920dd31`）：已证明指令 **906,503,130**、未证明字 **2,640,147**、未证明 PAC 形字 **1**、跨映像边 **3,631,841 条全部闭合** 均与 PR #75 完全一致；收紧后的可用池为 **785,792 B**，上述 1,704 处可下沉站点精确分为静态落池 **1,444 处**（30,580 B、33 个共享 helper、130 种字）与池满转入 `tier2_jit_eligible` **260 处**（`.07` 259 处 `FJCVTZS` + `.73` 1 处 `BCAX`；`1,444 + 260 = 1,704`），本节 133 种指令字完整覆盖静态落池的 130 种与转入 Tier 2 JIT 的额外 3 种 `FJCVTZS`（`0x1e7e0019`、`0x1e7e004a`、`0x1e7e0068`）。[133 字计划](evidence/sosetta-real-words-133-plan-20261203.json)和[133 字实机结果](evidence/sosetta-real-words-133-tb371fc-20261203.json)均在仓库中：

| 核心簇 | MIDR | 转译序列与参照一致 | 原指令 `SIGILL` | 计数器顺序违例 |
| --- | --- | ---: | ---: | ---: |
| Silver `cpu0` | `0x51df805e` | 2,704 / 2,704 | 2,704 / 2,704 | 0 / 224 |
| Gold `cpu4` | `0x411fd0d0` | 2,704 / 2,704 | 2,704 / 2,704 | 0 / 224 |
| Prime `cpu7` | `0x411fd0d0` | 2,704 / 2,704 | 2,704 / 2,704 | 0 / 224 |

同轮还修复了 [`cache_output.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-cli/src/cache_output.rs) 在 `aarch64-unknown-linux-musl` 下直接声明 glibc `renameat2` 包装符号导致的链接错误（改为直接调用 Linux `SYS_renameat2` 系统调用号 `316` / `276`，并纳入 CI 构建门禁），将 RIIR 与 PR #75 合并后的最新静态 `musl` `sosetta`（`--features hw-fp`，SHA-256 `c31da22bb74c1cb0b5ed761ec058bdf1ea8e0cca31835e30d4f69ca5f7eb67cd`）传至物理 `TB371FC` 执行三簇 `sosetta rt-bench`（[实机回执](evidence/sosetta-rust-tb371fc-20261203.json)）：Silver `cpu0`、Gold `cpu4`、Prime `cpu7` 均 **14 / 14 项检查全部通过（0 失败）**，Tier 2 热态 0 陷相对 Tier 1 `SIGILL` 陷阱仿真最高达 **1,740.5×** 加速（Silver `LDAPUR_inline` `3.45 ns`、Prime `3.55 ns`）。

三点说明：

- **比较在设备上做。** 用例流完全由计划决定（种子、每行的代码），所以只把计划、4 KiB 的 guest 和三个脚本送到平板；平板重新生成用例流，核对它们的 SHA-256 与计划一致，再把每个结果里参与比较的字段做 SHA-256，与计划里参照结果的摘要比对。结果文件留在设备上，记录里只有它们的摘要。因此这份记录是设备上这段脚本的观察，不是远程证明。
- **计数器读取不能比值。** `CNTVCTSS_EL0` 的用例先用普通的 `CNTVCT_EL0` 读一次到暂存寄存器，检查的是顺序：暂存读取不晚于转译后的读取（转译序列以 `ISB` 开头），转译后的读取不晚于下一例的暂存读取（两例之间隔着一次异常返回）。最后一例只有下界。这两个寄存器不参与摘要，其余状态照常比较。
- **范围。** 单条指令、完整寄存器状态、Android 用户态。不涉及并发与内存顺序，不是 Darwin 或 XNU 上的执行（`os_boot_verified=false`、`apple_userspace_verified=false`）。

### 真实输入

四个文件都来自官方恢复镜像，按[既有方法](ROUTE_A_EXTRACTION.md)分段读取；iPadOS 两个文件的 SHA-256 与原提取记录相同。macOS 的通用二进制只取 arm64e 切片。

| 输入 | 已证明指令 | PAuth 等长改写 | 保留 | 岛区可用 | 方式 |
| --- | ---: | ---: | ---: | ---: | --- |
| iPadOS 27.0.1 `launchd` | 95,991 | 2,409 | 0 | 3,824 B | 转译并复核 |
| iPadOS 27.0.1 `dyld` | 162,106 | 5,385 | 1,346 | 2,224 B | 转译并复核 |
| macOS 27.3 `launchd` | 96,485 | 2,372 | 0 | 12,224 B | 仅审计 |
| macOS 27.3 `dyld` | 169,832 | 5,653 | 1,321 | 15,264 B | 仅审计 |

macOS 的两个文件在 [sosetta-real-inputs-20261201.json](evidence/sosetta-real-inputs-20261201.json) 首轮记录时只做审计；现已支持 16 KiB CodeDirectory 重算、`--universal-slice` 通用二进制切片提取与 `--strip-cms-to-adhoc` 显式等长 ad-hoc 暂存。新增 `FEAT_SB` 与 `FEAT_ECV` 静态规则后，真实 iPadOS 27.0.1 `dyld` 复审直接下沉 3 处真实跳岛（1 处 `SB` + 2 处 `CNTVCTSS_EL0`，仅占 36 B / 2,224 B 零填充），保留指令由 1,346 降至 1,343 处（剩余 5 类：`IMPLEMENTATION_DEFINED` 630、`FEAT_S1POE2` 540、`FEAT_SHA512` 144、`FEAT_MTE` 26、`FEAT_DIT` 3）。

首轮记录时 iPadOS `dyld` 的 1,346 处保留指令（其中 `FEAT_ECV` 2 处与 `FEAT_SB` 1 处现已静态下沉，其余 `SHA512` 与 `DIT` 可由实时转译运行时处理）：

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

首轮报告尚未加入 `SB` / `ECV` 静态规则，因此这四份首轮结果均未发射跳岛，完整摘要见 [sosetta-real-inputs-20261201.json](evidence/sosetta-real-inputs-20261201.json)。后续两份真实 `dyld` 各 3 处跳岛的结果与证明条件见下文“闭合消费者独占判据”，不能沿用首轮的“没有跳岛”结论。

## 使用

转译器是 Rust 命令行 `sosetta`（[`cyjin-yl/sosetta` `crates/sosetta-cli`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-cli)），判定表已编译在内，运行时不需要 `llvm-mc` 或 Python。先构建：

```sh
cd "$SOSETTA_ROOT" && cargo build --release -p sosetta-cli && cd ..
S=${SOSETTA_BIN:-$SOSETTA_ROOT/target/release/sosetta}

$S targets

$S audit --target sm8250-kryo585 \
  --input /work/input/dyld --report /work/results/dyld-sosetta-audit.json

$S translate --target sm8250-kryo585 --plain-pointer-abi \
  --input /work/input/dyld \
  --output /work/results/dyld.arm64 --report /work/results/dyld-sosetta.json

$S verify --target sm8250-kryo585 --plain-pointer-abi \
  --original /work/input/dyld \
  --translated /work/results/dyld.arm64 --report /work/results/dyld-sosetta.json
# macOS 通用 + CMS 签名 16 KiB 二进制静态转译（显式暂存为等长 ad-hoc）：
$S translate --target sm8250-kryo585 --plain-pointer-abi \
  --universal-slice --strip-cms-to-adhoc --share-helpers \
  --input /work/input/macos-dyld \
  --output /work/results/macos-dyld.arm64 --report /work/results/macos-dyld-sosetta.json

# 快照目录应位于有足够空间的磁盘文件系统；tmpfs 会占用 RAM。
mkdir -p /work/sosetta-snapshots /work/results
export SOSETTA_SNAPSHOT_DIR=/work/sosetta-snapshots

$S cache-audit --target sm8250-kryo585 --share-helpers \
  --cache /work/input/dyld_shared_cache_arm64e --image /System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore \
  --report /work/results/jsc-cache-audit.json

# 全部映像转换、重签、补齐未改动文件并发布完整目录。
# cache-complete-new 必须不存在；完整模式禁止 --image 过滤。
$S cache-translate --cache /work/input/dyld_shared_cache_arm64e \
  --apply-pauth --share-helpers --complete-cache \
  --output-dir /work/results/cache-complete-new \
  --report /work/results/cache-complete-new-report.json

# 单个字的全指令集判定与下沉（每行一个字，输出每行一个 JSON）：
printf '0xce608020\n' | $S classify --target sm8250-kryo585
printf '0x1e7e00a3\n' | $S lower --target sm8250-kryo585
```

`audit` 不写出程序，可直接读通用二进制并自动取 arm64e 切片；加 `--strict` 时有保留指令返回 2。`translate` 与 `verify` 支持 4 KiB 与 16 KiB CodeDirectory，传入 `--universal-slice` 可处理 macOS 通用二进制，传入 `--strip-cms-to-adhoc` 可将 CMS 签名映像显式暂存为等长 ad-hoc 映像（清零旧 CMS 载荷并置 `CS_ADHOC`，不宣称 Apple/CMS 信任）；`--retained reject` 在存在保留指令时拒绝产出，`--share-helpers` 对重复出现的长跳岛启用 4 字共享跳板。产物状态仍是 `staged_userland_binary`。

### 共享缓存输入、写入与完整目录发布（2026-12-03）

`cache-audit` 与 `cache-translate` 现在共用 [`dyld_cache.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/dyld_cache.rs) 的严格 `Cache` / `Image` 解析及 [`cache_audit.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/cache_audit.rs) 的 `build_image_proof`。写入器不再另行解析一套较宽松的映像表或证明根；映射、映像身份、load command、代码范围、函数起点及跨子缓存读取的拒绝条件由同一入口执行。不存在的 `--image` 也会拒绝，不能变成部分成功。

`LC_DATA_IN_CODE`（DICE）在解码与证明前生效。表的位置按 `__LINKEDIT.vmaddr + command.dataoff - __LINKEDIT.fileoff` 求出；表内 `entry.offset` 则相对于该映像的 Mach-O header，不能当成整个缓存文件偏移，也不能减去 `__TEXT.fileoff`。非空条目必须完整落在该映像的一个文件支持的指令节内，类型、元素宽度、表范围及重叠检查均失败即拒绝；空 command 仍可接受。任一声明数据字节都会排除其所在的整个 A64 字，声明函数／landing-pad／stub root 与数据冲突时拒绝输入。排除后继续保留原始 section ends，避免把数据洞误当成不返回调用后的节尾。原址 PAuth、inline 和 site branch 编辑只遍历共享 proof 已证明的字；跳岛、HMAC 和签名字段的写入另受各自范围检查。

在 Unix 主机上，两条命令均从 [`input.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/input.rs) 取得不可变输入快照：每个源文件通过一次打开的 FD 读取，先尝试文件系统 reflink，失败时用至多 64 KiB 缓冲复制到独立私有文件；复制前后核对源 FD 的身份、长度、mtime 与 ctime，观察到变化即拒绝。私有文件在复制前已取消目录链接，关闭全部可写 FD 后才建立只读映射，返回的字节不再依赖源 inode，后续源文件覆盖或截短不会改变它。`SOSETTA_SNAPSHOT_DIR` 指定快照目录，未设置时使用系统临时目录。要降低内存压力，目录必须放在磁盘文件系统上；tmpfs 仍占 RAM，这里没有把 memfd 当成磁盘替代。跨文件快照是逐个取得的，不声明整套输入在同一时刻原子冻结。

[`cache.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/cache.rs) 从快照借用原字节，逐子缓存分配一个可写 `Vec`，每次只保留一个映像的完整 proof；不会再为整份缓存持有一套输入 `Vec` 和一套输出 `Vec`。磁盘快照、当前子缓存输出、证明结构、统计及内核页缓存仍会消耗空间或内存，不能将这个结构视为恒定 RSS 保证。修改前校验原代码页签名，修改后重算并独立校验 CodeDirectory 代码页。

默认严格策略下，映像声明 `__fips_hmacs` 时还必须满足 FIPS 消费者合同：唯一的 32 字节 seal 与唯一 `__text` 需位于可处理的同一指令子缓存，范围完整且不相交；`mach_header + __text.section.offset` 必须等于 `__text.addr`，确保消费者与写入器读取同一段文本。原 seal 必须已经匹配原文本的零 32 字节密钥 HMAC-SHA256，之后才允许改写、重封 seal 和重签页面。原 HMAC 即使匹配，消费者 offset 错误也必须拒绝；不会通过修正原 offset 或忽略不匹配的 seal 取得 FIPS 通过结果。

2026-12-04 新增的显式 `--preserve-unsealed-fips` 只接纳两份精确身份的已知 CoreCrypto 变体，并校验 install name、唯一节、同文件消费者范围和全部映像所有权。它保留原 seal、整个 Mach-O header/load commands 及实际消费者失败；代码转换后再次计算消费者 HMAC，意外由失败变为通过也会拒绝。主 `libcorecrypto.dylib` 仍必须通过原严格合同并正确重封。该策略不修改自检、不给变体授予 FIPS 资格；源码依据和真实输入/输出比较见 [FIPS 策略](SOSETTA_FIPS_POLICY.md)。

写入前先检查全部**选中映像**的独占状态：域内同时出现逃逸和任一不闭合的 store-exclusive 消费者时，整个选中域禁止跳岛；两者可以来自不同映像。即使域检查允许跳岛，写入器仍保守禁止有自身逃逸的映像中的全部跳岛，明确 live 的位置另记 `inside_exclusive_sequence`。`exclusive_domain` 记录这些计数及准入结果，未提供的映像始终不获资格。写入端只使用可执行映射尾部的既有零填充池（tail-only），没有启用审计侧的其他跨度；池满或距离不够仍保留原指令。

尾部为零也不等于可分配空间。共享尾池会解析全部映像（包括未选择翻译的映像）的 header、load commands、segments、sections、selector sections 与 DICE，同时保护已经解析的 cache header、映射表、slide-info、映像表／路径及 ObjC 表。池起点放在这些范围之后，再加 16 B 警戒和对齐；允许写入的 executable mapping 不获 pool。保护按范围与每个 mapping 的实际交集计算，不能只看 segment 起点。索引在同一缓存快照内建立一次后复用；未选择映像的畸形 metadata 同样拒绝，不能把它当成没有自有数据。

审计侧的额外跨度只允许代码节结束到**同一确切 segment** 内下一节之间的全零间隙。任意 section、header、已解析 cache metadata 或其他 segment 的覆盖都会否决候选，包括同一映像的另一个 segment。两个映像之间的字节即使全零，也不能仅凭两端有映像就证明可供覆盖；上游全量审计记录采用过这种候选，当前整合版本已收紧，历史计数仍绑定原审计版本。

`--complete-cache` 要求 `--output-dir` 是一个尚不存在的目录，并禁止 `--image`，因此覆盖缓存声明的全部映像。它复用同一次打开的快照，在写入已处理的子缓存后补齐其余文件；未改动文件先验证原 CodeDirectory 全部代码页，再原字节复制，所有落盘文件再核对长度和 SHA-256。完整目录包含 `sosetta-cache-manifest.json`（每个文件的输入/输出摘要、cdhash、已验证页数、是否经过转换及汇总）和 `sosetta-translation-report.json`（完整转换报告，含映像保留原因、运行时层级及独占域结果）。只有所有文件与内嵌报告完成后才发布目录。当前完整目录发布要求 Linux 与已挂载的 procfs，使用目录 FD 固定私有暂存位置，并以 `renameat2(RENAME_NOREPLACE)` 拒绝覆盖既有或并发出现的目标；失败的暂存目录保留供诊断。可选 `--report` 另外写出一个新文件；该外部副本若在目录发布后失败，会明确报告完整目录已经发布。

未加 `--complete-cache` 时保留原有按映像筛选、只输出涉及子缓存的行为；省略 `--output-dir` 则在内存完成改写与验证，不发布目录。完整模式的“完整”表示缓存文件齐全并通过上述校验，**允许存在 retained 指令**；它不代表全部代码目标原生、Apple 用户空间可运行或系统已启动，报告仍为 `os_boot_verified=false`。

实际写入验收使用提交 [`586224e9`](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/586224e9c2d23cafe33674acd6ff1c5681ece9ca)，该版本记录的 `cargo test --workspace` 为 **101 passed、0 failed、1 ignored**；其中默认忽略的是既有 PAuth 完整编码语义穷举用例，另有独立 CI 入口。下表列出该次输入、写入和目录发布回归，属于当时 workspace 总数的一部分；合并后的代码检查不能替代这份真实写入结果的版本绑定。

| 回归 | 通过数 | 覆盖边界 |
| --- | ---: | --- |
| [`input.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/input.rs) 快照测试 | 6 | 源覆盖、截短、替换或删除后的字节稳定性；共享读取；64 KiB 复制上界；长度和文件类型拒绝；源元数据变化拒绝；失败与 unwind 清理 |
| [`cache_translate_admission.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/cache_translate_admission.rs) 写入器测试 | 16 | 严格解析与证明共用、跨子缓存代码定位、缺失筛选拒绝、跨映像独占域阻断、DICE 混合代码／数据及偏移双锚、声明根冲突、真实节尾、未选映像的全零尾部保护、FIPS HMAC 与消费者 offset 合同 |
| [`cache_complete.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-cli/tests/cache_complete.rs) CLI 测试 | 4 | 全文件补齐和摘要/签名/报告绑定、既有输出保护、未改动文件签名失败禁止发布、完整模式过滤条件拒绝 |

在 `586224e9` 上，[`cache_corpus.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/cache_corpus.rs) 的 **462 个冻结 case 中，458 个保持历史结果，4 个明确收紧为拒绝**。历史 JSON 未重生成；四项例外逐项绑定 case、输入集、筛选项、共享选项、完整 byte patches、原报告 SHA-256 和准确的新错误：

| 冻结 case | 必须拒绝的原因 |
| --- | --- |
| `no-pool~9` | 把 `LC_SEGMENT_64` 改为 `LC_DATA_IN_CODE`，却保留 232 字节 command size |
| `rich-selected~2` | 未选中的 `libexclusive` 有非法 command size，无法证明共享尾池不含其声明数据 |
| `split-unshared~2` | 未选中的 `libexclusive` 有非法 section table |
| `split-unshared~3` | 未选中的 `libexclusive` section 超出 segment |

整合主分支时进一步复现并修复了普通全零 segment／section 尾部被当作池、额外跨度覆盖另一映像或另一 segment 的问题。保护范围因此扩展至上述完整所有权边界。462 个历史输入中，**307 个历史结果不变、151 个报告随 pool 所有权收紧发生变化、4 个继续按上表严格拒绝**；151 个变化中 124 个只涉及边界／映射准入／分支距离，27 个还涉及容量引起的 lowered／retained 变化。精确差异见 [`pool-ownership-tightening-v1.json`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/corpus/pool-ownership-tightening-v1.json)：逐 case 绑定原输入、筛选项、共享选项、byte patches 和旧报告 SHA，先核对每个新叶值，再反转列明的差异并恢复完整旧报告摘要。原始冻结 JSON 没有重生成，也不全局忽略 pool、lowered 或 retained 字段。

整合后的完整 `cargo test --workspace` 为 **109 passed、0 failed、1 ignored**，没有过滤测试，其中写入器回归增至 **17 项**、共享缓存 corpus／pool／审计回归共 **10 项**。`sosetta-core --no-default-features` 通过；主分支新增的真实指令计划生成／结果绑定测试 **3 项通过**。这些是整合代码的本地检查，真实缓存转换仍绑定 `586224e9`。

[独立池几何核查](evidence/sosetta-pool-geometry-20261203.json)及其[可复跑脚本](evidence/sosetta-pool-geometry-20261203.py)检查真实原输入的 168,656 条 header／segment／section／selector／已知 metadata 范围记录（范围可以重叠，不能把记录数当作唯一字节区间数）：`586224e9` 输出报告中全部 **34 个尾池起点在收紧后精确不变**，全部 pool 与已使用的 **21,584 B** 均不与这些保护范围重叠，34 个 mapping 的 `maxprot/initprot` 均为 5。核查绑定原始 manifest、转换报告与独立验收器 SHA，并检查各原文件的大小、UUID 和读取前后 FD generation；本次几何核查没有重算 78 份内容 hash，没有重验输出字节，也没有在合并代码上重新转换。原输入完整 hash 与输出验签仍由下文原回执提供。

真实输入与验收结果见 [共享缓存快照与严格写入摘要](evidence/sosetta-cache-snapshot-20261203.json)及[公开 Python 验收器](evidence/sosetta-cache-snapshot-20261203-verify.py)。输入共 **78 个文件、4,654 个映像、5,945,524,224 B**；独立验收重新读取全部 78 个原文件并核对历史 SHA-256，全部通过。三份声明 FIPS seal 的库中，主 `libcorecrypto.dylib` 满足消费者地址与原 HMAC 合同；独立预检确认 `libcorecrypto_noasm.dylib` 与 `libcorecrypto_trace.dylib` 的原始输入均不满足该 offset／HMAC 合同。

严格整包实跑实际返回 **exit 2**，错误为 `/usr/lib/system/libcorecrypto_noasm.dylib: FIPS __text offset does not match its Mach-O header-relative address`。进程墙钟 **417.605 秒**，峰值 RSS **4,416,220 KiB**；最终目录和外部报告均未生成，仅保留权限 `0700` 的空暂存目录。该拒绝保留了原始输入问题，未放宽门禁或发布不合格的完整缓存。

随后显式排除上述两份库，选择其余 **4,652 个映像** 的限定翻译返回 **exit 0**。独立 Python 验收逐文件重算输出 SHA-256、cdhash 与全部 CodeDirectory 代码页，并按实际消费者寻址复核主库的 FIPS seal：

| 限定运行项目 | 实际结果 |
| --- | ---: |
| 报告中的已证明指令 | 873,393,074 |
| PAuth 改写 | 31,790,673 |
| Sosetta inline 改写 | 0 |
| Sosetta 跳岛 / 池占用 | 985 / 21,584 B |
| FIPS 重封并独立复核 | 1 |
| 输出子缓存 / 输出字节 | 34 / 4,456,710,144 B |
| 独立通过的 16 KiB 代码页 | 271,472 |
| 翻译进程墙钟 / 峰值 RSS | 878.963859 秒 / 5,543,192 KiB |
| Python 独立验收耗时 | 128.691009 秒 |

这次仍保留 **1,501,165 条指令**：`architectural_unlowerable` **1,499,887**、`tier1_emulate_only` **1,273**、`exclusive_blocked` **5**、`tier2_jit_eligible` **0**。选中域有 **9 个映像存在独占状态逃逸、0 个映像存在不闭合的 store-exclusive 消费者**，因此域级门禁允许跳岛；每映像的保守逃逸门仍阻断上述 5 处，没有因域级通过而取消。排除的两份库各自的 Mach-O header、指令节和 FIPS seal 字段经独立比较保持不变，其原始 FIPS 问题继续阻止完整资格。

`--complete-cache` 本身禁止 `--image` 过滤；上述成功结果只覆盖限定翻译及其 34 个输出文件，**没有发布或验证完整缓存，也不表示所有指令均已转为目标原生代码**。旧 8 映像记录保持为历史结果；本轮没有取得 Apple/CMS 信任、Apple 用户空间、XNU 启动或物理设备执行资格。

#### 写入端的整缓存证明、闭合门禁与 stub 岛区改写（2026-12-03）

上面的限定写入仍是逐映像证明：低于 unwind 级、调用了别的映像的根被拒绝，它们后面的真实 PAuth 指令也就留在原样，而写入端对没有证明到的 PAC 形字不报一句话。[缓存级覆盖审计](evidence/sosetta-real-cache-coverage-20261203.json)已经为只读审计解决了这个问题，现在写入端用同一套做法（[PR #77](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/77)，记录见 [sosetta-cache-writer-closure-20261203.json](evidence/sosetta-cache-writer-closure-20261203.json)）：

- **整缓存证明。** 每个选中映像都以整份缓存所有映像的指令节和 stub 岛区作为“别的证明拥有的代码”来证明，与 `cache-audit` 默认模式相同。
- **闭合门禁。** 验证阶段结束后，每条走出映像的边和每个直接跳转 stub 的目标，必须是所属映像证明到的指令或形态已知的 stub 入口；目标落在未选中映像里的边无法核对，记为 `unaudited_image`，报告的 `closed` 为 `false`；其余情况整次写入拒绝，不产生任何输出。
- **未证明 PAC 形字门禁。** 既不是证明到的代码、也不是加固跳表项的非 hint PAC 形字，默认拒绝写入并点名第一个；`--leave-unproven-pac` 照写，并在报告的 `unproven_pac_candidates` 里逐个列出。
- **stub 岛区。** 岛区不属于任何映像，证明不会走进去，所以此前写入端从不改它们。现在加 `--apply-pauth` 时逐个按四字形态读取全部岛区入口：`adrp x17; add x17; ldr x16, [x17]; braa x16, x17` 的 `braa` 改为 PAuth 阶段自己的替换 `br x16`；直接跳转形态与全零入口不动；出现任何未知形态的入口就整次拒绝。岛区所在文件无论选了哪些映像都会写出并重签，改写数单独记为 `stub_island_edits`，不计入映像的 `pauth_edits`。从文件偏移 0 映射的岛区，第一页是该文件的缓存头，若在其中认出 stub 也拒绝。

真实缓存上，选择与 `586224e9` 记录相同的 4,652 个映像：

| | `586224e9`（逐映像证明） | 本次（`e24d1ff`） |
| --- | ---: | ---: |
| 已证明指令 | 873,393,074 | 906,221,872 |
| 映像内 PAuth 改写 | 31,790,673 | 32,396,073 |
| stub 岛区 `braa` 改写 | 0 | 10,044 |
| 跳岛 / 池占用 | 985 / 21,584 B | 1,175 / 25,020 B |
| 保留（architectural / Tier 1 / exclusive / Tier 2） | 1,499,887 / 1,273 / 5 / 0 | 1,507,323 / 1,273 / 5 / 266 |
| 输出文件 / 独立通过的代码页 | 34 / 271,472 | 68 / 272,061 |

- 默认策略返回 **exit 2**，未建输出目录，错误点名 `libsystem_m.dylib 0x2c28fe578 0xf8e397b6 LDRAB`——即上一节人工认定为系数表数据的那个字。加 `--leave-unproven-pac` 返回 **exit 0**，墙钟 599 秒、峰值 RSS 5,313,192 KiB。
- 跨映像边 3,631,771 条（目标为已证明指令 2,189,524、stub 入口 1,442,247），直接 stub 539,245 个全部落在已证明指令上，`closed` 为 `true`；两份被排除的 CoreCrypto 变体没有被任何选中映像的边指向。
- [公开 Python 验收器](evidence/sosetta-cache-snapshot-20261203-verify.py)重读全部 78 个原文件并逐文件核对 68 个输出的 SHA-256、cdhash 和 272,061 个 16 KiB 代码页，FIPS 重封按消费者寻址复核通过。新的 [stub 岛区验收器](evidence/sosetta-cache-islands-20261203-verify.py)只用标准库、自己按位判定入口形态：34 个岛区共 568,320 个入口，全部 10,044 个认证 stub 都变成了 `br x16`，34 个只含岛区的文件在签名以下恰好只变了这 10,044 个字。它比对用的输入清单由 [sosetta-cache-input-manifest-20261203.py](evidence/sosetta-cache-input-manifest-20261203.py) 从原文件生成。
- 引入岛区改写前后两个版本写出的 34 个映像代码文件逐字节相同。
- 新证明到的代码在 `JavaScriptCore` 有 266 处 `FJCVTZS`，它所在的 `dyld_shared_cache_arm64e.07` 尾池（15,984 B）已用满，这 266 处以 `island_pool_exhausted` 保留（Tier 2 可 JIT）。按主分支现行的池所有权规则，`.07` 另外只允许 `JavaScriptCore:__text` 节后 112 B 的段内间隙，所以写入端改用多跨度池也只能多放几处；这是池容量问题。上一节审计规划的 1,704 处出自主分支收紧池所有权（不再接纳映像之间的零间隙）之前的 `8ad3420`，与本次写入的 1,175 处不可直接相减。

剩下的：`libsystem_m` 那一个数据字没有规则能自动认定，只能用 `--leave-unproven-pac` 显式放过；`.07` 的池容量不足以放下 `JavaScriptCore` 全部 `FJCVTZS` 跳岛；两份 FIPS 合同不成立的 CoreCrypto 变体仍被排除，所以仍没有完整缓存；以上都没有执行过。

#### 相邻文本子缓存之间借用池空间（2026-12-05）

上面 `.07` 的 266 处池满不是整份缓存没有地方：`.07` 尾池用满时，前一个文本子缓存 `.05`（可执行映射 `0x190400000+0x7cfc000`）的尾池还有 13,840 B，一个也没用。两者的映射起点相距 128 MiB，`.05` 的尾部到 `.07` 的 `JavaScriptCore` 站点大多在 `B` 的 ±128 MiB 之内。所以 `cache-translate` 现在允许一个文件把剩余池空间借给相邻文件（记录见 [sosetta-cache-lending-20261205.json](evidence/sosetta-cache-lending-20261205.json)）：

- **先放自己，再借别人。** 每个文件先为自己映像的站点分配；自己的池放不下（任何 `IslandError`）的站点进入等待队列，在这个文件的映像全部处理完后，按顺序到另一个打开的文件里分配。分配器对借来的位置同样逐条检查跳板、共享 helper 和返回分支都在 ±128 MiB 内，超出就不放。
- **两个文件的窗口。** 同时最多只持有当前文件和上一个带池的文本文件的可写副本；新文件打开时，最早的那个写出、重签后关闭。关闭时仍在等它的站点按原保留原因（如 `island_pool_exhausted`）保留，不会改写。
- **stub 岛区文件不出借。** 第一版也把 `.06`（一个只含 stub 岛区的文件，`DYLD_CACHE_MAPPING_TEXT_STUBS`）当作出借方，266 个岛都放进了它的尾部。那次输出的 12-03 岛区验收器因此失败：`.06` 签名以下多了 1,949 个字，不再“只变认证 stub”。岛区映射整个是缓存自己的代码，尾部零字节是否真的无人使用不在现有所有权检查的覆盖里，所以出借方只限带映像的文本文件，记录保留了这次失败。
- **报告。** 每个子缓存新增 `lent_islands`、`lent_bytes` 和 `borrowed_islands`；`pool_used_bytes` 包括借出的部分。
- **只读审计不借。** `cache-audit` 的规划器仍逐文件规划，不模拟借用，所以它的池满计数会高于写入端实际保留的数量。

真实缓存上，命令、选择和策略与上一节 `e24d1ff` 的 `--leave-unproven-pac` 运行相同（4,652 个映像，`--apply-pauth --share-helpers`）：

| | `e24d1ff` | 本次（`cfdde50`） |
| --- | ---: | ---: |
| 跳岛 / 池占用 | 1,175 / 25,020 B | 1,441 / 32,816 B |
| `.05` 借出 / `.07` 借入 | — | 266 岛、7,796 B / 266 岛 |
| `island_pool_exhausted` 保留 | 266 | **0** |
| 保留（architectural / Tier 1 / exclusive / Tier 2） | 1,507,323 / 1,273 / 5 / 266 | 1,507,323 / 1,273 / 5 / 0 |
| 已证明指令 / 映像内 PAuth / stub 岛区改写 | 906,221,872 / 32,396,073 / 10,044 | 不变 |
| 墙钟 / 峰值 RSS | 599 s / 5,313,192 KiB | 506 s / 6,252,228 KiB |

- 峰值 RSS 比 `e24d1ff` 那次高 939,036 KiB；两次在不同时间、同一主机上各测一次，窗口多持有的一份可写副本只解释其中一部分，其余没有拆分测量。在同一提交上重跑一次的 68 个输出与第一次逐字节相同。
- 68 个输出文件中只有 `.05` 和 `.07` 与 `e24d1ff` 的输出不同：`.05` 签名以下恰好多了尾部的 1,949 个字（7,796 B），`.07` 恰好变了 266 个站点字。
- 新的[借用验收器](evidence/sosetta-cache-lending-20261205-verify.py)只用标准库：出借方尾部写入的字原来全为零、现在全非零，字数等于报告的池用量；借入方每个跳到出借方的 `B`，原位置的指令字都在平板执行过的 [133 字计划](evidence/sosetta-real-words-133-plan-20261203.json)里，并且到达的是与计划逐字相同的共享 helper（263 处，经 `str x30 / bl / ldr x30 / b site+4` 跳板）或私有岛（3 处，岛体后接 `b site+4`）。共 27 种 `FJCVTZS` 指令字。
- [公开 Python 验收器](evidence/sosetta-cache-snapshot-20261203-verify.py)和 [stub 岛区验收器](evidence/sosetta-cache-islands-20261203-verify.py)原样重跑通过，结果见记录。

剩下的：`libsystem_m` 的数据字、两份 CoreCrypto 变体和没有执行过这三点不变。

**完整缓存重取（2026-12-09）。** 在 `7f0f410` 上以 2026-12-04 完整目录记录的同一命令（`--complete-cache --apply-pauth --leave-unproven-pac --preserve-unsealed-fips`，全部 4,654 映像）重跑，记录见 [sosetta-complete-cache-lending-20261209.json](evidence/sosetta-complete-cache-lending-20261209.json)：`.05` 借给 `.07` 266 个岛，`.71` 借给 `.73` 1 个岛（原先池满的那处 `BCAX`）；跳岛 1,432 → **1,699**（38,232 B），`tier2_jit_eligible` 267 → **0**，retained 1,509,280 → **1,509,013**，其余计数不变。68 个改写文件中只有这 4 个与 12-04 的输出不同，另外 64 个逐字节相同。12-04 的[完整目录验收器](evidence/sosetta-unsealed-fips-20261204-verify.py)（78 文件、362,125 页、全部原文件重算 hash）、借用验收器（267 处，全部原指令字在平板执行过的计划里）与岛区验收器原样通过。墙钟 930 秒、峰值 RSS 6,830,980 KiB（各测一次）。

差分执行与实时转译验证是 Python 工具，经 [`sosetta_cli.py`](../scripts/sosetta_cli.py) 调用上面构建的 CLI（`SOSETTA_BIN` 可另指二进制）；还需要 Python 3.11+、[requirements-route-a.txt](../requirements-route-a.txt)、`clang`、`lld` 和 `qemu-aarch64`，输出目录必须是仓库外的新目录：

```sh
python3 scripts/sosetta_probe/run.py --output /work/sosetta-probe \
  --qemu /absolute/path/to/qemu-aarch64

# 物理 TB371FC / 骁龙 870 实机 EL0 静态规则验证（无 root 要求）：
python3 scripts/sosetta_probe/hardware.py --serial "$TB371FC_SERIAL" \
  --output /work/sosetta-hardware

# 审计报告点名的真实指令字：主机出计划，设备上执行并比对，主机核对记录：
python3 scripts/sosetta_probe/real_words.py prepare --words /work/cache-audit.json \
  --output /work/real-words --qemu /absolute/path/to/qemu-aarch64
python3 scripts/sosetta_probe/real_words.py execute --plan plan.json --guest sosetta-guest \
  --cpus 0,4,7 --kind native --label 'TB371FC' --output execution.json     # 在设备上
python3 scripts/sosetta_probe/real_words.py verify --plan /work/real-words/plan.json \
  --execution execution.json --report /work/real-words-report.json

# 实时转译运行时（Tier 1 仿真 + Tier 2 懒自修补 JIT）QEMU + 实机验证：
python3 scripts/sosetta_runtime/verify_rt.py --output /work/sosetta-realtime \
  --cases 64 --adb-serial "$TB371FC_SERIAL"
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

### 裁剪后的共享缓存与 `cache-translate` 的 PACGA 策略（2026-12-24）

`cache-translate` 现在接受与单文件 `translate` 相同的 `--pacga-policy reject|qarma5-svc-v1 --pacga-kernel <内核>`（需要 `--apply-pauth`）。默认仍是 `reject`，旧命令的结果不变。原因：macOS 的 libdispatch、libobjc 等只存在于缓存里，PACGA 若保留就会在骁龙 870 上触发非法指令。替换后的调用会进入内核并清除独占标记，所以映像有逃逸或站点位于活动的 load-exclusive 区间时，该站点保持原样并在报告中记为 `pacga_service_would_clear_a_live_reservation`。

输入快照和输出文件把全零的 4 KiB 块写成空洞，因为裁剪后的缓存大部分是空洞。裁剪方法和它在正常 launchd 启动中的用法见 [硬件加载器文档](ROUTE_A_TB371FC_HW_LOADER.md#the-trimmed-shared-cache)。26C5035r 裁剪缓存的一次转换选取 537 个映像，没有未证明的 PAC 形字；仍保留的 AMX、SVE/SME、FCMA 等指令在有对应能力检查的路径之外执行会失败，QEMU 启动中目前没有遇到。

## 已知限制

- **FEAT_LSE2 是行为差异，静态审计看不到。** 没有 LSE2 的 CPU 上，`LDAR`、`STLR`、`LDAPR`、`CAS` 这类指令访问未对齐地址会产生对齐异常（已在 TB371FC 实机 3 簇实测触发 `SIGBUS`），Apple 芯片上不会。指令本身是原生的，不会出现在静态保留清单里；运行时由 `sosetta_rt_emulate_align`（EL0 `SIGBUS` 与 XNU `sleh.c` `handle_alignment_fault_from_user`）兜底仿真。
- **只审计 CFG 证明到的指令。** 未证明的字不分类，数量记在 `unproven_words_not_audited`（缓存审计是每个映像的 `unproven_words`）。真实 27.0.1 缓存在默认模式下还有 2,640,147 个这样的字（0.29%）。
- **硬件安全与专有指令无软件等价语义。** `FEAT_MTE`、`FEAT_S1POE2`、`IMPLEMENTATION_DEFINED` 与 `APPLE_AMX` 继续保留，需依赖内核能力位与非 TPRO 分支，不静默改写为 NOP。
- **历史版 XNU 12377 已完成零浮点 Rust `libsosetta_rt.a` 整核链接，尚未做 Apple 用户态与真机启动。** 新增 [`patches/route-a-sosetta-rust-ffi-12377.patch`](../patches/route-a-sosetta-rust-ffi-12377.patch) 将零浮点 Mach-O `libsosetta_rt.a`（`sosetta_rt.o` + `sosetta_core.o`，7,835 条指令、0 条 FP/SIMD、仅依赖 `_bzero`/`_memcpy`）接入 `sleh.c` 的 `ESR_EC_UNCATEGORIZED` (`0x00`)、`ESR_EC_MSR_TRAP` (`0x18`) 与 `handle_alignment_fault_from_user` (`0x21`，采用睡眠安全 `LCK_MTX_DECLARE` 互斥锁），并通过 XNU 12377.121.6 `clang-24` 编译 `sleh.o`（0 FP/SIMD）与完整 Mach-O 内核候选链接（0 未定义符号、与 `libcc_kext.a` 0 冲突），但尚未代表完整 XNU 启动或 Apple 用户空间验证（`os_boot_verified=false`、`apple_userspace_verified=false`）。 这份历史记录绑定旧全局线程状态表；下述线程生命周期修订需要重新完成全量构建，不能沿用该链接结果。
- **岛区容量有限。** 启用 `--share-helpers` 可通过 4 字跳板共用重复长体（已使 `JavaScriptCore`、`WebCore` 全部装入现有零填充），代价是岛内引入一次叶函数级 `BL`/`RET`。
- **没有应用级性能基准数据。**

## 纯 Rust 重写工作区（RIIR：`cyjin-yl/sosetta`）

为替代多文件 Python 脚本栈、提供单一静态原生可执行文件与可直接链接至裸机 EL1/XNU 的 `#![no_std]` 静态库，项目在 [`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta) 建立了**零外部第三方 crate** 的纯 Rust 工作区：

- [`sosetta-core`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-core)：`#![no_std]` 友好的 A64 编码器、整集解码/分类器、Stage 1 plain-pointer PAuth 降级、Sosetta 全部 8 族静态规则（含 4 字共享 helper 切片）、SHA-256 / HMAC-SHA256，以及 `std` 下的 Mach-O / Fat 通用二进制解析、4 KiB & 16 KiB CodeDirectory 重签校验与 78 子缓存 `dyld_shared_cache` 写回/FIPS 重封引擎。
- [`sosetta-rt`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-rt)：`#![no_std]` 两级实时转译运行时（Tier 1 覆盖 14 类缺失特性 + `FEAT_LSE2` 对齐兜底；Tier 2 懒自修补 JIT 直接复用 `sosetta-core::rules`，零重复规则实现），暴露与 C 头文件 ABI 兼容的 `extern "C"` FFI，并可离线编出面向 `aarch64-unknown-none-softfloat` 的零硬件 FP/SIMD、零依赖 `libsosetta_rt.a`。
- [`sosetta-cli`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-cli)：单文件静态 `sosetta` 二进制（支持 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl`，strip 后约 629 KiB），集成 `targets`、`audit`、`translate`、`verify`、`cache-translate` 与原生 AArch64 `rt-bench`。
- [`sosetta-el1-probe`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-el1-probe)：独立 `#![no_std]` 裸机 AArch64 EL1→EL0t→EL1 异常往返内核，用于在 `qemu-tb371fc` 与上游 QEMU 上脱离用户态信号直接验证真实硬件 `VBAR_EL1` + `ESR_EL1` + `ERET` 路径。

### 纯 Rust 实测证据（2026-12-01）

1. **历史真实共享缓存写回、FIPS 重封与 47,882 页签名校验**（[sosetta-rust-cache-translate-20261201.json](evidence/sosetta-rust-cache-translate-20261201.json)）：该共享缓存结果绑定旧写入器的 legacy proof 路径，不能替代 12 月 3 日共用严格 `Cache` / `build_image_proof` 后的完整模式验收。
   - 单文件（接入 `__unwind_info` 强根筛选、原子边界阻断与 arm64e 硬化跳表解析后）：iPadOS 27.0.1 `launchd` 耗时 **122 ms**（95,991 条证明指令、2,409 处 PAuth、0 保留、150 页复核通过，`cdhash: 66046a8149547198b0e269952c20bad26cb3484b` 与 Python 参照产物逐字节一致）；`dyld` 耗时 **146 ms**（5,385 处 PAuth、1,346 处保留指令 7 类计数逐项一致、347 页复核通过，并保守复现 PR #62 对 `__TEXT,__text+0xcd40..0xcd4c` 活保留返回的拦截）。
   - 共享缓存：处理完整 78 子缓存 / 4,654 映像中的 8 个目标框架，在 6 个子缓存中实际写回 **1,347 处真实跳岛**（30 个共享 helper，总占用 28,480 B），重封 `libcorecrypto.dylib` `__fips_hmacs` 1 处，重哈希并独立验证全部 **47,882 个 16 KiB 代码页**（0 失败）。同时如实记录 `.07` 子缓存尾部零填充写至 `15,972 / 15,984 B` 后保留 93 处 `FJCVTZS`、`.73` 写至 `5,388 / 5,392 B` 后保留 1 处 `SHA3`（交由运行时兜底或后续多段池扩展）。
2. **裸机 EL0t→EL1→EL0t 硬件异常往返**（[sosetta-el1-roundtrip-20261201.json](evidence/sosetta-el1-roundtrip-20261201.json)）：
   - 在 `cyjin-yl/qemu-tb371fc` 11.1.3 `-cpu cortex-a77`（`MIDR 0x411fd0d0`）及 QEMU 10.2.2 `cortex-a55`/`cortex-a76` 上均通过 **13/13 项**检查，每个模型实测 **32 次真实硬件同步异常**（28 次 `ESR_EC=0x00` + 4 次 `ESR_EC=0x24 / DFSC=0x21` 未对齐原子访问）。
   - **阶段 2 XNU 12377 整核链接与 Stage-1 页表隔离往返**（[xnu12377-sosetta-rt-roundtrip-20261202.json](evidence/xnu12377-sosetta-rt-roundtrip-20261202.json)）：通过 `sosetta build-macho-rt`（原 `build_macho_rt.py` 已 RIIR 迁入 `cyjin-yl/sosetta`） 构建零浮点 Mach-O `libsosetta_rt.a` 并完成 XNU 12377.121.6 真实 Mach-O 内核候选链接（0 未定义符号）；`sosetta-el1-probe` 开启 4 KiB VMSAv8-64 Stage-1 页表（`SCTLR_EL1.M=1`、硬件 `AT S1E0R`/`AT S1E0W` `copyin`/`copyout` 权限校验），在 `qemu-tb371fc` 11.1.3 `-M virt,gic-version=3 -cpu cortex-a77` 及 `cortex-a55`/`cortex-a76` 上通过 **15/15 项**检查（**43 次真实硬件陷阱**：36 次 `EC=0x00`、2 次 XNU `CNTKCTL_EL1` 策略下的 `EC=0x18` 系统寄存器陷阱、5 次 `EC=0x24/0x21` 未对齐原子访问，并拦截 4 次跨 EL1/RO/未映射页的 `EFAULT` 访问且 `CAS` 互斥锁深度归零）。
3. **TB371FC 真机三簇 Rust 静态二进制验证与延迟基准**（[sosetta-rust-tb371fc-20261201.json](evidence/sosetta-rust-tb371fc-20261201.json)）：
   - 全部 3 个物理核心簇（Silver `cpu0` 1.71 GHz、Gold `cpu4` 2.34 GHz、Prime `cpu7` 2.84 GHz）均 **14/14 通过**（实测 `FEAT_SSBS` 在 3 个物理簇全部触发 `SIGILL` 并由 Tier 1 仿真通过）。

| 指令 | Silver Tier 1 / Tier 2 热态（加速） | Gold Tier 1 / Tier 2 热态（加速） | Prime Tier 1 / Tier 2 热态（加速） |
| --- | ---: | ---: | ---: |
| `LDAPUR_inline` | 5,844.4 ns / 2.93 ns (**1,995×**) | 1,138.1 ns / 1.28 ns (**888×**) | 931.9 ns / 1.06 ns (**882×**) |
| `EOR3` | 5,832.4 ns / 6.72 ns (**868×**) | 1,157.2 ns / 2.14 ns (**542×**) | 941.9 ns / 1.76 ns (**535×**) |
| `CTZ` | 5,777.9 ns / 8.14 ns (**710×**) | 1,170.4 ns / 2.14 ns (**548×**) | 955.2 ns / 1.76 ns (**543×**) |
| `FJCVTZS`（共享体） | 5,604.3 ns / 18.52 ns (**303×**) | 1,127.9 ns / 19.80 ns (**57×**) | 2,467.4 ns / 23.94 ns (**103×**) |


### XNU 线程自身持有 DIT/SSBS 状态

Rust FFI 补丁的线程状态修订移除了原来的全局 64 槽表。该表用裸
`thread_t` 地址作 key，填满后会覆盖另一个仍存活线程的条目；线程地址复用时
也可能读到旧对象的状态。每条成功仿真的指令都会保存状态，因此普通指令的
处理也能占满表。现有单上下文 EL1 probe 的 DIT/SSBS roundtrip 不覆盖这些条件。

新补丁把 `sosetta_virt_pstate` 放在 `struct machine_thread` 中，无条件保留
存储和生命周期维护；真正的 EL0 仿真仍由
`CONFIG_ROUTE_A_SOSETTA_RUST_FFI` 控制。
`machine_thread_state_initialize()` 在用户 context 判断之外归零，所以新线程、
`exec` 重置及对象地址复用都不会继承旧值。`machine_thread_dup()` 按值复制
两位状态，之后源和目标各自独立。普通新建/spawn 不额外继承父线程状态。
内嵌值随线程对象释放，没有全局表项需要清理。

getter、setter 和 dup 共用 `ARM_THREAD_SOSETTA_PSTATE_MASK`；接入处静态断言
它等于现有 FFI 的 DIT bit 24 与 SSBS bit 12。字段仅由当前线程的同步 EL0
仿真路径，以及现有初始化/停止目标后的复制路径访问；这没有新增任意跨线程
无锁访问接口。CAS mutex 与 Rust 的 800 字节 FFI 状态 ABI 保持原有合同。

[`test_route_a_sosetta_thread_state.py`](../tests/test_route_a_sosetta_thread_state.py)
从生产补丁原样提取 getter/setter、完整 initialize/dup、load/store C 函数，
用 host 类型替身编译启用/禁用 FFI 两种配置。用例覆盖 130 个实际对象的同哈希
碰撞、初始化与地址复用、dup 独立性、保留位掩码、普通指令状态保存及完整寄存器
往返。另直接提取旧 C 补丁的表实现作负对照，要求确实观察到容量覆盖及地址复用
缺陷。旧 C 路径 `route-a-sosetta-undef-12377.patch` 本身仍未修复。

测试只需 Python、host C 编译器和 Git；不运行 guest，不读取系统二进制，不做签名。
给出官方 XNU commit `ac9718fb1af618d5ce8678d0dc6e8a58f252216f` 的
`osfmk/arm/thread.h`、`osfmk/arm64/status.c`、`sleh.c`、`locore.s`、
`exception_asm.h` 五份原文件时，还会先检查固定长度/SHA-256，再实际验证
补丁单独及叠加 PACGA 的 apply/reverse/reapply，并将提取的 C 函数逐字节
对照完整应用后的源文件。未提供目录时，此项明确跳过，不自动联网。

```sh
SOSETTA_THREAD_STATE_XNU_DIR=/absolute/path/to/pinned-xnu-files \
SOSETTA_THREAD_STATE_TEST_OUTPUT=/absolute/path/to/new-test-output \
  python3 -B -m unittest discover -s tests \
    -p test_route_a_sosetta_thread_state.py -v
```

2026-12-02 的独立 CT102 host 回归第二轮实际通过 11/11 项、0 跳过；27 个有界子命令全部退出 0 并回收，其中包括 3 次 C 编译、10 次程序执行及 14 次 Git 补丁命令。首轮只因旧实现负对照的锁变量替身名称不匹配而编译失败，原始失败产物保留，修正该测试声明后使用新输出目录重跑。生产补丁在两轮之间未变。

[source-check 工作流](../.github/workflows/source-check.yml) 的 kernel-preparation job 复用已经取得的固定 XNU bare repository，通过 `git show` 抽取上述五份原文件，再运行同一测试入口。原始日志、提取的 C 和补丁工作树随该 job 的 preparation artifact 保留；此步骤不构建或启动内核。

输出目录必须是新目录；省略输出变量时使用仓库外的临时目录。C 源、二进制、
原始 stdout/stderr、命令及补丁工作树均保留，便于复核。测试输出只证明这些
host C 行为和源补丁兼容性；目标类型布局、完整内核构建和实际 XNU 异常路径
分别验证。

`machine_thread` 嵌在 `struct thread` 中部，尾追加字段可能利用已有 padding，
但不能未经目标编译就声明大小或偏移不变。完整重建必须刷新导出 headers、
重新生成 `genassym/assym.s`，并重编受影响的 C/汇编；只重链 `sleh.o` 不足以
包含新的 initialize/dup 行为。目标配置应分别比较前后结构大小、对齐及现存
字段/汇编偏移，不能用 host 替身测量代替。

历史 [#67 链接与 15 项 probe 证据](evidence/xnu12377-sosetta-rt-roundtrip-20261202.json)
绑定的是旧全局表版本，保留原样，不为本修订提供新的内核构建或启动资格。
`xnu_kernel_boot_verified`、`os_boot_verified` 与 `apple_userspace_verified`
不会因这些 host 回归而改变。

2026-12-04 的[新重建回执](sosetta-xnu-thread-refresh-20261204.md)另外从当前每线程实现刷新导出 header、重新生成 assym，核对全部 149 项定义不变并重编受影响的 C/汇编对象；同时修复 `__.SYMDEF SORTED` 必须跨所有 archive member 全局排序的错误。通用和保留真实板级 providers 的两个普通 ARM64 候选都完成实际链接，未定义符号为 0。新 fileset、加载和自写 PID1 的回放单独记录；这些结果仍不能为新 Rust trap 的全部异常往返、Apple 用户空间或物理启动授予资格。

之后严格 `pacga.runtime_kernel()` 复核发现这两个初次候选使用了单个 QARMA5 头文件摘要，而非 ABI contract、固定 XNU 和三来源构成的复合身份，均被实际拒绝。[修复后独立回执](sosetta-pacga-runtime-identity-fix-20261204.md)从冻结源码生成正确身份，对新板级候选严格验收，再重新生成集合、加载并运行自写 PID1，观察到 54-case 完成行和 37 条心跳。初次 JSON 与其 40 条心跳不改身份；新通用 adapter 的 debugger snapshot 失败也原样保留。

### Rust 与 Python 的等价性（2026-12-02）

PR #66 的历史对照从 `178e5c5f6f5ebaeeaf1c48b927d055a75737e7cf` 分叉基线出发：该快照的 Rust `translate` 只从函数和节起点沿直接分支证明代码，缺少跳转表、严格试探遍历和未证明 PAC 的拒绝门禁；其分类器也采用黑名单。原记录中，iPadOS 27.0.1 `launchd` 和 `dyld` 分别遗留了 Python 能证明可达的 15 条和 20 条 PAuth 指令，并报告 0 处保留，输出与 Python 不同。这个历史发现不能概括为最终合并的 PR #65：之后的 `0c54417c955118b0bd21f34b6e79c9495d187dfa` 已加入 CFG、指令边界和 EL1 无浮点等修复，PR #67 又加入 XNU 12377 接口及 15 项异常往返门禁。本次整合以包含这些修复的 `b6c39fa4ea88124a2573a743f982a56046ba0756` 为基线，保留上述主线实现与历史证据，原 PR #66 对照 JSON 也保持原字节。 随后并入包含 PR #68 的主线 `49a564facd4ed5abdd25d62a0408c0425d009442`，其线程补丁、host 生命周期测试和 CI 原样保留；这次源码整合没有为新线程布局补充完整内核构建或启动资格。

修正方法是不再手写解码器：

- **原 PR 的判定表与扫描记录**（[`crates/sosetta-tables/`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-tables)）：所提交的表头记录 Capstone 5.0.6、LLVM 18.1.3、扫描器及表体摘要，并记录其历史全 2³² 指令字扫描的类别、操作数形式、独占序列角色、PAuth 助记符、寄存器写集合和目标判定，以及字段渲染不一致计数为 0。[`sosetta-core/tables/`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-core/tables) 是该 PR 保留的约简决策图，合计约 0.7 MiB 文本。**本轮未重跑 2³² 扫描，也未重生成这些表**；本轮核对固定来源、表内一致性及选定夹具。历史表头不能代替重新执行生成器，当前提交的扫描器与生成时的完整构建选项、输入和执行细节也未在本轮逐项复现。
- **忠实移植**：`image.rs`（`arm64_lowering/macho.py`）、`entries.rs`（`zeta_macho_entries.py`）、`roots.rs` 与 `proof.rs`（`zeta_userland_code.py` 的根、unwind/LSDA、链式修复目标、跳转表钳位、遍历顺序与各级根）。遍历用与 Python 相同的后进先出顺序，因为严格遍历在函数边界处的判定与访问顺序有关。

结果（[sosetta-riir-equivalence-20261202.json](evidence/sosetta-riir-equivalence-20261202.json)）：在 6 个真实输入（iPadOS 27.0.1 `launchd`/`dyld`、macOS 27 两个通用切片里的 `launchd`/`dyld`）上，Rust 证明与 Python 证明**逐项相同**：每个已证明指令的地址和证据等级、每个跳转表数据字、各级根的接受数与被拒绝根列表、异常计数，耗时约 0.01–0.06 s，对 Python 的 0.5–1.2 s。

在这个证明之上，第一阶段（`stage1.rs`，移植 `rewrite-zeta-userland.py` 的门禁与 `pipeline.rewrite_userland`）与第二阶段（`stage2.rs`，移植 `translate.py` 的分类、规则、跳岛池、独占序列分析与写回）使用对应的 Rust 实现。原 PR #66 记录的 4 个真实输入 × 是否共享 helper 的 8 次转译，输出与 Python 逐字节相同，报告的差异限定在 `/sosetta/decoder` 来源元数据。**这 8 份报告的 `lowered` 全部为空**，因此它们证明的是这些输入上的代码证明、第一阶段和完整输出一致性，不能单独证明第二阶段实际发射跳岛或共享 helper。新 CLI 使用 `stage1`/`stage2`；旧 `translate.rs` 已从构建路径退役。CLI 的可用选项及单文件发布合同应分别检查，不把此证据扩展为所有 Python 子命令、选项和退出行为完全等价。

原 PR #66 的逐字参考核对覆盖 PAuth 候选与 HINT 合计 4,249,747 个字、`rules.py` 分派的 11 族共 25,201,764 个字，以及系统指令类的全部 2²² 个字；固定摘要继续作为回归 oracle。规则按 Python 拒绝额外的 `CNTPCTSS_EL0` 下沉，编码器拒绝位域宽度回绕及超范围分支。目标描述（`target.rs`）按 `target.py` 校验 `AT_HWCAP` 与两种核心 ID 寄存器交集，判定表只与生成它们的同一目标摘要使用。`sosetta lower` 逐行输出每个字的下沉、跳岛和共享 helper，供调用方比较。

### PR #66 整合后的回归合同

本次主机验证分为两个源码绑定的轮次，见 [整合验证摘要](evidence/sosetta-pr66-integration-20261202.json)：validation04 的默认工作区 47 项及独立全量 PAuth 1 项均通过；随后独立审查发现旧 CLI 清理目录替换竞态，修复后的 validation05 单独通过 **17 个 CLI 测试**。两轮间仅 CLI 的两个文件改变，其余 core、runtime、pipeline 测试和构建输入逐字节未变，因此最终源码组合覆盖 **52 个默认测试方法，加上独立全量 PAuth 1 项**；这不是声称重跑了一次 52 项工作区测试。softfloat 静态库的相关成员未发现 FP/SIMD 指令，Mach-O 产物的 8,935 条指令同样为 0 条 FP/SIMD，外部未定义符号仅为既有允许的 `_bzero` 和 `_memcpy`。原增量摘要失败、原报告来源差异失败及修复前通过的 47 项记录均保留，各自绑定原源码，不被改写成修复后资格。

[`pipeline_parity.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/pipeline_parity.rs) 读取 [6 个冻结的合成 Mach-O 夹具](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/corpus/sosetta_riir_stage2_parity.json)。这些输入由仓库现有 `signed_fixture` 构造，包含实际 inline、独立跳岛、30 处 `FJCVTZS` 共用一个 helper、跨直接调用的独占状态、未解析返回导致的全局跳岛阻断，以及跳过数据字、可达未知字和越界分支。四个接受用例比较全部输出字节及报告，两个拒绝用例要求 Rust 同样拒绝；含保留指令的用例还必须在 `retained=reject` 时拒绝。

冻结 oracle 使用未修改的 `b6c39fa4` Python 流水线、Capstone 5.0.6 和实际 LLVM 19.1.7；Rust 判定表的历史生成器为 Capstone 5.0.6 / LLVM 18.1.3。测试分别固定完整 Python decoder 对象（含 LLVM 二进制摘要）和 Rust decoder 对象（含 scanner、walk 与 target 表摘要），只在**预期报告**中替换这一个来源字段，然后比较其余完整报告；输出字节、证明摘要及任何算法字段均不忽略。这是 6 个固定输入的等价检查，没有宣称两个 LLVM 版本在全指令空间中等价。重生成入口 `scripts/sosetta_checks/freeze_stage2_parity.py` 校验参考源与固定提交一致并拒绝覆盖已有夹具；它依赖 Python 转译器，已随其退役删除，可在 git 历史中取用。

共享的 `Lowering::words`、`Body` 和编码结果通过 `Result` 传播错误。无效公开长度、容量溢出、未定义或重复标签、编码失败均拒绝，不能夹短后继续，也不能把编码错误改成 `NOP`。静态流水线、CLI 和运行时调用方均先验证；JIT 的拒绝测试要求真实 code、pool 及 helper 表不被发布或消耗。Python 规则本来定义的空操作仍保持原语义。保留主线的零硬件 FP/SIMD、无新增运行时未定义符号门禁，并分别执行 softfloat 静态库与 Mach-O 构建检查。

JSON 仍是该工具所需的整数 JSON 子集：字符串接受合法代理对，拒绝孤立代理、原始控制字符和错误十六进制转义；数值拒绝前导零及不完整整数。CLI 的 `translate` 要求 output/report 为两个不同且尚不存在的目标，翻译前检查双方路径，分别在同一文件系统的私有暂存目录完成写入、权限设置与同步，再用不可覆盖的发布操作提交。**只有这项双文件发布后端要求 Linux 和已挂载的 `/proc/self/fd`**，其他 CLI 功能和 Rust 库未因此整体限定 Linux。发布、回滚认领和清理绑定仍持有的目标父目录与暂存目录描述符，成功声明前复核可见的父目录名称。普通失败撤回本次已发布文件，外部替换或恢复内容保留并报告位置；权限错误向上传播。程序不再按可替换的外部目录名执行 `rmdir`，所以正常成功和普通失败都可能保留原空 `0700` 暂存目录，有恢复内容时继续保留。五个确定性回归覆盖清理前、写入失败、link 源、回滚认领和目标父目录的替换。这是普通执行成功/失败的成对发布合同，不是跨进程崩溃的双路径原子事务。 本合同不覆盖同UID主体恶意修改私有暂存目录内部条目的情况；外部目录名称替换是本轮回归明确覆盖的情形。

SHA-256 分块更新保留尚未凑满 64 字节的缓冲前缀。新增的分块回归使用独立 Python `hashlib` 的 12 个固定输入摘要，覆盖全部两段切点、连续小片段、边界长度和空更新；PAuth、系统分类及规则的原有参考摘要不变。

PAuth 快速与全量门禁明确分开：默认工作区测试仍枚举全部候选并核候选摘要，但逐字结果使用固定步长抽样；全量结果检查为显式 ignored 测试，由 CI 单独执行。不能把默认测试通过写成全量 PAuth 结果已通过：

```sh
cargo test --manifest-path "$SOSETTA_ROOT/Cargo.toml" --workspace
cargo test --manifest-path "$SOSETTA_ROOT/Cargo.toml" --release -p sosetta-core --lib pauth::tests::pauth_lowering_matches_python_full -- --exact --ignored --nocapture
```

这些是主机测试与交叉构建门禁，不构成新 guest、XNU 内核、Darwin 用户空间或 TB371FC 物理机的运行验收。仍待完成的工作包括更广的 Python 夹具语料、签名代码等价核对、共享缓存路径的等价移植，以及将 `route_a_batch.py`、`sosetta_probe`、`sosetta_runtime/verify_rt.py` 等调用方迁到 Rust CLI。**`cache.rs` 保留旧主线引擎，尚未与 Python `cache.py` 等价**；本轮的 standalone 夹具不能用于宣称缓存路径已完成，Python 实现目前仍保留。（以上为 PR #66 整合时的状态；调用方迁移、`cache-audit` 等价移植和 Python 退役见下节。）

### Python 版退役（2026-12-02）

用户决定 Rust 完成后删除 Python 版，不保留薄包装。退役前依次完成：

- **调用方迁移。** `route_a_batch.py`、`sosetta_probe/run.py`、`hardware.py`、`replay.py` 与 `sosetta_runtime/verify_rt.py` 均经 [`sosetta_cli.py`](../scripts/sosetta_cli.py) 调用 Rust CLI，并以 `binding()` 记录二进制及其构建读取的全部源文件摘要；批处理的恢复身份随之改为该绑定。QEMU 差分探针在迁移前后的报告除绑定与输出路径外相同。
- **共享缓存审计等价移植。** `cache-audit` 由 [`cache_audit.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/cache_audit.rs) 与 [`dyld_cache.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/dyld_cache.rs) 实现，[`cache_corpus.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/cache_corpus.rs) 在 12 月 2 日迁移时回放 22 个合成缓存与 440 个变异，接受报告和拒绝结果均与 Python 参照一致。12 月 3 日的 DICE 与共享池所有权检查保留其中 458 个历史结果，对上述 4 个损坏元数据输入明确收紧为拒绝，历史语料 JSON 未改。同期，`cache-translate` 进一步改为共用严格 `Cache` / `build_image_proof`，删除独立的旧解析器与证明入口；这不把旧写入器的历史输出追认为当前完整模式验证。`Cache::open` 现经 `input.rs` 创建独立磁盘快照后只读映射，避免直接映射源 inode 时仍可能变化的底层字节；语料基础用例同时经快照路径审计，结果须与内存路径相同。
- **测试夹具冻结。** Python 测试曾翻译的全部夹具（混合跳岛、16 KiB 页、拥挤池、共享 helper、CMS 暂存、通用切片），原 `ExclusiveAnalysisTests` 的独占保留 CFG 形状（被调者建立后逃逸到调用者、四种未知间接转移、加载后落出代码、条件双路径、相互递归调用、CLREX/STXR 复位、无本地加载），以及 PACGA ABI 与签名策略覆盖，共 33 例，冻结在 [`sosetta_python_translation_cases.json`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/corpus/sosetta_python_translation_cases.json)。[`translation_cases.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/tests/translation_cases.rs) 要求 26 例输出字节和报告（除 `sosetta.decoder`）完全相同，7 例拒绝原文相同。冻结脚本 `scripts/sosetta_checks/freeze_translation_cases.py` 需要 Python 转译器，随之删除；夹具记录的参考提交 `acd7dd2f` 含该脚本的确切版本，另记录了 Capstone 与 LLVM 解码器身份。
- **签名变异对照。** 对 iPadOS 与 macOS `launchd` 的签名区做 178 个单字节变异：0 处输出字节差异，4 处 Rust 接受而 Python 拒绝。原因是 Rust 的 CodeDirectory 校验缺少重复槽位、团队标识、字符串与哈希槽重叠、严格 UTF-8 和 0x20600 链接签名检查；现已按 Python 的顺序和原文移植（UTF-8 失败的原文改为 `CodeDirectory identifier is not UTF-8`），四个变异均被拒绝。记录见 [sosetta-signature-mutations-20261202.json](evidence/sosetta-signature-mutations-20261202.json)。
- **其余测试的去向。** 目标档案的变异检查（单核加宽不扩大目标、`AT_HWCAP`/单核/声明各自拒绝修改）移入 `target.rs`；分类、规则策略、硬件探针的 ID 寄存器与边界矩阵检查保留在 [test_route_a_sosetta.py](../tests/test_route_a_sosetta.py)，改经新增的 `sosetta classify` 与 `sosetta lower` 调用 CLI；子缓存池选择由缓存语料的 `total_subcache_pool_bytes` 覆盖。编码器形式的 `llvm-mc` 反汇编检查随 Python 编码器删除：Rust 编码器与它在规则族全空间逐字相同，下沉序列的语义由 QEMU 差分探针执行核对。

删除的是 `scripts/sosetta/`、`scripts/sosetta.py` 与两份冻结脚本。路线 A 共用的 Python 等长流水线 `scripts/arm64_lowering/` 不属于 Sosetta，仍由 zeta、批处理、PACGA 与内核工具使用，保留。历史证据 JSON 中的 Python 命令与摘要保持原字节。

### RIIR 后核心能力升级：闭合消费者独占判据、多跨度零填充池与四级运行时分流（2026-12-02）

在完成 Python 转译器退役（[PR #69](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/69)）后，纯 Rust 工作区 [`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta) 默认启用 `PlanMode::PostRiir`，可通过 `--legacy-v1` 切换至参照规划模式 `PlanMode::ReferenceV1`；当前共享缓存的两个模式都执行严格 DICE 与 pool 所有权检查，收紧造成的历史报告差异另行精确记录。这一模式由 [PR #70](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/70) 引入（当时的公开摘要见 [sosetta-post-riir-20261202.json](evidence/sosetta-post-riir-20261202.json)，绑定该提交）；其中第 1、2 项在同日审查后改为下面的实现，原因与对照见 [sosetta-reservation-closure-20261202.json](evidence/sosetta-reservation-closure-20261202.json)。

1. **闭合消费者（closed store-exclusive）独占判据**（[`islands.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/islands.rs) `consumer_closure`，报告 `exclusive_state.mode = closed-consumers-v1`）：
   - **要守住的不变量**：跳岛会多执行指令，栈暂存型跳岛还会写内存；它落在“`LDXR` 建立保留 → `STXR` 消费这份保留”之间，可能让 `STXR` 永远失败。所以凡是某条 store-exclusive 之后还能消费的保留可能处于活跃状态的位置，都不放跳岛。
   - **前向分析不变**：`exclusive_live` 从每条 load-exclusive 出发沿已证明的边前进，得到活跃集合；保留离开这些边的地方（带着保留返回、未解析的调用或跳转、进入未证明代码）记为逃逸。参照规则下，只要有逃逸，整个映像都不放跳岛，因为保留可能出现在任何地方。
   - **新增反向闭包**：只有 store-exclusive（`STXR*`/`STLXR*`/`STXP`/`STLXP`，按固定位判定，不看应为 1 的 `Rt2`）会消费保留；`CLREX` 和产生异常的指令只会清掉它。对每条 store-exclusive 沿已证明的前驱边向后走，遇到 load-exclusive、另一条 store-exclusive 或清除指令就停。走过的区域不含以下任何一种位置时，这条 store-exclusive 是**闭合**的：
     - 入口：任何等级的声明根、试探过的根、已证明代码用 `ADR` 或 `ADRP+ADD` 形成的地址（`Proof::entries`），以及直接调用的目标；
     - 调用指令的下一条（被调者返回到这里）；
     - 所在函数里有证明未能解析的间接跳转（可能是进入该区域的跳转表）。
   - **为什么够用**：以上就是控制流不经已证明前驱而到达一条指令的全部途径。因此一条闭合的 store-exclusive 在监视器置位时执行，从置位它的那条 load-exclusive 起执行过的每条指令都在走过的区域里（从 store-exclusive 向后归纳：每条被执行的指令都是下一条的已证明前驱）。逃逸出去的保留不可能被闭合的 store-exclusive 消费。一个映像的 store-exclusive 全部闭合时，逃逸不再拦截活跃集合与这些区域之外的跳岛；只要有一条不闭合，就退回参照规则整映像拦截。
   - **真实 `dyld`**：iPadOS 27.0.1 与 macOS 27.3 的 `dyld` 各只有一条 store-exclusive，位于 libsyscall 的 `__getpid`（`ldxr; cbnz; stxr; ret`，缓存 pid 时不关心是否写成功）。它是闭合的，窗口内 2 条指令。提前返回处（iPadOS `0xcd4c`）仍作为逃逸列在报告里，但不再拦截：两份 `dyld` 各下沉 3 处跳岛（2 处 `CNTVCTSS_EL0`、1 处 `SB`，`36 B`），保留由 1,346 降到 **1,343 处**（iPadOS）、1,321 降到 **1,318 处**（macOS），`cdhash` 分别为 `3bad115c5b5351401605bc831e657c42c68979e5` 和 `5cde6f65e44ceac812b0c06c736f1391c9440fdb`，与 PR #70 的输出逐字节相同，`verify` 通过。
   - **为什么替换 PR #70 的调用图分析**：那套分析按“直接调用者的后续代码能否到达 `STXR`”来判断带保留的返回是否无害。它在四种形状下把跳岛放进了建立保留和消费保留之间，而参照规则都会拦住：辅助函数经间接调用返回保留；保留连续经过两层返回；经尾调用包装返回；提前返回的辅助函数经间接调用。四种形状都已写成单元测试，新判据下对应的 store-exclusive 均判为不闭合。调用图 SCC 计数、`reachable_under_live_exclusive`、`abandoned_early_exit_returns` 及其报告字段随之删除。
   - **跨映像**：单个映像的结论只覆盖提供的已证明代码（`external_store_exclusives_proven=false`）。[`route_a_batch.py`](../scripts/route_a_batch.py) 的域准入改为：批次里有跳岛、有逃逸、且有任一提供的映像存在不闭合的 store-exclusive 时拒绝；没有闭包结果的报告（`--legacy-v1`）按不闭合处理，即参照规则。未提供的映像始终不算合格。
   - **共享缓存**：`cache-audit` 对每个映像用它自己的闭包，并在报告根部给出覆盖全部受审映像的 `exclusive_domain`；逃逸与不闭合的 store-exclusive 同时存在时，整份规划改为不放跳岛后重做（`islands_planned=false`）。12 月 3 日，写入端 `cache-translate` 也先检查全部选中映像：域内有逃逸且有任一不闭合消费者时，全域禁止跳岛；此外继续保守执行每映像规则，有自身逃逸的映像不放跳岛。未提供映像的消费者仍不在证明范围内（`unaudited_images_qualified=false`）。
2. **多跨度零填充跳岛池**（`Allocator::with_spans`、`find_multi_section_pools` 及共享缓存审计池）：
   - 优先使用经过所有权检查的可执行段或子缓存映射尾部零填充，溢出或超出 `±128 MiB` 分支距离时再用其他跨度，并在跨度相距超过 128 MiB 时按需复制共享 helper（`all_helpers`）。所有跨度都有 16 B 前置警戒和 16 B 对齐；所有权收紧可以改变合成样本的历史池起点与容量。
   - **只取所有权检查允许的字节**。独立映像：常规可执行代码节结束处到同一段下一节之间的全零间隙。当前共享缓存审计只取同一确切 segment 内、且没有其他 segment／section／header／已知 metadata 覆盖的这种间隙；映像之间的全零间隙不再仅凭两端存在映像而准入。共享尾池位于全部 image 自有范围和已知 cache metadata 之后。`cache-translate` 保持 tail-only，没有使用审计的其他跨度。2026-12-03 上游审计扩大 inter-image 池的结果保留为版本绑定的历史记录，不代表整合后仍准入同样的规划。
   - **为什么收紧**：PR #70 还会取代码节内部结尾的零字节，以及共享缓存可执行映射里不属于任何映像段的零字节。节内的零字节是节的内容，值为零的字面量或表尾与填充无法区分，这里也没有跟踪代码读取了什么。共享缓存的可执行映射里另有缓存自己的头、字符串池和哈希表，空槽就是零，这里没有解析它们。PR #70 的记录里没有任何真实共享缓存的结果；四个真实独立输入在修改前后都只有 1 个跨度（段尾池）。真实缓存的布局证实了这个顾虑：34 个 stub 子缓存的可执行映射整个是缓存自己的代码，主文件的映射是头和表，第一个映像之前的范围里有 8,246,365 个非零字节。
3. **编译期与零浮点 EL1 运行时的四级 `RuntimeTier` 严密分流契约**（[`runtime_tier.rs`](https://github.com/cyjin-yl/sosetta/blob/v0.6.0/crates/sosetta-core/src/runtime_tier.rs)）：
   - 将每个保留站点按编码与保留原因精确归入 `tier2_jit_eligible`（池满/超分支距离溢出）、`tier1_emulate_only`（由零浮点 `libsosetta_rt.a` EL1 陷阱仿真器逐位实现，如 `dyld` 的 144 处 `SHA512` + 3 处 `DIT` 共 **147 处**）、`exclusive_blocked`（独占区间内阻断跳岛）与 `architectural_unlowerable`（硬件安全/专有指令，如 `dyld` 的 26 处 `MTE` + 540 处 `S1POE2` + 630 处 `IMPLEMENTATION_DEFINED` 共 **1,196 处**），并通过单测逐编码对照 `sosetta_rt::emulate`（`FEAT_ALL & !FEAT_FCMA`）。
4. **XNU 12377 `struct machine_thread` 目标布局零偏移核验**：
   - 针对普通 arm64 的 `release`（`256 B`）、`xnupost`（`280 B`）与 `sched_hygiene_xnupost`（`320 B`）三套配置核验 `sosetta_virt_pstate` 恰好落入 `arm_machine_thread_flags` 后的既有 4 字节尾填充（偏移 `252` / `276` / `316`），结构体总大小、8 字节对齐及 `upcb`/`uneon`/`kstackptr`/`CpuDatap`/`preemption_count`/`reserved14`/`reserved15` 偏移 100% 不变；零浮点 Mach-O `libsosetta_rt.a`（`8,935` 条指令、`0` 条 FP/SIMD）与裸机 `sosetta-el1-probe`（QEMU `10.0.13` `cortex-a55`/`cortex-a76` **15/15 通过**）同步复核通过。本轮物理 `TB371FC` 处于离线状态，未执行新的真机运行或完整 XNU 重建启动（`physical_tb371fc_verified=false`、`xnu_kernel_boot_verified=false`、`os_boot_verified=false`、`apple_userspace_verified=false`）。

## 下一步与待交接项（2026-12-04）

1. **完整缓存已经离线生成，真实消费者仍待运行。** 全部 78 文件、4,654 映像、362,125 页已由新回执独立验收。两份变体保留原有 FIPS 失败，不能记成自检通过；需要确定真实启动选择和调用的库、有效输入及消费者行为。1,509,280 处 retained 也必须依据实际能力分支或已验证的 runtime 处理，不能由目录完整推定可执行。
2. **当前线程状态、严格构建身份及逐字提取的 `status.c` / `sleh.c` Rust FFI 异常往返已取证，完整 XNU 调度器下的用户态异常仍待联调。** headers、149 项 assym 定义、受影响 C/汇编和 archive 索引已刷新；修正后的板级候选通过实际准入并完成新集合/PID1 回放。新增 [`route_a_sosetta_mthread_probe`](../scripts/route_a_sosetta_mthread_probe/) 从锁定 XNU `12377.121.6` 与当前补丁逐字提取 `struct machine_thread`、`status.c`（`machine_thread_state_initialize` / `machine_thread_dup`）及 `sleh.c` FFI 异常/对齐分发代码，链接零浮点 `libsosetta_rt.a`（EL1 C/Rust `.text` 0 条 FP/SIMD、0 个旧全局表符号），在 `qemu-tb371fc` `11.1.3`（`cortex-a77`）与上游 QEMU（`cortex-a76`、`cortex-a55`）开启 4 KiB Stage-1 MMU 实跑 **22 / 22 全部通过**（含 `EC=0x00`/`0x18`/`0x21` 往返、4 类 Stage-1 `EFAULT`、145 次 `TPIDR_EL1` 切换与 65 个页对齐碰撞线程零驱逐），并同步升级 [`sosetta-el1-probe`](https://github.com/cyjin-yl/sosetta/tree/v0.6.0/crates/sosetta-el1-probe) 为 65 线程 `TPIDR_EL1` 实现（三核 **15 / 15 通过**）及补充物理 `TB371FC` 三簇 EL0 `DIT`/`SSBS` **24 / 24 `SIGILL`** 实机取证，详见 [每线程 `sleh.c` / `status.c` 验证说明](sosetta-xnu-mthread-sleh-probe-20261204.md) 与 [证据回执](evidence/sosetta-xnu-mthread-sleh-probe-20261204.json)。完整 XNU 调度器下的多进程用户态异常执行仍未验证（`full_xnu_scheduler_boot_verified=false`）。
3. **macOS 使用自己的输入与内核。** 独立 `macosx` bootstrap 已链接；后续另从自己的编译配方重编 3 个对象、链接真实 PACGA/Rust FFI，并通过严格复合 ABI 身份检查，见 [补链回执](evidence/route-a-macos-runtime-link-20261204.json)。source-CoreCrypto POST/PRNG、平台 providers、新异常路径和完整 shared cache/root 仍须接续。macOS standalone `launchd`/`dyld` 的离线证据不等于完整缓存验证，也不能由本轮 iPadOS 全量产物替代。
4. **stub 写入与重复处理缺口已关闭，严格代码资格继续保留。** 34 个 stub 文件的 10,044 个认证入口已改为普通入口，并由独立验收器重建全部字节；第二次转换成功且新增改写为零。RX、16 字节对齐、全部映像和元数据所有权仍是硬约束。一个未证明的 `LDRAB` 形字按显式选项保持原样；无该选项的严格拒绝不能被改成“零未证明 PAC”。
5. **剩余 pool/独占路径按当前报告计数。** 当前 writer 仍是所有权受保护的 tail-only 池；全量结果有 1,432 个跳岛、30,408 B 用量、5 处 exclusive 阻断及 267 处 Tier 2 候选。旧 `.07` 和 `.73` 的池满记录保留为历史，当前未发射项应从新报告定位。2026-12-05 起写入端允许相邻文本子缓存借用剩余池空间：同样 4,652 个映像的写入中 `.05` 借给 `.07` 266 个岛，`island_pool_exhausted` 由 266 降为 0（见上文“相邻文本子缓存之间借用池空间”）；2026-12-09 的完整 4,654 映像重取中 Tier 2 候选为 0（`.71` 另借给 `.73` 1 个岛），剩下 1,685 处 Tier 1 仿真与 5 处 exclusive 阻断。固定 Python prover 的旧入口预算不再是已退役写入路径的当前运行阻塞。
6. **系统启动验收从实际 Apple 程序开始。** 单文件 `SB`/`ECV` 下沉和 Python 版退役已完成；现在需要匹配的 loader、信任条目、pager、shared region 和普通指针 ABI，实际进入 Apple dyld/launchd 并定位首个失败点。物理设备、桌面和整机硬件仍各有独立关口，见 [macOS 启动缺口](ROUTE_A_MACOS_BOOT_GAPS.md)。
