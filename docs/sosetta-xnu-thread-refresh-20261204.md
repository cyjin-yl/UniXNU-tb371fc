# Sosetta 每线程状态：真实 XNU 增量重编译

本轮把当前 `route-a-sosetta-rust-ffi-12377.patch` 的每线程字段、生命周期与异常入口编进了真实 XNU 对象，完成普通 ARM64 内核链接，并让新板级集合在 TB371FC QEMU 中运行了原签名的自写 PID 1。它补上的是旧 #67 链接与后续 #68 源码之间的验证缺口；构建方式仍然是 **iOS 保留对象集的增量重编译**，不等于 macOS 全量构建。

原始 Apple 文件、生成内核、完整编译日志和运行目录保存在仓库外。可公开结果见 [本轮证据摘要](evidence/sosetta-xnu-thread-refresh-20261204.json)。

后续严格合同复核发现，本页首轮 generic/native 候选的 PACGA 描述符误用了单个头文件摘要，不能通过 `pacga.runtime_kernel()`。原链接与 40 条心跳记录保持原样；修复后的新内核、真实正负例和独立回放见 [PACGA 身份修复](sosetta-pacga-runtime-identity-fix-20261204.md)。不能把本页旧 SHA 的回放归入新候选。

## 已完成的构建

| 产物 | 实际工作 | 结果 |
| --- | --- | --- |
| Rust Mach-O 库 | 从固定 `212aab580c1f8f50c62fce6bbf7daf63c1b64d8d` 源码重新构建 | 74,304 字节；8,935 条指令；无 FP/SIMD 指令；仅 `_bzero`、`_memcpy` 外部依赖 |
| 通用 XNU 增量链接 | 新 `status.c`、`sleh.c`、`locore.s`、当前线程头文件和 Rust 库 | 21,975,696 字节；链接成功，零未定义符号 |
| TB371FC native 增量链接 | 保留已验证板级链接中的 GICv3、平台、IOStorage 和 owner-root 对象，更新同一组 XNU 对象及 Rust 库 | 22,979,360 字节；链接成功，零未定义符号 |
| 新 provider 集合与 RAM image | 重新计算绑定，严格转换、校验最终 HMAC，再运行 DarwinBoot copy loop | 集合和 RAM image 均为 95,059,968 字节；匹配与加载完成 |
| 本次新内核的 QEMU 执行 | 原签名自写 PID 1、只读 APFS root、原 owner manifest 与 trust cache | 实际输出 PID 1、54-case 完成行和 40 条 PID 1 heartbeat |

两种内核都具有普通 `ARM64_ALL` 子类型。链接映射确认 `sosetta_rt.o` 与 `sosetta_core.o` 通过正常 archive 索引查找载入，没有对 Rust 库使用 `force_load`。`_sosetta_rt_emulate_rs`、`_sosetta_rt_emulate_align_rs`、`_route_a_pacga_abi_v1` 都有唯一已定义符号；旧共享 `_route_a_sosetta_vstate` 表不在新内核中。

## 如何排除旧头文件和旧 assym

执行器先校验五份原始 XNU 源文件摘要，再在独立目录应用 PACGA、当前 Rust FFI 补丁，板级配置另外应用已存在的 native GICv3 补丁。旧源树和旧构建目录只读。

它用保留的真实 clang 编译命令重新生成两份 assym：第一份使用基线头文件，逐字核对原构建的 `assym.s`；第二份使用新线程头文件。两次都有 **149 个定义，全部相同**。这与新 `uint32_t` 字段使用旧尾部填充的布局结论一致，允许继续使用这些未受布局影响的保留对象。

三份目标文件随后重新编译。C 依赖文件必须明确包含新 `osfmk/arm/thread.h`，不得包含旧线程头文件；`locore` 必须包含新生成的 `assym.s`。线程创建/exec 重置与 dup 的两位复制逻辑由新 `status.o` 提供，不沿用 #67 的生命周期对象。

这项检查证明本次目标配置的增量链接一致性。它没有把保留对象重编译成 macOS 对象，也没有把局部头文件检查说成全量构建。

## 新集合与真实 owned PID 1 回放

集合重新映射耗时 243.78 秒，峰值 RSS 为 1,643,450,368 字节，低于 6 GiB 地址空间限额。严格 emitter 的选定依赖闭包有 23 项，未解析引用为零；137,576 个链指针位置最终使用普通指针，认证位置剩余数为零。9 个 IOStorageFamily import 均已绑定，190 个 provider vtable 槽完成检查，没有增加转换根或生成诊断 stub。原生内核和保留 corecrypto 的最终 HMAC 均已重新校验。

匹配器同时保留了被拒候选的冲突计数；“映射完成”指选定闭包可以严格发射，不表示所有原始函数都一一匹配。新集合 SHA-256 为 `f510436e9e01b5732cf22ffe253b7df283aef78990d94ccb504c2091716bc3e3`，实际 RAM image 为 `4974c65e77adfa417721f1cb760ddbd1a895188b93cdf65c0451820ccafb91aa`。

随后使用该新集合运行现有 TB371FC 模型。RAM 配置为 896 MiB，模型含 8 个 CPU，本轮启动 CPU 为 1；时钟保持 `instruction-4ns`。原签名静态程序、只读 root、trust cache 和 owner manifest 都未修改。真实串口包括：

```text
ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001
ROUTE_A_PACGA_EL0_COMPLETED cases=0x0000000000000036
ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001
```

原始串口摘要与计数已独立复核：PID 输出为 1，程序报告的完成数为 54，随后 40 条 heartbeat 的 PID 全部为 1。这里记录的是原签名自写程序的实际输出，**没有把完成行升级为 54 条完整寄存器返回链 proof**，也没有宣称新 Rust 异常路径或 DIT/SSBS 线程隔离已经执行验证。

300 秒观察窗口结束后，QEMU 经 SIGTERM 正常退出，退出码为 0，已回收；含清理的实际耗时为 301.233042 秒。外层驱动耗时 350.21 秒，未留下所属子进程。预检冻结了 413 个文件，驱动和 adapter 的事后输入复核均未发现变化。

通用 adapter 仍保留 `failed`、退出码 `1`：它等待的 panic debugger 断点没有在窗口内完成，具体状态为 `EntryError: entry observation timed out`，`debugger_entry_observed=false`。本轮没有把这个诊断状态改为成功。新的已观察结论单列为 `current_incremental_xnu_reached_owned_static_pid1_in_qemu=true`；完整 Apple 系统、Apple userspace 和真机状态继续为 false。

## 保留的失败

第一次执行的真实 clang `genassym` 已成功，但执行器只接受标签与 `.ascii` 分行的拼写。实际 clang 把两者写在同一行，解析器拒绝，未继续链接。已增加同一行/分行等价、空输出拒绝、重复定义拒绝三项回归。

第二次完成了重新生成、三份目标文件和内核链接，随后因为执行器预设的 `llvm-nm` 路径不存在而停止。使用已安装的 `/usr/bin/llvm-nm` 独立完成了该产物的符号校验，原失败报告仍保留。正式执行器通过可解析的工具路径运行；TB371FC native 构建使用正式执行器一次完成全部步骤。

Darwin archive 的 `__.SYMDEF SORTED` 全局排序修复独立验证：原实现只对单个成员内部排序，跨成员的正常二分查找会漏符号；当前构建库与真实链接共同验证了修复后的查找路径。

## 重现命令

这些命令要求已经保留的 Route A `12377.121.6` iOS 构建目录、原始链接配方及原始系统输入。所有输出目录必须在源码仓库外且尚不存在。构建进程应位于可见的前台会话中。

```sh
python3 scripts/sosetta_runtime/build_macho_rt.py \
  --output "$RUN/runtime" --jobs 1

python3 scripts/refresh_route_a_sosetta_kernel.py \
  --retained-build "$XNU_BUILD" \
  --link-recipe "$BOARD_BASE/native-owner003/link.json" \
  --runtime-archive "$RUN/runtime/libsosetta_rt.a" \
  --source-root "$REPO" \
  --source-commit 212aab580c1f8f50c62fce6bbf7daf63c1b64d8d \
  --native-gicv3 --output "$RUN/board"
```

`XNU_BUILD` 是带有 `.cache/xnu-work`、真实 `.o.json` 和生成头文件的保留构建根；`BOARD_BASE` 是包含 `native-owner003` 的已验证板级运行根。执行器按真实 filelist 唯一替换 `status.o`、`sleh.o`、`locore.o`，记录其余对象的摘要，不自行拼造链接标志。

通用增量链接可使用原 `link-reconstruction.json`，不传 `--native-gicv3`。通用产物没有已验证板级集合的全部接入条件，不能直接拿它替换板级启动输入。

重新构建 provider 集合时，使用严格匹配器重新计算新内核映射：

```sh
python3 scripts/refresh_route_a_sosetta_fileset.py \
  --source-root "$REPO" \
  --source-commit 212aab580c1f8f50c62fce6bbf7daf63c1b64d8d \
  --native-report "$RUN/board/report.json" \
  --kernelcache "$PROVIDER_CACHE" \
  --reference "$REFERENCE_WORK/attempt005/comparison.chained.macho" \
  --additional-reference "$REFERENCE_WORK/mac27-reference001/kernelcache.release.mac16j.raw" \
  --xnuprelink "$REFERENCE_WORK/upstream-apfs023" \
  --native-provider-contract "$BOARD_BASE/iostorage-emitter004/provider-imports001.json" \
  --loader-sources "$LOADER_SOURCES" \
  --output "$RUN/collection"
```

该步骤固定原始输入摘要，执行原有代码边界、CFG、provider import、普通指针、最终 FIPS HMAC 和 DarwinBoot copy-loop 检查。失败时保存实际原因，不写通过的候选产物。内存上限默认 6 GiB，应与大型 shared-cache 转换错峰。

本轮通用 adapter 的调用方式如下。签名探针的完整原始身份位于证据摘要，不重新生成签名，也不读取签名私钥。输出目录必须是新的目录。

```sh
env LD_LIBRARY_PATH="$QEMU_LIBRARY_DIR" PYTHONDONTWRITEBYTECODE=1 \
  "$PYTHON" -B -u "$RUN/collection/source/scripts/probe_route_a_fileset_entry.py" \
  --machine tb371fc --tb371fc-native-devices \
  --tb371fc-memory-profile 896m --clock-mode instruction-4ns \
  --userspace-window --timeout 300 \
  --kernel "$RUN/collection/kernelcache.plain.macho" \
  --loaded-image "$RUN/collection/ordinary-loader/kernel.load.bin" \
  --loader-report "$RUN/collection/ordinary-loader/report.json" \
  --seed-file "$SEED" --ufs-lun0 "$SIGNED_PROBE_ROOT" \
  --trust-cache "$TRUST_CACHE" --owner-root-manifest "$OWNER_MANIFEST" \
  --clang "$CLANG" --linker "$LINKER" --objcopy "$OBJCOPY" --qemu "$QEMU" \
  --command-line="-v serial=3 debug=0x14e rd=ufs0 native-ufs-apfs-root=1 launchdsuffix=release offline-apfs-load=1 armcpu-skip-gic=1" \
  --output "$RUN/boot"
```

这个通用诊断命令的退出码需要结合其 debugger 目的与实际串口解释；本轮原始退出码和失败原因已经单独保留，不能把非零退出码静默改写。

## 验证边界

当前记录分别保留通用链接、板级 native 链接、provider 集合、模拟设备执行的状态。原有 owned PID 1 位于 `/sbin/launchd`，其内容是项目自写静态测试程序；这个路径名不能证明 Apple `launchd` 已执行。

专用 PACGA 返回观察器还绑定了旧链接中三个包含相对 BL 的字节摘要。本轮 `sleh` 新布局改变了调用位移；旧的完整寄存器链 proof 不能套用到新内核。使用通用 fileset adapter 的真实串口观察也不等于该专用 proof。

后续已由 [每线程 `machine_thread` + `status.c` / `sleh.c` Rust FFI 异常往返验证](sosetta-xnu-mthread-sleh-probe-20261204.md)（[回执](evidence/sosetta-xnu-mthread-sleh-probe-20261204.json)）从同一锁定 XNU `12377.121.6` 与当前补丁逐字提取 `status.c` / `sleh.c` 代码链接零浮点 `libsosetta_rt.a`，在 `cortex-a77` / `cortex-a76` / `cortex-a55` 上完成 22 / 22 项 EL0t↔EL1 异常往返与 65 碰撞线程生命周期验证；完整 XNU 调度器下的多进程异常触发、完整 Apple dyld/launchd/shared-cache 链、macOS 独立内核和真机启动仍需分别验证，不能混同更改这些阶段的 verified 状态。
