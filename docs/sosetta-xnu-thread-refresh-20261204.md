# Sosetta 每线程状态：真实 XNU 增量重编译

本轮把当前 `route-a-sosetta-rust-ffi-12377.patch` 的每线程字段、生命周期与异常入口编进了真实 XNU 对象，并完成普通 ARM64 内核链接。它补上的是旧 #67 链接与后续 #68 源码之间的验证缺口；构建方式仍然是 **iOS 保留对象集的增量重编译**，不等于 macOS 全量构建。

原始 Apple 文件、生成内核、完整编译日志和运行目录保存在仓库外。可公开结果见 [本轮证据摘要](evidence/sosetta-xnu-thread-refresh-20261204.json)。

## 已完成的构建

| 产物 | 实际工作 | 结果 |
| --- | --- | --- |
| Rust Mach-O 库 | 从固定 `212aab580c1f8f50c62fce6bbf7daf63c1b64d8d` 源码重新构建 | 74,304 字节；8,935 条指令；无 FP/SIMD 指令；仅 `_bzero`、`_memcpy` 外部依赖 |
| 通用 XNU 增量链接 | 新 `status.c`、`sleh.c`、`locore.s`、当前线程头文件和 Rust 库 | 21,975,696 字节；链接成功，零未定义符号 |
| TB371FC native 增量链接 | 保留已验证板级链接中的 GICv3、平台、IOStorage 和 owner-root 对象，更新同一组 XNU 对象及 Rust 库 | 22,979,360 字节；链接成功，零未定义符号 |

两种内核都具有普通 `ARM64_ALL` 子类型。链接映射确认 `sosetta_rt.o` 与 `sosetta_core.o` 通过正常 archive 索引查找载入，没有对 Rust 库使用 `force_load`。`_sosetta_rt_emulate_rs`、`_sosetta_rt_emulate_align_rs`、`_route_a_pacga_abi_v1` 都有唯一已定义符号；旧共享 `_route_a_sosetta_vstate` 表不在新内核中。

## 如何排除旧头文件和旧 assym

执行器先校验五份原始 XNU 源文件摘要，再在独立目录应用 PACGA、当前 Rust FFI 补丁，板级配置另外应用已存在的 native GICv3 补丁。旧源树和旧构建目录只读。

它用保留的真实 clang 编译命令重新生成两份 assym：第一份使用基线头文件，逐字核对原构建的 `assym.s`；第二份使用新线程头文件。两次都有 **149 个定义，全部相同**。这与新 `uint32_t` 字段使用旧尾部填充的布局结论一致，允许继续使用这些未受布局影响的保留对象。

三份目标文件随后重新编译。C 依赖文件必须明确包含新 `osfmk/arm/thread.h`，不得包含旧线程头文件；`locore` 必须包含新生成的 `assym.s`。线程创建/exec 重置与 dup 的两位复制逻辑由新 `status.o` 提供，不沿用 #67 的生命周期对象。

这项检查证明本次目标配置的增量链接一致性。它没有把保留对象重编译成 macOS 对象，也没有把局部头文件检查说成全量构建。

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

## 验证边界

当前记录分别保留通用链接、板级 native 链接、provider 集合、模拟设备执行的状态。原有 owned PID 1 位于 `/sbin/launchd`，其内容是项目自写静态测试程序；这个路径名不能证明 Apple `launchd` 已执行。

专用 PACGA 返回观察器还绑定了旧链接中三个包含相对 BL 的字节摘要。本轮 `sleh` 新布局改变了调用位移；旧的完整寄存器链 proof 不能套用到新内核。使用通用 fileset adapter 的真实串口观察也不等于该专用 proof。

仍需分别验证 Rust FFI 的实际异常路径、DIT/SSBS 的线程运行与生命周期、完整 Apple dyld/launchd/shared-cache 链、macOS 独立内核和真机启动。不能据增量链接结果更改这些阶段的 verified 状态。
