# 普通 ARM64 的 fileset 原生内核输入

当前 CoreCrypto/PACGA 候选可以执行到 Image4 接口缺失的真实 panic。接入原厂
Image4/AMFI 前，原生内核需要提供链接器生成的地址重定位信息，后续才能在保留
provider 的 fileset 中移动内核各段。本次补齐这个实际输入步骤。

## 已接入的实现

`scripts/relink_route_a_fileset.py` 复用成功 CoreCrypto 构建中的真实对象、archive、
有序 filelist、编译器和链接环境，只把输出改到新目录并添加：

```text
-Wl,-kernel
-Wl,-add_split_seg_info
-Wl,-fixup_chains
```

Apple XNU 12377 的 [`MakeInc.def`](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/makedefs/MakeInc.def)
只在 arm64e/x86_64 的 kernel flags 中启用前两个选项；原有普通 arm64 候选没有
`LC_SEGMENT_SPLIT_INFO` 或 `LC_DYLD_CHAINED_FIXUPS`。本轮实际小样本确认：前两个
选项只生成 split-segment，显式 `-fixup_chains` 才同时生成 chained fixups。

输出保留普通 ARM64 / subtype 0，指针格式是 `DYLD_CHAINED_PTR_64_OFFSET`（6）。
`scripts/route_a_fileset_native.py` 读取其 36 位目标偏移、high8 和 12 位 next，按
四字节步长遍历，拒绝 bind、非零保留位、越页、未对齐、重复或截断的链；沿用仓库
已有的 Mach-O 几何检查。字段语义来自固定 Apple dyld 的
[`fixup-chains.h`](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/fixup-chains.h)。

这里的页边界约束针对**链节点起点**。Apple ld64 的
[`OutputFile::buildChainedFixupInfo`](https://github.com/apple-oss-distributions/ld64/blob/f60a74eaa2c99585de1dc0f2820e7a9f8aaf522c/src/ld/OutputFile.cpp)
明确允许 kernel/kext 的八字节指针横跨四 KiB 页边界，只对 dyld page-in 输出拒绝
该形式。真实候选有 25 个这样的节点：本读入器允许节点的字节跨页，但全部八字节
必须仍由同一段的文件内容覆盖，next 的下一个起点必须留在本链页中。这不表示
此类指针获得用户态 pager 的逐页加载资格。

重链接前后复核原构建输入，并调用已有 `verify_link_contract` 重新核对对象顺序、
bootstrap/PACGA 替换、链接配方和来源。独立 checkout 中六个 PACGA 验证器文件的
路径变化必须匹配原报告中的大小和 SHA-256；不改变原来的来源清单或准入规则。

## 复用 XnuPrelink

采用 [`UniXNU/XnuPrelink`](https://github.com/UniXNU/XnuPrelink/tree/34c80648e10bb08c13c44502e165fab37342049f)
的既有 `Image.fixups` 返回约定及 `fileset_layout.split_references` /
`relocate_native` 实现。该固定版本只接收格式 7 和 8，因此提供
[`xnuprelink-native-arm64-offset.patch`](../patches/xnuprelink-native-arm64-offset.patch)，
增加格式 6 的解码；其余两类解码路径保持原有语义。

| 来源 | 固定标识 |
| --- | --- |
| XnuPrelink commit | `34c80648e10bb08c13c44502e165fab37342049f` |
| 原始 `kc_image.py` SHA-256 | `2a2561308b27ace4e21dd4e45924bdeca937ee13047b7c6fd5ce580018f68747` |
| 应用补丁后 SHA-256 | `0827ad4e5eabcfeca74aa8606cbc1e0cd56dfba577be0334b662c930b11355c5` |
| 原始 `fileset_layout.py` SHA-256 | `85e23971aab0342896ead15069ae309272f5a08bcfa21a68e599ff3b5e672151` |
| 许可证 | [BSD-2-Clause-Patent / 原始版权声明](licenses/XnuPrelink.txt) |

在固定版本的独立 XnuPrelink checkout 中应用补丁：

```sh
git apply --check /absolute/UniXNU-tb371fc/patches/xnuprelink-native-arm64-offset.patch
git apply /absolute/UniXNU-tb371fc/patches/xnuprelink-native-arm64-offset.patch
```

在获准的 Crater/云 CI 的重链接作业中执行，保留可见的任务日志，使用原构建完整输入
仍然可访问的绝对路径；输出目录必须尚不存在。CT102 不作为重链接执行环境，仅保留
历史产物索引或运行已构建二进制的说明：

```sh
python3 scripts/relink_route_a_fileset.py \
  --build-report /absolute/corecrypto-build/report.json \
  --output /absolute/new-fileset-native-input
python3 -m unittest discover -s tests -p test_route_a_fileset_native.py -v
python3 scripts/probe_route_a_fileset_interop.py \
  --kernel /absolute/new-fileset-native-input/kernel.fileset-input.macho \
  --xnuprelink /absolute/patched-XnuPrelink
```

成功输出为 `kernel.fileset-input.macho`、链接 map、完整命令日志及 `report.json`。
这一步只运行链接器，不重新编译整个内核或执行 guest。原先的平面内核和历史运行
报告保留。

## 2026-11-29 的真实运行

[公开摘要](evidence/route-a-fileset-native-20261129.json)记录成功的第三轮。第一次停在
独立 checkout 的验证器路径绑定，第二次链接成功后暴露上述 kernel 跨页指针的
语义差异，两份原报告保留。第二、三次生成的内核字节相同。

| 检查 | 实际结果 |
| --- | --- |
| 真实对象重链接 | exit 0，普通 ARM64 / subtype 0，22,855,104 字节 |
| 产物 SHA-256 | `2f1cca9538b0be4cca9542ba2a5870f9ffad1383e5eeb69bd0120faf24ac1345` |
| 输入前后复核 | 10,090 项不变；链接子进程及进程组均已回收 |
| 两个格式 6 读取器 | 103,102 个 site/target 完全相同；认证指针 0 |
| 原版 XnuPrelink | 对真实产物明确报 `Unsupported chained pointer format 6` |
| 应用补丁后的既有重定位器 | 426,839 条 split 记录全部消费；103,102 个 pointer 与预期一致 |
| 原地布局 | 映像字节变化 0 |
| 每段分别移动 16 KiB 的不同倍数 | 233,910 字节发生真实重定位；完整 pointer map 与逐段翻译结果相同 |
| 定向测试 | 10 项通过，0 跳过 |
| 仓库与 catalog | 原 236 份来源文件一致，13 个 catalog 区域通过 |

这些是当前源码、真实链接产物以及上游重定位实现的 host 验证；未运行完整
`check_route_a.py`，也未启动新内核。

## 使用边界

新文件是**未封印的预链接输入**。重链接后原 CoreCrypto POST HMAC 不再适用，
不得把它直接送入旧 flat-image loader 或用作可启动内核。最终布局完成后必须按
实际映像重新封印并验证 POST。

本次没有转换或执行原厂 Image4/AMFI，也没有完成普通指针 fileset writer。
XNU 12377 与原厂 24A446 / XNU 13432 之间的 ABI、
`_unixnu_kernel_stack_shift` 的来源及接线、provider 的代码转换和运行时接口仍是
后续实际工作；不能把本次链接/解析成功记作 provider 或 OS 启动成功。
