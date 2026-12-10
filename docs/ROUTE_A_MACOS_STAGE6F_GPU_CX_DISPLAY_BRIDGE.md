# macOS 27 Stage 6F：GPU CX RPMh 电源探针与显示桥接

## 范围与基线

- UniXNU 基线：Stage 6E `7f0f41015550382d8dd628ae0036f51d06b92a77`。
- QEMU 基线：`cyjin-yl/qemu-tb371fc` PR #126 merge commit
  `d42ef8a5f716f1167500ca469334d602bcb7cfae`。
- QEMU 改动独立在 PR #128；PR #132 修复 probe 依赖校验与拒绝记账并已合并，
  merge commit 为 `8b7f2c815320e985d26d5a6ac195a13868c861e0`。PR #133 的
  startup-validation qtest 增量已全绿，但该 PR 按协调决定关闭为重复，未合并。
  QEMU 源码不放入本仓库。
- 只做 QEMU 验证；不包含物理 TB371FC 的 fastboot / EL1 操作。

Stage 6E 的 `tb371fc-gpu-power-probe` 只直接操作 CX GDSC，未建立 RPMh
parent vote。Stage 6F 在任何 GDSCR 访问之前，通过 GPU DRV 的 TCS0 AMC 对
`res.cx.lvl` 投票。

## GPU DRV RPMh 协议

映射 GPU RSC/RSCC `0x03de0000`，大小 `0x10000`。协议对应 QEMU
`qcom-sm8250-rpmh` 的 GPU DRV reference：

| 寄存器 | 偏移 | 用途 |
| --- | --- | --- |
| TCS0 control | `0x0d14` | AMC enable bit 16 / trigger bit 24 |
| TCS0 status | `0x0d18` | 非零表示 IDLE |
| TCS0 command enable | `0x0d1c` | 命令 slot 0 enable |
| TCS0 IRQ status | `0x0d04` | bit 0 为命令完成 |
| TCS0 IRQ clear | `0x0d08` | 写 1 清完成状态 |
| command 0 msgid | `0x0d30` | `0x10008` = write、8-byte data |
| command 0 address | `0x0d34` | `0x0003e010` |
| command 0 data | `0x0d38` | ARC `res.cx.lvl` level 0 或 1 |

实现先确认 TCS IDLE，清 IRQ，写 data/address/msgid，再 enable command 和
AMC trigger，最后等待 IDLE 且 IRQ completion。每次投票结束都关闭 AMC。
超时返回 `-110`；忙 TCS 返回 `-16`。不清除或伪造 RPMh 状态。

## 电源序列与失败安全

仅在 `tb371fc-gpu-power-probe=1` 且 GCC、GPUCC、KGSL SMMU、GPU RSCC 四个
MMIO aperture 都存在时执行：

1. 打开 GPU CFG AHB CBCR。
2. TCS0 vote `res.cx.lvl=1`，写 CX GDSCR collapse=0，验证 power-on。
3. 打开 KGSL SMMU vote，等待 `CLK_OFF=0`，读取 SMMU IDR0/IDR7。
4. 关闭 SMMU vote 并等待 `CLK_OFF=1`。
5. TCS0 vote `res.cx.lvl=0`，写 GDSCR collapse=1，验证 power-off。
6. 最终 vote `res.cx.lvl=1`，重新打开 CX 和 SMMU clock，恢复 GPU 可用状态。

RPMh 投票失败、GDSCR 不响应或 SMMU clock 不响应时，不读取 KGSL SMMU。
失败后仍尝试最终恢复，但保留失败状态，不把 best-effort 恢复写成完整成功。
数字电源状态不等于模拟 CX/GX 模拟轨、GMU 固件或 Adreno 执行验证。

## 可观测状态

`hw.tb371fc.*` 新增只读字段：

- `rpmh_cx_vote_level`：最终 `res.cx.lvl` vote。
- `rpmh_cx_vote_ok`：观察到 AMC 完成 IRQ。
- `gpu_cx_off_verified`：零 vote 后观察到 GDSCR power-off。
- `gpu_cx_final_on`：最终恢复后 CX 和 SMMU clock 均为 on。
- `gpu_cx_probe_status`：1=OK，0=未尝试，负数为 errno。
- `display_bridge_present`：PE_Video base 与 QEMU firmware framebuffer 配置的
  `0xbe000000` 相符；它本身不证明 GPU 提交或 DSC 像素通路工作。

IOService 同时发布同义属性。串口日志增加一行 Stage 6F 汇总。

## 显示桥接边界

QEMU PR #128 将 `firmware-framebuffer-base` 暴露为 machine property，默认仍为
`0x9c000000`；Stage 6F 实跑显式使用 `0xbe000000`。QEMU 的
`tb371fc-firmware-framebuffer` 直接扫描 guest RAM 中的 PE_Video 像素，提供
2944×1840×32 console / QMP screendump 输出。

QEMU 没有名为 `Tb371fcDisplay` 的 QOM type。Dual-DSI DSC 由 `dpu-linear`、
`dsi-host0`、`dsi-host1` 和 `dsi-panel-nt36532` 分别建模；这些设备要求独立
power/clock handoff，并不自动消费 firmware framebuffer。现有 XNU display
lifecycle 仍由 PE_Video/GOP nub 驱动。

因此本阶段所称“显示桥接”仅为 **PE_Video RAM → QEMU firmware scanout**。
它不声称 Adreno rendering、GPU page flip、DPU composition 或 DSC encoder
像素输出已经接通。后者的验收需要额外 GPU execution / DPU scanout 数据通路，
不能由 framebuffer 几何或非零像素采样替代。

## 已有运行时证据与未覆盖范围

2026-12-09 使用 PR #132 的 CI artifact（run `48321149469`，QEMU 11.1.3，
二进制 SHA-256 `4236317f35f600f8548f10b6d751ccce215345955c64eb01a93b4c459854ccbc`）
在 CT102 运行已构建的裸机探针。探针实际完成 RPMh CX `1→0→1` 与 GDSCR
on/off/final-on：最终 `res.cx.lvl.value=1`、`enabled=1`、GPU DRV `vote-x=1`，
GDSCR 为 `0x80000000`，guest completion words 为 `0x53544136 0x00000046`。
QOM counters 为 reads=31、writes=3、rejected=0、on=2、off=2；计数包含已知
collapsed 初始参考态，实际 guest 执行一次完整 1→0→1 序列。完整 argv、输入
哈希与结果见[公开证据摘要](evidence/route-a-macos27-stage6f-cx-probe-20261209.json)。

该探针没有访问 GPUCC HLOS1 SMMU CBCR：当前 QEMU 中该 branch 的 parent clock
按源码边界保持未连接，`enabled-reference` 也不会提供真实频率。因此上述成功
只覆盖 RPMh CX/GDSCR，不覆盖完整 XNU Stage 6F 序列的 SMMU clock on/off。
provider 在该 parent 未接线时保持失败关闭，不伪造 SMMU clock 成功。

Stage 6E `collection`/`load.bin`、Stage 6D APFS/TrustCache/owner manifest/entry
payload 仍缺失。Home 已建立 owner Needs-you 事项 `item:64`，请求固定三件套的
现存路径/传输方式，或完整 109 文件 pack 的重建入口。2026-12-10 对有界备份
`/tank/hot/unixnu-macos-b570f054-20261204` 的核查只找到早于 Stage 6D 的构建报告，
没有找到固定三件套；原 `/tank/hot/unixnu-macos-20261208` 目录也不存在。
因此完整 live boot 当前仍被这些输入阻塞，不能把 archive 链接或符号存在当作启动成功。

## Crater 云端内核重建：2026-12-10

因 VM100 本机根分区接近满，完整构建迁到 Crater CPU 作业
`sg-jincy26-261210-a8ec9`（8 CPU / 32 GiB），没有在 PVE 宿主、CT102 或 VM100
继续编译，也没有把构建产物写回 `/tank/hot`。云端 prepared/staged source inventory
与历史值一致，正式 board archive 和 bootstrap stub archive 也逐字节匹配历史。
实际 `llvm-ar` 是 `shutil.which` 解析到的 LLVM 23.1.6，而跨编译器是固定 SHA-256 的
clang 24.0.0git；两者不是同一发行版本，不能含糊标记。完整命令、工具版本、
失败尝试和报告摘要见[云端重建证据](evidence/route-a-macos27-stage6f-cloud-rebuild-20261210.json)。

`kernel-run-026` 与 `kernel-run-027` 均以 exit 0 完成 1,107 个对象的构建和最终
链接，两个 unstripped 候选各自字节相同且无未定义符号，但 SHA-256 分别为
`284e8d9a0cb6f3230ff010426847b05e178569ea7bac35951097102ad9a30e76` 与
`62338dfc9c39d15d6c12109a0ac1ddd66f6fce7fafc18f8829b22558145d1ee9`，都不等于历史
`4a53c2a92218d79f307cdb821fb2f089e25b6793c8080b39096474fb7adf1feb`。重新从产物
核验后，026/027 的 1,088 行 link filelist 均为 140,313 B，SHA-256 都是
`50804b1f0c33538cc370447e7dd8a0b7fd0771f6c1471e7b163cb8ec47c7c3d4`。这不是不同
root 间的复制错误：026 原本就在 `work-007` 构建，完成后目录被改名为
`work-007-attempt026`，027 随后又在原 `work-007` 路径重建，因此 filelist 保留相同的
绝对路径和字节。027 实际 force-load 的 board archive（551,512 B）和 bootstrap stub
archive（696 B）也已重算，SHA-256 分别为
`0f9d23df743b6564583f3eaad2164e02a97c94c27fe590f7bf458e7def2a1f2d` 与
`d3ec72fcb8cfee9bf23c16811c0fb748a76e37f9aded9b39dfb5381d12be8b24`，均与 026 和历史一致。

978 个 ios-obj `*.o` 的逐项比较显示只有 `version.o` 不同，差异来自 `newvers.pl`
嵌入的构建时间戳；该范围不覆盖其余 129 个 `.cpo`、archive、response file 或生成输入。
一次固定时间戳的增量 make 在删除 `version.c`、`version.o` 和内核输出后执行，现存日志
明确记录 `CC version.o`、`LD ...` 和 `STRIP ...`，最终 SHA 与保存的 027 相同；这是一次
实际编译/重链后结果相同的观察，不是 no-op，也不是独立 clean build，不能据此声称普遍
确定性。随后用捕获 argv 做的独立重链没有复现 027（随机 LC_UUID 与 `__LINKEDIT` 均
不同），说明该 argv 单独不足以捕获完整 make 链接状态；时间戳搜索因此停止，也不被
用作历史复现证据。后续诊断还改写了 027 当前工作树的 `version.o`，原对象摘要由对象清单
保留，原内核另存；当前工作树不是 pristine 027 快照。以上均不记作历史固定内核复现，
更不记作 live boot。

## macOS 27 profile 接线

Stage 6F 的板级调用点已加入 macOS 27 的独立 source preparation 与 staged build：

- `configs/kernel-route-a-macos27.json` 在 local patch 链尾加入
  `patches/route-a-tb371fc-board-hw-hooks-12377.patch`，因此
  `IOKitInitializeTime()` 会在 `XNU_ROUTE_A_TB371FC_BOARD_HW=1` 时调用
  `RouteATb371fcBoardHwInitialize()`。
- prepared tree 的 `route-a/` 下固定保存 6 个 translation unit 和 5 个依赖头文件：
  board provider、I2C、TLMM、GENI SPI、Novatek protocol 及 board sysctl。保留仓库内
  相对 include 关系，不把 provider 源码复制成另一套语义替身。
- `run_route_a_kernel_build.py` 通过 `XNU_EXTRA_KERNEL_LINK_INPUTS=-Wl,-force_load,...`
  注入 `libRouteATb371fcBoardHw.a`。由于 macOS profile 不进入固定构建器的 source
  corecrypto archive 分支，`upstream/route-a-macos-build-fixes.json` 绑定一个只修改
  XNU `makedefs/MakeInc.kernel` 的构建修复，把该变量追加到全部内核链接配方；pinned
  UniXNU 构建脚本保持原样。构建先用只含链接桩的 archive 生成 SDK headers 和
  XNU compile recipes，再按这些真实配方编译 6 个 provider 单元、创建正式 archive，
  最后重新链接并检查内核中的 `RouteATb371fcBoardHwInitialize` 与
  `RouteATb371fcBoardHwRefreshLive`。provider 子进程使用主构建的清洗后工具链环境，
  依赖文件和 compile-database sidecar 写入 board archive 目录，不覆盖 XNU 原 recipe；
  含逗号的 work 路径被明确拒绝；其余路径通过 `shlex.quote()` 保护完整的
  `-Wl,-force_load,<path>` 参数，避免空格、引号或 shell 元字符被 make 的链接 shell
  拆词或解释，runtime 端仍以 `shlex.split()` 还原。链接桩不作为交付内核。
- iPadOS 27 profile 保持冻结。它是 generic `architecture-darwin26-plain-pager`
  preparation，只有已评审的 plain-auth local patch 且没有 source overlays；在它上面
  增加板级 provider 会让一个明确未完成板级集成的 generic preparation 声称已接线。
  Stage 6F 当前只接入独立 macOS profile。

上述接线只证明源码进入 prepared/staged tree、archive 进入内核链接以及符号存在。
2026-12-10 的[真实 prepare/stage/build 与符号证据](evidence/route-a-macos27-stage6f-profile-wiring-20261210.json)
记录 1,107 个对象、正式 archive、两个 unstripped 内核及 `hw.tb371fc` startup 符号；
先前失败尝试也保留在该记录中。
它不改变 `status.board_integration_complete=false`，也不等于完整 live boot。

## 验收

1. `python3 tests/test_route_a_tb371fc_board_hw.py`
   - 正常路径 vote 序列严格为 `1,0,1`，off/final-on 均为真。
   - 三次 msgid 都必须是 `0x10008`，address 必须是 `0x0003e010`。
   - CX 拒绝上电时不访问 KGSL SMMU。
   - 缺少 GPU RSCC 时不访问 GDSCR/SMMU。
   - RPMh 拒绝交易时不访问 KGSL SMMU。
2. `python3 scripts/check_repository.py` 和 `python3 scripts/check_catalog.py`。
3. Stage 6F 完整 live boot 仅在获准的云端开发环境运行，先核对 QEMU PR #132 对应的 CI 产物。
   QEMU PR #139 只作独立的板级 GPU CX 回归对照，不替代 #132 的基线。云端不可用时保留检查点，
   不在 PVE 宿主、VM100 或 CT102 回退执行。记录：
   - QEMU/kernel/loader 输入 SHA-256；
   - 完整 argv、串口和 QEMU stderr；
   - `Stage6F` 串口字段、QEMU GDSC probe 的 on/off 转换；
   - QMP screendump 及非空 framebuffer 输出；
   - 超时、panic 和跳过项。
4. 截至本次记录，Stage 6F 完整 live boot 未验证，Adreno/DPU/DSC 像素输出
   未验证；裸机 CX/GDSCR 成功不能替代这些验收。
