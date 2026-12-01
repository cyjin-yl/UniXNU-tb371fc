# Owned PID 1 的 syscall 38 实际分派与错误返回

本轮于 2026-12-01 在 TB371FC QEMU board 上完成一条真实 XNU 调用链：
独立签名的 generation 5 owned PID 1 以 namespace 0 调用 syscall 38，
实际经过当前 kernel 的 sysent 表项、间接调用、完整 handler、错误返回 helper
和普通 EL0 返回路径，得到 errno 45 / CF=1，随后继续输出 PID 1 心跳。

[公开摘要](evidence/route-a-owned-syscall38-runtime-20261201.json)记录这次运行的
原始证据哈希、执行源码和输入身份。此前的
[输入准备](route-a-owned-syscall38-input.md)及其静态报告保持原样；
这些准备报告中的 runtime=false 没有被回填成运行结果。

## 本次关闭的范围

这是 namespace 0 的一条 owned 调用链。原始 Apple launchd、原始 dyld、
完整非 TPRO 启动路径和物理 TB371FC 均未在这次 guest 中执行。
A01、完整 Apple 用户空间和 OS boot 资格保持 false。
此次没有修改 PAC 改写规则，也没有增加运行时 PAC 模拟。

| 层次 | 本次结果 |
| --- | --- |
| 原生内核 / collection 绑定 | 当前 bf59… native、94b59… collection 与 31a5… loaded image 固定 |
| fresh owned 输入 | generation 5、独立 root / TrustCache / manifest；原 generation 4 保留 |
| 实际 namespace 0 分派 | live sysent 展开、真实 BLR 单步落到固定 handler，已观察 |
| 普通错误返回 | errno 45、x1=0、CF=1；33 个最终寄存器及 CPSR 全位比较通过 |
| 后续用户态活动 | select 返回 0、getpid 返回 1、输出心跳，已观察 |
| 通用 debugger / 完整系统终点 | 仍为 failed / debugger-snapshot-incomplete，os_boot_verified=false |
| Apple 用户态、A01 全闭合、实机 | 未验证 |

## 真实输入及执行身份

执行基线为 `ed88e7de5f7cca61d2758b7b4898e3ec62b5680c` 加本轮六个新增文件。
六个文件在运行前通过源码检查并冻结；它们的完整 SHA-256 位于公开摘要。
发布时主线已经合入 #59，因此发布树基于
`8047d1fdf1292852321cd9ff7c31faa540dfb39b`，保留其全部增量。
发布提交不冒充历史运行所使用的提交；实际执行由固定基线、
六个文件及完整 preflight 共同绑定。

| 输入 | SHA-256 |
| --- | --- |
| native | bf59b716caae3f5541affa40ca501a252c44bcd50248ec11a689d536416e73ec |
| collection | 94b59a06f36e6f37b0d7a869430372816aaf2c376ddec7f6ec24b02db045255a |
| loaded image | 31a5ca4d15e05f242e71908bb43fd01713458373f4e8f6dd48805d0cfeed02e0 |
| owned init | b960ceca64c7d988b2b19728c51f7e5693868a258cdbec76eecf70fb1c506100 |
| generation 5 root | 7eac3ad6033b5e5dcf0f821153ed23eecbee89aeee5ed495b1ccbb8f9647ebc9 |
| TrustCache | b96213a1bf47c681f65fc245d7d382c54714552d2393da666a4545ab19cbf825 |
| signed manifest | 8ce099b66c46e236b355aa6450ddf30eaeb3c8c4f3841c10d4da34ff7209c5e4 |

root UUID 为 `93995dd8-4ef1-4d81-b4cf-e55a3784f96a`。
先前独立 C 验证核对了签名和全部 16,384 个块，并拒绝最低 generation 6。
本轮复用这些已完成的静态输入，不重新签名，也不修改旧 generation。

preflight 固定 1,265 个输入角色、1,178 个源码文件和全部 244 个 Python 文件，
同时固定工具调用别名的实际解析目标、容器 epoch、QEMU 及十个动态依赖。
实际 QEMU 进程的可执行映射逐项匹配冻结的文件、device/inode 和摘要。
这些宿主检查是本次有界 driver 的资格条件；不能只摘取 sealer 的一个 true 字段
而丢弃 driver 和依赖核对记录。

## 原始调用链

以下是原始 progress 中的连续事件索引，地址来自同一次实际停止状态：

| 事件 | 位置与观察 |
| --- | --- |
| 76，SVC 前 | PC `0x1002740c8`；x0=0、x1=0x5151、x16=38、x18=0x1818、CPSR=0x90000000 |
| 77，unix_syscall | 同一 saved frame `0xfffffff730562720`；kernel thread `0xfffffff563ab90d0` |
| 78，BLR 前 | `0xfffffff00b390d6c`；live sysent[38] 位于 `0xfffffff007e23568` |
| 79，handler 入口 | 单步 BLR 后到 `0xfffffff00b1df36c`；LR 为真实返回点 `0xfffffff00b390d70` |
| 80，handler 返回 | x0=45；完整 24 字节 handler 的寄存器变化与固定代码相符 |
| 81，返回 helper | 实际 x0=sysent 表项、x1=同一 frame、x2=同一 uthread、x3=45 |
| 82，helper 返回 | PC `0xfffffff00b390d98`；同一 frame 中 x0=45、x1=0、CF 置位 |
| 83，第一条 post-SVC | PC `0x1002740cc`，尚未执行 MRS；x0=45、x1=0、x18=0、CPSR=0xb0000000 |

实际 kernel thread 经固定的 `get_bsdthread_info` 加 0x690 得到
uthread `0xfffffff563ab9760`。namespace 从 handler 的真实 x1 / uu_arg
读取，不能把 handler x0 的 proc 指针当作 namespace。
返回值槽由真实 x2 / uthread+0x40 绑定。

错误检查器分开核对 entered→prepared 和 prepared→EL0：
除 x0=errno、x1=0、精确 OR CF 以外，helper 不得改变原 saved state；
最终恢复再比较全部 33 个寄存器及 32 位 CPSR。
x18 的清零结论来自同次真实 ordinary-return gate，不依赖 ABI 猜测。
原 CF=0 成功检查器保持不变，其他十次成功返回继续使用原合同。

SVC 前和第一条 post-SVC 停止时，同一地址的 48 字节输出区完全相同，
摘要为 `068cdbb993060a8f726cf441fe4f3bdc8431159e1fa9d5e238b0f67247fea7ce`。
这个结论仅表示两次观察相同。完整 24 字节 handler 静态没有 store，
是单独的代码性质；本轮不由两个端点推断整个 kernel 路径从未写过内存。

完整 owned 序列为：

```text
5, 20, 4, 4, 38, 4, 4, 93, 20, 4, 4
```

serial 包含一次 errno 标记，以及它之后的 PID 1 心跳：

```text
ROUTE_A_OWN_SYSCALL38 returned_errno=0x000000000000002d
ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001
```

## 观察与校验入口

- `runtime_contract.py` 从当前完整 kernel / init 重新绑定固定函数范围、代码、
  sysent 编码、BLR / helper 调用点及 getter。
- `observe.py` 使用现有只读 GDB 寄存器、内存读取和硬件断点机制；
  记录移除 BLR 断点后真实单步的 reply、raw core packet 和下一 handler 事件。
  观察器不写 guest memory，并在第十一次 owned 普通返回后停止。
- `runtime_check.py` 验证原始 packet / memory / frame / thread / callsite 链。
  单独喂入合成 fixture 时不授予实际执行资格。
- `seal.py` 先绑定独立冻结的执行输入、实际 adapter 报告、root generation、
  raw progress 和 serial，再验证错误链及另外十次成功链。
  静态合同和 raw-only 谓词的 runtime=false 字段保持各自原有含义。

复核现存的私有原始证据时，可以运行：

```sh
python3 -B scripts/route_a_syscall38/seal.py \
  --preflight /absolute/path/to/preflight001.json \
  --preflight-sha256 152dcd41ee9c4814980564515a7d624bab6386f56c0dae11d9180fd503a3e082 \
  --run /absolute/path/to/the/original/run \
  --output /absolute/path/to/a/new-proof.json
```

preflight 固定绝对源码和输入路径；复核须使用原冻结树，不能换成发布 checkout
再沿用旧 preflight。新机器或新运行需要独立建立并冻结新的输入代次。
二进制、完整原始日志、私有 root 和执行目录不随源码仓库分发。

## 有界执行结果

guest 使用 TB371FC board 的单个启动 CPU（Cortex-A55 模型）、
896 MiB RAM、`instruction-4ns` 和 300 秒上限。实际 QEMU 为 86.830178 秒，
driver 共 111.068887 秒，owned 进程组峰值 PSS 为 1,303,328,768 字节。
这些是本次诊断的宿主资源记录，不代表实机性能或完整八核执行。

通用 adapter 退出 1，报告仍为 `failed` /
`debugger-snapshot-incomplete`。独立专用 sealer 退出 0。
driver 只有在两者分别符合预期、所有冻结输入不变、真实 loader 通过且
子进程全部回收后，才记录 `sealed`。
QEMU 由原 adapter 的受控 SIGTERM 停止、退出 0并被回收；
adapter 和 sealer 两个进程组最终均为空。

## 回归与剩余工作

CT102 实际完成 28 项新检查（0.466 秒）和 30 项既有 ordinary-return
检查（0.035 秒），均无失败、无跳过。原始测试日志哈希在公开摘要。
新测试使用固定真实代码字节及合成 raw-event fixture，覆盖成对篡改、
完整寄存器 / CPSR、frame / thread / namespace、live sysent、真实 BLR 单步、
事件 context、代码与输出区绑定。合成测试结果不算 actual guest 结果。
同一实际 native / collection / init 的静态绑定与 fixture 完全一致，
observer 顶层初始化及参数解析另以无 guest 的 `--help` 验证。

```sh
python3 -B -m unittest discover -s tests -p test_route_a_syscall38_runtime.py -v
python3 -B -m unittest discover -s tests -p 'test_route_a_ordinary*.py' -v
```

完整公开 CI 由本 PR 单独运行，不能沿用 #60 的测试总数。
下一步仍需把已证明的真实 dispatch / error-return 合同接入原始 dyld 的实际
执行路径，处理其余早期调用、commpage 和保留指令。namespace 非零、其他
filter 状态或输入变体均不从本轮自动获得资格。
