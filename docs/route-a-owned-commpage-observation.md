# Owned syscall 停点上的 commpage 字节观察

2026-12-01 的新一轮 TB371FC QEMU 诊断，在 owned PID 1 的 syscall 38
调用前和第一条 post-SVC 指令处，各完成一次 commpage 只读采样。
三个别名的固定窗口均可由当时的 GDB virtual-memory 接口读回；两次观察的
`+0x10c`、64-bit DYLD_FLAGS 和 `+0x162` 都为零。
完整原有 namespace 0 分派、错误返回与后续成功返回合同也重新通过。

[公开证据摘要](evidence/route-a-owned-commpage-observation-20261201.json)
包含原始回复、停止上下文、源文件身份、实际输入、测试及运行报告的 SHA-256。
本轮是在新的执行目录中复用已签名的 owned generation 5；
没有重新生成 root、TrustCache 或 manifest，原 syscall 38 运行和准备记录保持原样。

## 本次确认的内容

| 检查 | 结果 |
| --- | --- |
| 三个 commpage 别名的固定字节 | debugger 虚拟读成功，每个别名 64 字节 |
| 前后读取模式 | 每份采样开始与结束均为 virtual mode 0 |
| 停止状态 | event 76 / 83；PC、SP、CPSR、stop reply 和原始 core hash 绑定同次执行 |
| 附加读取后的 core | 与附加读取前的完整 core packet 相同 |
| 当前 XNU namespace 0 / syscall 38 | 原完整合同重新通过，errno 45 / CF=1 / x1=0 |
| 后续 owned 用户态活动 | 原有十条成功返回通过，select、getpid=1 和心跳已观察 |
| EL0 普通 LDR 访问许可、实时页表权限 | 未验证 |
| 原始 dyld 分支实际执行、完整 Apple 用户空间、A01、实机 | 未验证 |

GDB 的 `m` 回复证明该停止状态下调试器读到了这些字节。它不等同于 EL0 的普通
`LDRB` 访问成功，也不能单独证明页表存在性、各级 AP 权限或映射在未来仍不变。
两个端点的字段相同，仅说明两次采样相同；不排除两次停止之间发生写入。

## 固定地址和实际字节

用户 legacy 地址为 `0x0000000fffffc000`，用户 RO 地址为
`0x0000000fffff4000`。当前 kernel 的 `_commpage_rw_addr` 与
`_commpage_kernel_ro_addr` 都读为 `0xfffffff049296000`。

每个别名只读取三个固定窗口：

| 相对偏移 | 字节数 | 内容用途 |
| --- | ---: | --- |
| `+0x000` | 40 | signature、version 和 64/32-bit CPU capabilities |
| `+0x100` | 16 | 保留整个原始窗口；其中 `+0x10c` 作为未命名 mode byte 记录 |
| `+0x160` | 8 | 完整 64-bit DYLD_FLAGS，包含 `+0x162` |

每次停止另读四个固定 8-byte kernel globals。因此每次有 13 个小 `m` 请求、
两次 mode 查询和一次附加 core 重读。没有写内存、写寄存器或切换读取模式。
原观察器的暂停、单步、继续和终止逻辑保持不变；新增代理只旁路记录附加读取。

| 字段 | SVC 前 | 第一条 post-SVC |
| --- | --- | --- |
| event / PC | 76 / `0x10047c0c8` | 83 / `0x10047c0cc` |
| CPSR | `0x90000000` | `0xb0000000` |
| commpage version | 3 | 3 |
| CPU capabilities 64-bit | `0x00110c000601b7a8` | 相同 |
| CPU capabilities 32-bit | `0x0601b7a8` | 相同 |
| 未命名 mode byte `+0x10c` | 0 | 0 |
| DYLD_FLAGS | 0 | 0 |
| `+0x162` / DYLD_FLAGS bit 23 | 0 / 0 | 0 / 0 |
| 三别名采样窗口 | 完全相同 | 完全相同 |
| capabilities / DYLD_FLAGS globals | 与 commpage 相符 | 与 commpage 相符 |

零值来自完整、足长的原始回复。读取错误、短回复、非十六进制回复、错误坐标、
physical mode、跨停止或跨执行的记录均不能成为合格的零值。
消费者也保留别名或 globals 不一致的诊断信息，不强行把这些值归一化。

## 对原始 dyld 的条件结论

原始 24A446 dyld 的完整 SHA-256 为
`ab9887ed96c9c08ad68d4c6a5c27e8289fb0c9e55ec3e134547292a1ec579608`。
本轮重新检查其实际 Mach-O function starts，绑定
MemoryManager 的完整 `0x713c..0x7208`、204 字节函数，
摘要为 `5b5ff1d3acc76f5376beec745a7b2ef370cf9617dea3c57ba93f5a7691656219`。

其中 `0x71e0` 从 commpage `+0x162` 读取一字节，`0x71e4` 测试 bit 7。
`+0x162` 属于 `+0x160` 开始的 64-bit DYLD_FLAGS，所测的是整个字段的 bit 23。

**若原始 LDRB 成功，并读到本次观察的同一个字节，`0x71e4` 将转到
`0x71ec`，跳过 `0x71e8` 对对象 `+0x22` 的清零。**
这只是结合固定原始指令与实际采样值的条件推导。
本轮没有执行这个原始 dyld 函数，也没有由 debugger 读取结果证明该 LDRB 的权限。

先前原始函数 20 组局部执行使用各自的合成环境与调用模型；本轮没有重跑它们，
也没有把那些结果改称当前 XNU 上的原始 dyld 执行。
`+0x10c` 当前观察为零，但它仍作为未命名 byte 保留，
不能据此替其他分支、运行状态或缺失读取提供默认值。

## 当前 kernel 和输入绑定

静态合同重新核对当前 collection 的完整哈希、native 成员的符号与段归属，
以及六个完整函数的实际 function-start 范围和全部函数字节：

- `_commpage_populate`
- `_pmap_create_commpages`
- `_pmap_update_tt3e`
- `_pmap_insert_commpage_internal`
- `_pmap_insert_commpage`
- `_commpage_update_dyld_flags`

四个 globals 的位置也从同一最终符号表重算。最终文件的映射实现已绑定，
但其代码性质不会自动变成当前实时页表的权限证明。
完整范围、位置、摘要及实际输入身份在公开 JSON 中。

| 输入 | SHA-256 |
| --- | --- |
| native | bf59b716caae3f5541affa40ca501a252c44bcd50248ec11a689d536416e73ec |
| collection | 94b59a06f36e6f37b0d7a869430372816aaf2c376ddec7f6ec24b02db045255a |
| loaded image | 31a5ca4d15e05f242e71908bb43fd01713458373f4e8f6dd48805d0cfeed02e0 |
| owned init | b960ceca64c7d988b2b19728c51f7e5693868a258cdbec76eecf70fb1c506100 |
| generation 5 root | 7eac3ad6033b5e5dcf0f821153ed23eecbee89aeee5ed495b1ccbb8f9647ebc9 |
| QEMU | a8122d00b3148e967674a816f71ea55faf1c7fd024f3f327f45af35b7b10b3eb |

## 源码及运行代次

实际执行的基线是 `a3a396f0f87d0735996192495da510ffca1dee07`，
其 Git tree 为 `992221fb7b8dcb38155802e2a485fc70d2e47007`，再加本轮六个新增文件。
冻结时逐文件核对了基线 1,198 个 Git blobs，重算树一致；
六个新增文件经过实际检查后固定，全部 1,204 个文件及 263 个 Python 文件纳入输入清单。

发布时 main 已包含 #62，因此本 PR 以
`fc4173a6785c0aa9d8b199203ededbcd8a54de2e` 为发布基线，保留其全部增量。
新发布提交不冒充已经执行过的源码提交；执行身份由旧基线、六文件和 preflight 明确记录。

新增模块位于 `scripts/route_a_commpage/`：
`contract.py` 绑定静态输入，`capture.py` 记录固定只读请求，
`verify.py` 重算 raw 回复、时间、mode、core、执行 ID 与停点关系，
`observe.py` 包装原 observer，`seal.py` 绑定新的完整执行代次。
原 `route_a_syscall38/observe.py`、原 sealer 和生产改写代码均未修改。

新 sealer 复用原 `seal.seal` 的完整运行谓词，再校验附加采样。
原 CLI 对历史 `ed88e7d` 基线的限制没有被伪改；新 CLI 独立检查当前
base、完整源码清单、工具、输入、实际调用、执行 ID 和外部固定的 preflight SHA。
附加采样不能吞掉原 core 调用失败或使原 dispatch 失败变成成功。

## 实际执行与回收

运行前固定 1,376 个输入角色、QEMU 和十个动态依赖、工具别名的真实目标及容器 epoch。
driver 又核对实际 QEMU 进程的全部可执行文件映射与冻结的文件、device/inode 和哈希。
所有输入在执行前后均相同，容器 epoch 未改变。

guest 使用 896 MiB RAM、单个启动 CPU、`instruction-4ns` 和 300 秒上限。
实际 QEMU 运行 94.938222 秒，driver 共 134.889007 秒，
进程组峰值 PSS 为 1,302,091,776 字节。
两处采样以后仍继续原有 ordinary-return 序列，未用新增停点替换原完整终点。

原 adapter 正常保留 exit 1 / `failed` / `debugger-snapshot-incomplete`，
`os_boot_verified=false`。独立专用 sealer exit 0，
driver 仅在二者分别符合预期、全部输入及实际 loader 相符、子进程全部回收后记录
`sealed`。QEMU exit 0 且已回收，adapter 和 sealer 的进程组最终均为空。

同一次调用仍经过 live sysent[38]、真实 BLR 单步、完整 handler 和返回 helper。
errno 45、x1=0、CF=1、33 个寄存器与明确的 x18 清零策略均通过原合同；
后续十次成功返回仍使用原成功返回检查器。原有调用合同的完整结果嵌入新 proof，
不能只摘取字节观察字段而丢弃这些约束。

## 回归和复核入口

CT102 实际完成 23 项新增 commpage 检查（0.159 秒）及
28 项既有 syscall 38 raw-event 检查（0.515 秒），均通过、零跳过。
另一个独立有界子进程完成原始 dyld / 当前 collection 的完整静态绑定。
三子进程全部回收；真实 observer 顶层初始化与参数解析通过单独的
`--help` 检查，没有创建 guest 目录。

```sh
python3 -B -m unittest discover -s tests -p test_route_a_commpage.py -v
python3 -B -m unittest discover -s tests -p test_route_a_syscall38_runtime.py -v
```

新增检查覆盖 bit 0/1、非零 mode byte、端点差异、别名/globals 差异、E22、
physical mode、篡改回复与哈希、短/非 hex 回复、固定坐标与 packet index、
跨执行/停点、时间重叠、core 变化、原链失败及新来源绑定。
测试使用合成原始事件，不作为实际 guest 或原始 dyld 执行证据。
公开 CI 在发布提交上另行执行，不能沿用本轮局部测试数当作完整 CI 结果。

持有原冻结目录时可独立重算 proof，输出须使用新文件：

```sh
python3 -B scripts/route_a_commpage/seal.py \
  --preflight /absolute/path/to/preflight001.json \
  --preflight-sha256 4c8d7977f824e45437cb641bfbf182523d594f6bc80452ed119afca7f8350865 \
  --run /absolute/path/to/the/original/run \
  --output /absolute/path/to/a/new-proof.json
```

preflight 固定绝对源码和输入路径，复核需使用原冻结树。
新机器或新运行需要独立准备与冻结，不能借用旧执行资格。
后续若要证明普通 EL0 对这些地址的访问，仍需新的实际加载/异常证据或完整当前翻译证明；
若要关闭原始 dyld 启动门槛，还必须接入它的真实执行路径及其剩余依赖。
