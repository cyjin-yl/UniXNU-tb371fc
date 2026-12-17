# Route A macOS 27.3 服务根卷

`scripts/build_route_a_macos_service_root.py` 为一次性启动实验新建未封装的 APFS 原始卷。它从已准备的开发系统导入文件，保留原版作业策略，加入一次性 `com.tb371fc.routea.sessioncheck` 作业。整个过程不挂载、不运行客体文件。

## 输入

使用[固定版本和两个补丁](../scripts/route_a_apfs_writer/README.md)构建的可信 `apfs-tool`。在私有云工作区提供同一构建的未压缩开发根 tar、原版 syslogd plist，以及按需提供的系统级 WindowServer plist。不给出 WindowServer plist 时不增加该作业。装配器检查开发根 tar 中系统 LaunchDaemons 目录下的常规 plist，拒绝其他文件名占用待安装的 Label。已有系统作业只有在目标文件字节相同时才保留。不要把用户域 LaunchAgent 作为系统作业导入。

```sh
python3 scripts/build_route_a_macos_service_root.py \
  --tool "$TOOLS/apfs-tool" --root-tar "$INPUT/root.tar" \
  --syslogd-plist "$INPUT/com.apple.syslogd.plist" \
  --windowserver-plist "$INPUT/com.apple.WindowServer.plist" \
  --mib 2048 --image "$OUTPUT/service-root.raw"
```

容量按已有私有输入选择。开发根需有真实的 `/System/Library/LaunchDaemons` 目录、标明 `26C5035r` 的 SystemVersion.plist、launchd、xpcproxy、bash、launchctl、ps 和所选作业的程序。诊断作业可使用同版本的 ioreg。启动所需 dyld、共享缓存、框架、签名、运行时服务和设备仍由经过验证的开发系统提供。只接受直接的程序路径与无符号链接的父目录。输入由调用者从可信的同构建系统准备，版本字段、路径和摘要无法独立认证 Apple 来源或可执行性。

## 输出及使用

卷使用 4096 字节块、区分大小写和规范化形式、无系统角色。装配后逐项核对原始 plist 字节和新增文件属主、模式，检查 APFS、容器范围及输入未变化，再无覆盖地发布到新路径。标准输出的 JSON 记录输入、探针与卷摘要，在代码仓库外保留。CI 用项目自编的惰性占位文件检查真实写入器，绝不把这种镜像用于启动。

装配器为每个新卷分配 UUID，再从 `apfs-tool volumes` 回读，确认只有索引 0 的未封印 RouteA 卷。报告里的 `volume_uuid` 是该卷的大写标识。生成 OwnerRootManifest 时将此值用于 `--volume-uuid`，不要使用容器 UUID。卷内容变化后须用最终镜像重新生成匹配的 OwnerRootManifest。

CI 用临时测试密钥、作者自制输入和 [VerifiedRoot 974f043d](https://github.com/UniXNU/VerifiedRoot/tree/974f043d0c71ba2e60331483a41c6c6d35274ee3) 验证 RSA 签名、逐块摘要和卷标识。真实部署还需要独立受信的公钥、授权签名和内核验证。历史 b012 检查只适用于原镜像。沿用 [fileset 路径](ROUTE_A_FILESET_NATIVE.md) 的 native GENI/GIC、只读 `--ufs-lun0` 和根参数要求。可选的 [896m-fb](ROUTE_A_QEMU_ENTRY.md) 提供早期显存。只启用 GIC 不能满足 UFS 的原生设备要求。

启动时检查 `ROUTE_A_SESSION_V1` 记录，分别核实服务注册、进程、Mach 服务可达性及生命周期。单次采样可能早于 WindowServer 激活。该装配器不强制启动作业，不修改登录策略，也不证明首帧、输入或桌面已经工作。

## 有界会话观察

给既有 `probe_route_a_fileset_entry.py` 调用选择 `--launchd-session --userspace-window --timeout 300`。需要 `--machine tb371fc --tb371fc-native-devices`、只读的 `--ufs-lun0` 和对应的 `--owner-root-manifest`。保留已有签名、镜像、入口及参数要求，包括 `rd=ufs0 native-ufs-apfs-root=1`。该模式与 RAMDisk、半虚拟 PCIe、断点观察器和 msgbuf 采集互斥。

入口检查后继续执行。该模式关闭逐次异常日志，避免普通系统调用及中断耗尽预算。串口仍受 16 MiB 上限约束。只接受此次运行的一条完整进程记录和五条有序的 IOKit 查询。超时、显式错误、重复记录、异常退出和输入变化都会使采样失败。收回 QEMU 进程后再次核对串口。

`launchd_session_sample_observed` 只表示观察到该协议的一次完整样本。它保留 `proxy`、`inactive`、`absent` 等原始状态。串口文本无法认证发送方，也无法证明 Mach 服务可达、渲染成功或桌面存活。`os_boot_verified` 和 `userland_execution_observed` 均保持为假。

### 可选的同次运行画面

同时传入 `--tb371fc-memory-profile=896m-fb --session-scanout`，需支持 Pixman 和固件显示的 TB371FC QEMU。观察器通过同一进程的 QMP 在入口单步结束时和收到会话记录后分别暂停取样，指定 `firmware-framebuffer` 的第 0 个图形输出。两次采集共用原观察时限和 16 MiB 单文件限制。不连接宿主显示设备。

采集时仅给目录所有者访问权限。输出目录的 `entry.ppm` 与 `session.ppm` 包含私有画面，勿提交或上传。按 2944 × 1840 的 RGB24 全帧计算摘要和变化像素数，退出后检查文件未变。零变化也是有效观测。内核文字也会改变画面，要确认交互式桌面还需验证合成来源和输入引起的后续帧。

### 可选的 syslogd 请求与应答

在上面的 `build_route_a_macos_service_root.py` 命令中加 `--syslog-query` 即可装入带只读查询的作业。根中须有同构建的 `/usr/bin/syslog`、`/usr/sbin/syslogd` 和声明 `com.apple.system.logger` 的原版作业。两个程序都须是唯一的常规文件，单个不超过 32 MiB。装配器对照输入 tar 与卷内回读的大小和 SHA-256，将两个摘要写入 `syslog_query_sha256`。摘要描述镜像里的文件，运行时映射和来源需要单独核实。更改镜像后重新生成匹配的 OwnerRootManifest。

也可单独生成下列作业归档，供其他离线装配流程使用。不要向已包含 sessioncheck 的镜像重复安装。

```sh
python3 scripts/route_a_macos_service_probe.py --syslog-query --output "$OUTPUT/session.tar"
```

在原有 fileset 会话命令中加 `--require-syslog-reply`。只有基本样本的旧镜像会在此模式下失败。成功样本在 `launchd_session.syslogd_config` 给出 PID 和 `reply_observed`，不输出配置内容。阻塞仍受同一个客体观察时限约束。

查询依据为 Apple 公开的 [syslog-406 客户端](https://github.com/apple-oss-distributions/syslog/blob/69d8586e9a599c304e1b702a9c2830e2f78126d5/util.tproj/syslog.c)、[libsystem_asl](https://github.com/apple-oss-distributions/syslog/blob/69d8586e9a599c304e1b702a9c2830e2f78126d5/libsystem_asl.tproj/src/asl.c) 和 [syslogd](https://github.com/apple-oss-distributions/syslog/blob/69d8586e9a599c304e1b702a9c2830e2f78126d5/syslogd.tproj/dbserver.c)。无附加参数的 `syslog -config` 经 ASL 请求服务状态。客户端查询失败也可能退出 0，因此要求唯一的已知存储类型 `dbtype` 及无符号整数 `mps_limit`。拒绝空回复、未知存储类型和重复字段。目标构建是否保留这一接口仍需实测。

探针在请求两侧核对 PID、父进程、活动状态、秒级启动时间和 `ps comm` 路径，再查一次服务和探针本身的作业。后两次进程采样只能排除可见的更换或退出。命令名可能来自 argv，无法认证 Mach-O、加载地址、回复发送者或排除同秒 PID 复用。此记录不授予持续运行、系统启动或桌面资格。

### 查询期间的 WindowServer

启用查询后，探针还会比对三次 `launchctl list` 中的 WindowServer 作业。若开始时已经看到该进程，则在 syslogd 查询前后分别检查父进程为 PID 1、进程状态、秒级启动时间和相同的 `/System/Library/…/WindowServer` 路径。依据 [Darwin ps 的 state 实现](https://github.com/apple-oss-distributions/adv_cmds/blob/6bed8737a34dbb54782a18f47dccf933a9967a12/ps/print.c#L450-L501)，两个服务的进程检查都拒绝带退出标记 `E` 的状态。

只有这些观察相符时，串口才附加 `pid_windowserver`，报告才含有 `launchd_session.windowserver.pid` 和 `matched_across_query=true`。旧探针或默认探针的 `WindowServer=observed` 只描述初始快照。进程更替、消失或无法复核时保留独立的 syslogd 应答和五条设备查询，不授予跨查询匹配。探针不等待登录，也无法判断合成是否成功。
