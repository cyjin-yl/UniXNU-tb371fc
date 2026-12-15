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

卷内容变化后须用最终镜像重新生成匹配的 OwnerRootManifest。沿用 [fileset 路径](ROUTE_A_FILESET_NATIVE.md) 的 native GENI/GIC、只读 `--ufs-lun0` 和根参数要求。可选的 [896m-fb](ROUTE_A_QEMU_ENTRY.md) 提供早期显存。只启用 GIC 不能满足 UFS 的原生设备要求。

启动时检查 `ROUTE_A_SESSION_V1` 记录，分别核实服务注册、进程、Mach 服务可达性及生命周期。单次采样可能早于 WindowServer 激活。该装配器不强制启动作业，不修改登录策略，也不证明首帧、输入或桌面已经工作。
