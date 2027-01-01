# 完整 macOS 根卷：交接（2027-01-01）

替身、停用和缺失的完整清单：[ROUTE_A_STAND_INS.md](ROUTE_A_STAND_INS.md)。补完一项就改那里。

目标：新的 256 GB 卡上跑完整的 macOS 27.3，首次启动走 Apple 的设置助理（账户由用户自己建），全部外设可用。

## 现在到哪了

- **真机上看到的**（根卷 `out5`、内核 `v77`）：**Apple 设置助理的第一页"语言选择"出来了**（用户亲眼确认）。Wi-Fi 自动连上，`WindowServer` 正常画图。
  选择语言有效（`zh-Hans` 已保存），**但之后又回到语言页**：`SetupAssistantSpringboard` 报 `Failed to create SetupUserSession` 后退出，`loginwindow` 重来。原因未查清，这是当前第一要务。动画慢：大纹理分配失败，线程在等显存（`tb371fc-gpu-pool=256`）。
- 原因和每个坑：[ROUTE_A_FULL_ROOT_FIRST_STARTS.md](ROUTE_A_FULL_ROOT_FIRST_STARTS.md)。
  从 IPSW 构建：[ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md](ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md)。

## 下一步（按顺序）

1. **设置助理回到语言页的原因已查清**：`mbsystemadministration` 要把临时用户目录放进内存磁盘映像，`diskimagescontroller` 报
   "Cannot find IO object of class AppleDiskImagesController"（153），内核集合缺 `com.apple.driver.AppleDiskImages2`。`v78` 加上它，并一次补齐纯软件模块
   （`smbfs`、`cd9660`、`udf`、`webdav`、`SCSITaskUserClient`、`IOUserEthernet`、`Compression`、`AppleEncryptedArchive`；`nfs` 因缺六个 `_MALLOC` 类内核入口的映射被拒绝，未加）。**`v78` 已构建**，配根卷 `out6`（`s6.sh`、`k6.sh`，差异 `delta6/`），等上卡：`bash dkwait.sh xnu-macos-v78 <full-root>/delta6`。
   **显存**：全屏 RGBA16F 纹理分配失败，推测是 256 MiB 的程序窗口满了（未证实）；`v78` 前 8 个高位窗口改为 512 MiB，并有 `sysctl kern.tb_gpu_clients` 可直接看。
   **正确做法（用户要求自适应）**：像 Linux 一样每个程序一张 GPU 页表（`CP_SMMU_TABLE_UPDATE`），各有 16 GiB 地址，就不需要固定窗口。未做。
   **换内核的步骤**：`kern/k1.json` 改名存档（不然拒绝覆盖）；`XA='panic_on_crash_disabled=1 first-light-run=forever first-light-profile=30 dk=0x1001' bash k5.sh 27776 xnu-macos-vNN`；
   重启平板，用户在启动菜单点"诊断终端"；工作站 `~/uefi-first` 里 `bash dkwait.sh xnu-macos-vNN <空目录或差异目录>` 自动完成（只换内核用 `kput.sh`）。
   卡上现在是 `out5`，以后的根卷差异都要相对 `out5` 做。**用户建了账户以后，数据分区不许重写。**
2. **DriverKit（驱动扩展）。** 已答应用户修好后去掉 `dk=0x1001`。专用共享缓存在 cryptex 的
   `/System/DriverKit/System/Library/dyld/`，66 个库，25 MB，已取到 `dkc/`；脚本 `dk.sh`，日志 `dk.out`。
   - 66 个库里只有 `libcorecrypto` 被拒绝，因为它的 FIPS 封印：Apple 只给主库重新封印，所以它和已知的两个变体同类；而且这个缓存小，
     封印所指的位置在缓存里根本没有映射（`0x181cc0000`），自检本来就读不到。
     补丁 [route-a-sosetta-driverkit-fips.patch](../patches/route-a-sosetta-driverkit-fips.patch) 把两点如实记为"未封印"，其余检查不变；
     Sosetta 的 `cache_translate_admission` 28 项测试通过，没有为"读不到"单独加测试。**还没有提交给 Sosetta 仓库。**
   - **转换已完成**：缓存 66/66（`dkcache/`），`/System/Library/DriverExtensions` 的程序 22/22（`dkwork/code`）。还没有在真机上跑过。
   - `s5.sh` 把两者放进根卷 `out5/root.raw` 和 `out5/TrustCache.bin`（在 `out4` 的基础上，所以也含 Metal 标记），差异在 `delta5/`，
     `s5.out` 出现 `SIGNED5` 才算好。
   - 之后：同一个根卷打两个内核，一个带 `dk=0x1001`（先确认画面），一个不带（启动驱动扩展）。确认可用后，把 `s5.sh` 的步骤写进
     `make_full_root.py`（它的 `NOT_CONVERTED` 和 `cryptex_links()` 现在还跳过 DriverKit）。
3. 设置助理出来后截图（只在用户建账户之前）；之后当作用户自己的会话，不再截图。
4. 仍在崩溃：`watchdogd`（缺看门狗服务）、`IOMFB_bics_daemon`、`apsd`、`init_featureflags`。`mobileactivationd`、`cryptexd` 是**我们的内核**有意拒绝的（启动参数 `deny-exec` 的默认值，它们要安全芯片和 cryptex 卷），
   本该由 `exec-stand-in` 的替身接管并立刻断开连接，新根卷漏放了替身，客户端会一直等。替身源码在 `scripts/route_a_absent_service/unixnu_absentd.c`。
   放在数据分区不行：launchd 的系统服务必须在信任清单里，否则被 `Launch Constraint Violation (enforcing)` 杀掉（真机试过）。所以 `out6` 把它放在 `/usr/libexec/unixnu-absentd`
   并写进信任清单，内核参数 `exec-stand-in=/usr/libexec/unixnu-absentd`（还没有启动过）。自己的文件树里也已有它，`make_full_root.py` 以后会自动带上，可能影响设置助理；不伪造激活。`apsd` 仍因 `ProductType` 为空退出，换型号名没有解决。`audiomxd` 约 73%、`configd` 约 44% CPU，网卡有名字后
   仍然如此，原因未查。无代码 kext `autofs` 的签名被拒绝。41 个程序 Sosetta 不转换。Safari（App cryptex）未装。
5. 外设与性能：[ROUTE_A_MACOS_PERIPHERALS_PLAN.md](ROUTE_A_MACOS_PERIPHERALS_PLAN.md)。下载的程序：第一次 JIT、第二次用上次的 AOT，还没有做。

## 规矩

- 含 Apple 代码或固件的镜像、缓存、签名密钥、Wi-Fi 密码、配对凭据都不进仓库；开发盘上也不放密钥和密码。
- `tb371fc-macos-data` 分区有了用户账户以后，不经用户同意不重写。
- 机械盘上同一时间只有一个慢速读取；重活放开发盘，并限制内存。
- 平板上只写 `recovery_a`；根卷文件在卡上**原位覆盖**，不能重建（内核按扇区找它）。
