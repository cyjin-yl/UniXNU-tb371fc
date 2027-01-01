# 完整 macOS 根卷：交接（2027-01-01）

目标：新的 256 GB 卡上跑完整的 macOS 27.3，首次启动走 Apple 的设置助理（账户由用户自己建），全部外设可用。

## 现在到哪了

- **真机上看到的**（内核镜像 `v75`）：`en0`（Wi-Fi，自动连上）、`en1`（USB）有名字；时钟服务出现；`loginwindow` 不再退出；
  `WindowServer` 完成初始化、提交一次画面，30 秒后因为没有 Metal 设备退出，反复重启。**还没有看到图形界面。**
- 原因和每个坑：[ROUTE_A_FULL_ROOT_FIRST_STARTS.md](ROUTE_A_FULL_ROOT_FIRST_STARTS.md)。
  从 IPSW 构建：[ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md](ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md)。

## 下一步（按顺序）

1. **带 `restricted` 标记的根卷 + `v76` 内核。** 构建目录（工作站开发盘上的 `UniXNU-tb371fc/full-root`）里：
   - 根卷 `out4/root.raw`，由 `s4.sh` 改好，`s4b.sh` 去掉旧哈希表后重新签名；`s4b.out` 出现 `SIGNED4`、`N` 等于 `50733056` 才算好；
     差异在 `delta4/`。
   - 打包：`XA='panic_on_crash_disabled=1 first-light-run=forever first-light-profile=30 dk=0x1001' bash k4.sh 27776 xnu-macos-v76`，
     出现 `KDONE`。内核里有根卷的哈希，**两个必须一起换**。
   - 上卡：用户在启动菜单点"诊断终端"；工作站 `~/uefi-first` 里 `bash dkput.sh xnu-macos-v76 <full-root>/delta4`（先写差异，再写内核，
     逐块读回比对，再启动）。`dkput.sh` 是新写的，**还没有用过**；它调用的 `delta.sh`、`kput.sh` 都用过。
   - 看结果：`/usr/local/bin/metal_check` 不再 `FAIL device`；`WindowServer` 日志没有 "No suitable Metal devices"；`apsd` 不再崩溃。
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
4. 仍在崩溃：`watchdogd`（缺看门狗服务）、`IOMFB_bics_daemon`、`init_featureflags`。`audiomxd` 约 73%、`configd` 约 44% CPU，网卡有名字后
   仍然如此，原因未查。无代码 kext `autofs` 的签名被拒绝。41 个程序 Sosetta 不转换。Safari（App cryptex）未装。
5. 外设与性能：[ROUTE_A_MACOS_PERIPHERALS_PLAN.md](ROUTE_A_MACOS_PERIPHERALS_PLAN.md)。下载的程序：第一次 JIT、第二次用上次的 AOT，还没有做。

## 规矩

- 含 Apple 代码或固件的镜像、缓存、签名密钥、Wi-Fi 密码、配对凭据都不进仓库；开发盘上也不放密钥和密码。
- `tb371fc-macos-data` 分区有了用户账户以后，不经用户同意不重写。
- 机械盘上同一时间只有一个慢速读取；重活放开发盘，并限制内存。
- 平板上只写 `recovery_a`；根卷文件在卡上**原位覆盖**，不能重建（内核按扇区找它）。
