# 完整 macOS 根卷：交接（2027-01-01）

目标：新的 256 GB 卡上跑完整的 macOS 27.3，首次启动走 Apple 的设置助理（账户由用户自己建），全部外设可用。

## 现在到哪了

- **真机上看到的**（根卷 `out4`、内核 `v76`）：`WindowServer` 正常画图（82 帧、159 次 GPU 提交），用户看到鼠标能动；`loginwindow` 启动了设置助理的第一页
  "语言选择"，**但窗口没有出现**。等待链：Language Chooser → `storagekitd` → `fskitd` → 内核缺 `com.apple.filesystems.lifs`。
- 原因和每个坑：[ROUTE_A_FULL_ROOT_FIRST_STARTS.md](ROUTE_A_FULL_ROOT_FIRST_STARTS.md)。
  从 IPSW 构建：[ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md](ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md)。

## 下一步（按顺序）

1. **`v77`（已打包，等上卡）：集合加 `lifs`、`autofs`、`hfs.kext`，根卷用 `out5`（含 DriverKit）。**
   - 集合：云端容器里 `dchain.sh` 的根列表已加这三个，成功时 `dchain.out` 为 `DCOL-OK`；送到工作站 `kern/kc.macho`。
   - 打包：先把 `kern/k1.json` 改名存档（不然拒绝覆盖），再把 `k4.sh` 里的 `out4` 换成 `out5` 存为 `k5.sh`，
     `XA='panic_on_crash_disabled=1 first-light-run=forever first-light-profile=30 dk=0x1001' bash k5.sh 27776 xnu-macos-v77`。根卷和内核必须一起换。
   - 上卡：先重启平板，用户在启动菜单点"诊断终端"；工作站 `~/uefi-first` 里 `bash dkwait.sh xnu-macos-v77 <full-root>/delta45`（最多等 12 小时，自动完成）。
     卡上现在是 `out4`，所以用 `delta45/`（`out4`→`out5`）；`d45.out` 出现 `D45` 才算好。`delta5/` 相对 `out3`，不要用。
   - 看结果：`fskitd` 不再反复退出，语言选择窗口出现。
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
4. 仍在崩溃：`watchdogd`（缺看门狗服务）、`IOMFB_bics_daemon`、`apsd`、`init_featureflags`。`mobileactivationd` 起不来（`posix_spawn` 返回 Operation not permitted；它不在没有转换的 41 个程序里，原因未查），可能影响设置助理；不伪造激活。`apsd` 仍因 `ProductType` 为空退出，换型号名没有解决。`audiomxd` 约 73%、`configd` 约 44% CPU，网卡有名字后
   仍然如此，原因未查。无代码 kext `autofs` 的签名被拒绝。41 个程序 Sosetta 不转换。Safari（App cryptex）未装。
5. 外设与性能：[ROUTE_A_MACOS_PERIPHERALS_PLAN.md](ROUTE_A_MACOS_PERIPHERALS_PLAN.md)。下载的程序：第一次 JIT、第二次用上次的 AOT，还没有做。

## 规矩

- 含 Apple 代码或固件的镜像、缓存、签名密钥、Wi-Fi 密码、配对凭据都不进仓库；开发盘上也不放密钥和密码。
- `tb371fc-macos-data` 分区有了用户账户以后，不经用户同意不重写。
- 机械盘上同一时间只有一个慢速读取；重活放开发盘，并限制内存。
- 平板上只写 `recovery_a`；根卷文件在卡上**原位覆盖**，不能重建（内核按扇区找它）。
