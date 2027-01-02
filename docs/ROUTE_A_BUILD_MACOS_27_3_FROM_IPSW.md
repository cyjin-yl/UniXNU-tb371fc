# 从 IPSW 构建 TB371FC 的 macOS 27.3：最佳实践

状态：2027-01-02，macOS 27.3（26C5035r）。按下面的步骤做出的根卷已在平板上启动：根和 Data 挂载、服务启动、`loginwindow` 与
`WindowServer` 不再崩溃。**屏幕上还没有画面，也还没有设置助理**，当前卡点见
[首次启动的坑](ROUTE_A_FULL_ROOT_FIRST_STARTS.md)。

细节各有专文，本文只讲顺序、命令和每步必须通过的检查：
[整卷根与装载器](ROUTE_A_TB371FC_HW_LOADER.md)、[丢失文件与教训](ROUTE_A_FULL_ROOT_LOSSES.md)、
[内核](ROUTE_A_MACOS_KERNEL.md)、[Metal 驱动](ROUTE_A_MACOS_METAL_BUNDLE.md)、[microSD 根](ROUTE_A_MICROSD_ROOTFS.md)。

## 开始之前

- **版权**：IPSW、解出的文件、转换后的程序、着色器和装好的镜像都不能公开，也不进仓库。仓库只放工具和说明。
- **密钥**：根卷签名私钥不放进构建目录，更不放进会丢或会共享的盘。
- **磁盘**：必须用固态盘，至少留 150 GB。机械盘上做过一次，系统盘被拖死，机器只能重启。
- **一次只跑一个重任务**，用 `systemd-run -p MemoryHigh=… -p MemoryMax=…` 限内存，并看 `/proc/pressure/io`。
- **版本要配套**：根卷、共享缓存、内核集合必须来自同一个 IPSW。
- 16 核加固态盘，全部步骤约 20 分钟。

需要的工具：`ipsw`（用过 3.1.764）、[libdmg-apfs](https://github.com/cyjin-yl/libdmg-apfs) 的 `apfs-tool`（**要先打上**
`patches/libdmg-apfs-0001`、`0002` 两个补丁，否则 cryptex 里 3551 个 LZBITMAP 文件读不出）、Sosetta、Python 3。

```sh
T=scripts/route_a_tb371fc_hw_loader    # 下文都从仓库根目录运行
W=/固态盘/build; APFS=…/apfs-tool; SOSETTA=…/sosetta; KERNEL=…/kernel.macho; OWNER_KEY=…/owner.pem
umask 077; mkdir -p $W; export TMPDIR=$W/tmp SOSETTA_SNAPSHOT_DIR=$W/snap; mkdir -p $TMPDIR $SOSETTA_SNAPSHOT_DIR
```

## 1. 从 IPSW 取出两个映像

```sh
ipsw extract --device Mac14,7 --dmg fs  --flat -o $W/dmg mac.ipsw     # 系统卷
ipsw extract --device Mac14,7 --dmg sys --flat -o $W/dmg mac.ipsw     # OS cryptex
for f in $W/dmg/*/*.aea; do ipsw fw aea "$f" -o $W/dec; done          # 解密；得到 sys.dmg 与 os.dmg（自己改名）
ipsw extract --dyld --dyld-arch arm64e --device Mac14,7 -o $W/dsc mac.ipsw
```

**检查**：`apfs-tool dec/sys.dmg verify`、`apfs-tool dec/os.dmg verify`；`SystemVersion.plist` 的版本号与 IPSW 一致。

## 2. 解包

```sh
$APFS $W/dec/sys.dmg -q extractall / $W/sys
$APFS $W/dec/os.dmg  -q extractall / $W/os && mv $W/os/System/Library/dyld $W/os.dyld
```

**检查**：退出码必须是 0。**不要只看最后一行日志**：曾经整批 3551 个文件全失败，末尾却像是成功。第 5 步会把每个文件的路径和大小与苹果映像逐一核对。

**不要自己挑文件，更不要按可执行权限挑。** 为省时间只解包“看起来像程序”的文件，就漏掉了 `/usr/lib/pam` 的 17 个模块（权限 0444，名字以 `.so.2` 结尾），
结果是选完语言后不能自动登录临时账户，系统自己重启。完整解包后 `make_full_root.py code` 按文件头找代码，不看权限和名字。
如果只解包了一部分，就要对根卷里其余每个不小于 4096 字节的文件读文件头，确认没有 arm64 代码（51605 个文件约 1 分半钟）。

## 3. 转换共享缓存

```sh
C=$(dirname $W/dsc/*/dyld_shared_cache_arm64e)
python3 $T/cache_plan.py $C/dyld_shared_cache_arm64e $W/plan.json $W/images.txt; mapfile -t I < $W/images.txt
$SOSETTA cache-translate --cache $C/dyld_shared_cache_arm64e "${I[@]}" --threads 10 --apply-pauth --leave-unproven-pac \
  --preserve-unsealed-fips --pacga-policy qarma5-svc-v1 --pacga-kernel $KERNEL --output-dir $W/cout --report $W/cache-code.json
$SOSETTA cache-seal --cache $C --translated $W/cout --plan $W/plan.json --output $W/cache --report $W/cache.json --keep-patch-table
```

**检查**：27.3 有 4142 个映像，4140 个进入计划。两个 `libcorecrypto` 变体有意略去。

## 4. 转换程序，准备 Data 卷

```sh
R="--tree $W/sys --cryptex $W/os --image $W/dec/sys.dmg --cryptex-image $W/dec/os.dmg --apfs-tool $APFS --sosetta $SOSETTA \
   --pacga-kernel $KERNEL --work $W/work --output $W/out --own-tree $OWN --shared-cache $W/cache --shared-cache-report $W/cache.json"
python3 $T/make_full_root.py code $R --jobs 8      # 可中断，再次运行会接着做
python3 $T/make_full_root.py data $R
```

`$OWN` 是自己的文件树：Metal 驱动、着色器包、外设固件、自己的服务。

**检查**：27.3 有 5358 个程序，41 个被 Sosetta 拒绝（`wc`、`ping`、`zip`、`smbd` 等）。数目变了就先看 `work/code.json` 里的原因。

## 5. 装配根卷

```sh
python3 $T/make_full_root.py image $R --expect-refused 41 --shell
```

它解除封印、扩到 24 GiB、写入转换后的程序（保留苹果的属主、权限和标志）、cryptex、共享缓存和信任缓存，并为只在 cryptex 里的库建链接。

**检查**：`lost.json` 必须是空的。丢失数不为 0 就停，不要用 `--expect-lost` 放行没看过的名单。

## 6. 签名

```sh
U=$($APFS $W/out/root.raw volumes | awk 'NR==2{print $2}')
python3 scripts/route_a_owner_ram_root/hash_table.py --private $OWNER_KEY --image $W/out/root.raw --volume-uuid $U --output $W/out/root.vroot
```

签名之后根卷一个字节都不能改。改了就重新签，并重新打包内核：内核里带着根卷的哈希。

## 7. 内核集合与启动镜像

内核集合用 `scripts/build_route_a_macos_fileset.py` 组装，逐个用 `--root` 指明驱动（[例子](ROUTE_A_MACOS_SECURITY_REGISTRATION.md)）。
**完整系统比小根卷要求更多驱动**：`WindowServer` 启动时等 `clocksyncd`，后者又等内核里的时钟服务。查到四层，缺一不可：
  1. 集合里要有 `IOTimeSyncFamily` 和 `IOgPTPPlugin`；
  2. 两者和 `IONetworkingFamily` 都要作为**根**列出。只被依赖带进来的 kext 会丢掉启动条件（personalities），服务不会出现；
  3. I/O registry 里要有一块 `IOEthernetInterface`，时钟管理器用它的地址做编号。只接在网络栈上的网卡不算
     （`package/Tb371fcInput/EthernetPort.cpp`）。

  4. 集合里要有 `com.apple.driver.driverkit.serial`。Apple 的一个驱动扩展匹配 `IOUserResources` 并要求这个 kext；缺了它，内核一直等，
     `IOUserResources` 一直是 busy，而 `configd` 要等 IOKit 安静下来才给网卡起名 `en0`、`en1`。

  四层齐了以后，真机上（2027-01-01）：网卡有了名字，`IOTimeSyncClockManager` 和 `IOTimeSyncgPTPManager` 出现，`clocksyncd` 在运行，
  `WindowServer` 完成初始化并向显示驱动提交了一次画面。之后再加 `com.apple.filesystems.lifs`（`fskitd` 要它，`storagekitd` 又等 `fskitd`），设置助理的第一页就在真机上出现了。

**自己的 Metal 插件要有 `restricted` 标记**：没有它，`WindowServer` 等 30 秒后以 "No suitable Metal devices present" 退出，反复重启。
`make_full_root.py` 现在会设这个标记，真机上已确认有效。

```sh
python3 $T/pack.py --kernel kernelcache.macos.plain.macho --seed-file seed.bin --ram-size 0x120000000 --owner-manifest $W/out/root.vroot \
  --trust-cache $W/out/TrustCache.bin --placeholder-boot-policy --boot-uuid $U --sd-root --sd-part-guid $CARD_P1_GUID \
  --sd-lba-range $LBA:$SECTORS --sd-hash-table --first-light --command-line "$ARGS" --output boot.img --report boot.json
python3 scripts/route_a_first_light/recovery_image.py --image boot.img --dtb $DTB --output macos.recovery.img
```

`$ARGS` 里容易漏、漏了就难查的：

| 参数 | 没有它 |
|---|---|
| `first-light-run=forever` | 约 50 秒后被看门狗重启，没有 panic |
| `panic_on_crash_disabled=1` | `init_featureflags` 崩溃时整机 panic（原因未明，这只是绕过） |
| `launchdsuffix=release`、`ignition_level=0`、`ignition_force_dylib_root=rootfs` | dyld 找不到库，或找不到调试版 launchd |
| `tb371fc-gpu=12 tb371fc-display=1` | 没有 Metal 设备和显示，WindowServer 中止 |

每次换镜像，先与上一份能启动的 `boot.json` 比较参数。

## 8. 写卡

- 分区表写明 `first-lba: 34`（`sfdisk` 默认是 2048）。第 1 分区 exFAT，放启动菜单和 `macos-full.img`；第 2 分区类型 APFS，名字 `tb371fc-macos-data`。
- `macos-full.img` 必须连续存放，`$LBA` 就是它的起点。**以后只能原地覆盖**，不能删掉重建。
- Data 卷用 `card_data.py pack` 和 `card_data.py write`。**它会清空该分区**；用户建了账户以后不要再写。
- 写完先丢掉页缓存，再读回比对 SHA-256。

## 9. 以后更新：不拔卡，只写变化

```sh
python3 $T/card_delta.py old/root.raw new/root.raw delta/d
```

在启动菜单的“诊断终端”里，把 `d.bin.N`、`d.sh.N`、`d.back.N` 经 USB 串口传到 `/run`，依次：降低 SD 时钟（`echo 50000000 > /sys/kernel/debug/mmc0/clock`）、
`sh d.sh.N d.bin.N macos-full.img`、`sync`、丢缓存、`sh d.back.N macos-full.img | sha256sum` 与 `d.bin.N` 的哈希比较。再换内核镜像并重启。
实测：补回 3467 个文件改变了 183 MiB，写入加校验 40 秒；加 38 个链接改变 27 MiB，14 秒。

## 哪些做过，哪些没有

- 第 1 至 8 步各做过一遍；第一版缺 cryptex 的 3467 个文件，是用一次性脚本补进去的。**用第 2 步的完整解包从头跑到尾，还没有做过。**
- App cryptex（Safari）没有装入；DriverKit 的共享缓存没有转换，驱动扩展不能启动。
- 41 个程序没有转换，不能运行。
