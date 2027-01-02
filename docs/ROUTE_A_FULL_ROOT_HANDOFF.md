# 完整 macOS 根卷交接（2027-01-02）

替身、停用和缺失的完整清单：[ROUTE_A_STAND_INS.md](ROUTE_A_STAND_INS.md)。补完一项就改那里。

目标：新的 256 GB 卡上跑完整的 macOS 27.3，首次启动走 Apple 的设置助理（账户由用户自己建），全部外设可用。

## `v83` + `out9` 真机复测

平板运行 macOS 27.3，Darwin 25.5.0，8 个 CPU。对照从卡上读回的 v83 镜像，
`out9/root.vroot` 和 `out9/TrustCache.bin` 逐字节匹配，加载器描述符的校验和正确。
v82 与 v83 的 SD 根卷区间相同，启动参数里只有时钟下限变了。

| 项目 | 2027-01-02 的实测范围 |
|---|---|
| 本地登录 | `sysadminctl` 选中了预期账户，重启后仍需在登录窗口输入。正常登录后 Finder、Dock、SystemUIServer 与 WindowServer 都在运行。自动登录的验收条件是开机后无人输入就能进入同一账户的桌面。 |
| 钥匙串 | 分别在串口的系统会话与登录用户的图形会话中，用 `security` 创建独立临时文件钥匙串，写入随机测试项，锁定、解锁、读回比对并删除。用户会话还单独删除了测试项。两次搜索列表均恢复原值，用户默认钥匙串也与测试前一致。iCloud 钥匙串及硬件密钥另需验证。 |
| Apple 账户 | `accountsd`、`akd`、`apsd`、`trustd` 和 `securityd` 都在运行。经 Wi-Fi 请求 `www.apple.com` 和 `idmsa.apple.com` 均通过 TLS 验证，HTTP 200。`account.apple.com` 有过 403 和超时。`akd` 的日志仍有生成密钥对失败和获取 DeviceIdentity 证书失败。系统登录尚待解决。 |
| 图形 | 物理帧缓冲 2944×1840，逻辑桌面 1472×920。NativeMetal V2 识别 Adreno 650。`metal_check` 的拷贝、纹理和清屏通过，`a650_half_fma`、`a650_subgroup`、`a650_compute` 都是零错误，绘制覆盖 1024 个像素，错误像素为零，程序退出 0。`window_check` 成功创建渐变窗口。桌面实际帧率和 1% low 仍需测量。 |
| 功耗 | 本次启动的 `PerfPowerServices` 多次采样占用约一个 CPU 核。后续用带 SMC 支持的内核对照，并检查 USB 和温度读数。 |
| Wi-Fi | `networksetup` 配对出有线 `en1` 与无线 `en2`。从断开状态启动新版 [Wi-Fi 循环](../package/MacRelay/README.md#wi-fi-selection-and-recovery) 后，驱动转为 RUN，取得 DHCP 地址，HTTPS 可用。`out9` 仍含旧脚本。 |
| 重启 | 两次从 v83 正常重启进入启用调试的 7.3.11 recovery，SDR50 下全文件读回和错误计数检查通过。[SD 断电顺序与验证记录](ROUTE_A_MICROSD_ROOTFS.md#warm-handoff-and-power-off-on-tb371fc-2027-01-02) |

## `v82` 及更早版本的历史记录

- **macOS 桌面出来了**（2027-01-02，`v82` + `out9`，用户亲眼确认，日志也对得上）：用户用自己的账户登录，Finder、Dock、菜单栏在运行。
  "天气"和 `UIKitSystem`（Catalyst 程序，补丁表修好以前一启动就退出）在运行。
- 桌面上弹出"**XProtect 已损坏**"：不是坏文件。`XProtect.app` 在数据分区（`/Library/Apple`），转换后只有我们的临时签名，`syspolicyd` 因此拒绝它。弹窗点"取消"，不要移到废纸篓。**还没有修。**用户定的方向是[透明转译](ROUTE_A_SOSETTA_TRANSPARENT.md)：文件保持原签名，运行时才转译。
  在修好以前，XProtect 的清除程序不工作。不要用关掉 Gatekeeper 的办法解决。
- **用户登录成功**（2027-01-02，真机日志：控制台属于 uid 501，约 190 个进程）。
  先给账户加了 `;DisabledTags;SecureToken`，再设密码；`dscl . -authonly` 对的通过、错的被拒。
- 登录前后用户看到"WindowServer 意外退出"。日志里它在切换会话时以代码 0 退出，没有崩溃报告，之后一直在运行；提示框从哪来还没有查清。
- **卡上现在是 `v82` + `out9`**，已启动，用户用存下来的密码重新登录过。启动后 4 分钟里没有新的 Catalyst 程序崩溃报告；这些程序能不能正常用，还没有逐个打开看。
  以后的根卷差异都相对 `out9` 做。新建账户能否存下密码（`no_sep_credential.py`）还没有试过。
- **Apple 账户登录受阻**。`akd` 报告 `Failed to generate keypair`、`Error getting certs from DeviceIdentity`。本机软件钥匙串与设备证明的依赖分别见[服务支持情况](ROUTE_A_NPU_AND_APP_STORE.md#app-store)。
  在向导里点"稍后设置"后它不翻页，重启后又从这一页开始，原因没有查清。
  改用苹果的管理设置跳过这一页：`/Library/Managed Preferences/com.apple.SetupAssistant.managed.plist`，`SkipCloudSetup` 和 `SkipSetupItems`=`AppleID`（系统认它是强制设置）。设置以后，用户重新登录并到了桌面。
  结束向导进程会把用户退回登录窗口，做之前先告诉用户。
- **用户的账户已经在 `tb371fc-macos-data` 里：不截屏，不重写数据分区，不在日志和文档里写账户名。**
- 原因和每个坑：[ROUTE_A_FULL_ROOT_FIRST_STARTS.md](ROUTE_A_FULL_ROOT_FIRST_STARTS.md)。
  从 IPSW 构建：[ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md](ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md)。

## 早期调试记录和待验项目

0. **让用户能登录。** 系统要先在安全芯片里建凭据，失败后连普通密码也放弃（`opendirectoryd` 日志：`Failed to create first SEP credential`）。
   - 现有账户：已修好（见上）。
   - 以后的账户：`no_sep_credential.py` 改 `PlistFile`，转换后已放进 `out9`（基于 `out8`）。还没有启动过。
   - `out8`（工作站，已签名，差异在 `delta8/`，360 MiB）恢复了共享缓存的补丁表，小组件和所有 Catalyst 程序都要它。还没有装到卡上。
   - 占满一个核的 `PerfPowerServices`：在用户的平板上用 `launchctl disable system/com.apple.PerfPowerServices` 停用了，下次启动生效（SIP 不让当场停）。代价是没有它收集的用电统计。根因未解决。
   - **设置里的 Wi-Fi 页面**：苹果怎样认定 Wi-Fi 网卡已经查清，见 [QcaWifi 的说明](../package/QcaWifi/README.md)最后一节。请求格式已经读出，第一版写在 `package/QcaWifi/Airport.c`（状态、扫描、结果、开关、加入、离开）。**2027-01-02，QEMU**：系统已经把它认作 Wi-Fi 网卡，开关显示 On，扫描能发起；取结果的时序刚修好，还没跑。平板上还没跑。下一步：QEMU（`usb-ethernet-as-wifi=2`）里看三个测试网络能否列出、加入；然后做 v83 上平板，平板上还要把旧的有线服务换成 Wi-Fi 服务（两条命令，见 QcaWifi 的说明）。v83 还带电量修复（#308）。`scripts/route_a_guest_lab/network.plist` 里的旧服务也要去掉或改掉，还没做。
1. **选完语言后的黑屏已过**（真机，`v80` + `out7`，日志）：设置助理通过了安全检查，`applicationDidFinishLaunching`，语言 zh-Hans，列出 257 个国家和地区，在检查更新和网络。屏幕上看到什么还要用户确认。
   原因和改法：它用 `aks_fv_sidp_status`（`IOService:/IOResources/AppleKeyStore`，选择子 0x54，操作 0x1a）问安全芯片；没有这个节点时库返回笼统错误，它就弹"需要修复安全状态"并永远等待，提示框被它自己的黑色遮罩盖住。
   `package/Tb371fcKeyStore/NoKeyStore.cpp`（启动参数 `tb371fc-no-keystore=1`）提供这个节点：0 号"打开连接"成功，这一问答 `kIOReturnUnsupportedMode`（本板没有这种保护），其余一律拒绝并记下谁问了什么。
   下一版把用户端的类名改成 `AppleKeyStoreUserClient`，因为苹果的沙箱规则按类名放行（QEMU 里 `containermanagerd` 被沙箱拒绝过）。
   **用户一旦建了自己的账户，`tb371fc-macos-data` 分区就是用户的数据：不许重写，不截屏。**
   另外：`PerfPowerServices` 一直占满一个核；`audiomxd` 不停向 `configd` 查一个系统配置项；`ctkd`、`SetStoreUpdateService` 和几个小组件反复崩溃。
2. **AES 替身**：直接拒绝会让 AppleImage4 在启动时崩溃（QEMU：`encryption failed`）。改成了软件 AES-256-CBC、每次启动随机密钥；先在 QEMU 里验证，再上平板。
   **显存**：全屏 RGBA16F 纹理分配失败，原因是 256 MiB 的程序窗口满了（`v78` 真机证实：语言页用到 432 MiB，窗口改为 512 MiB 后没有一次失败）。用量看 `sysctl kern.tb_gpu_clients`。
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
5. 外设与性能：[ROUTE_A_MACOS_PERIPHERALS_PLAN.md](ROUTE_A_MACOS_PERIPHERALS_PLAN.md)。下载的程序：第一次转译、第二次用上次的 AOT，设计见[透明转译](ROUTE_A_SOSETTA_TRANSPARENT.md)，还没有做。

## 规矩

- 含 Apple 代码或固件的镜像、缓存、签名密钥、Wi-Fi 密码、配对凭据都不进仓库；开发盘上也不放密钥和密码。
- `tb371fc-macos-data` 分区有了用户账户以后，不经用户同意不重写。
- 机械盘上同一时间只有一个慢速读取；重活放开发盘，并限制内存。
- 平板上只写 `recovery_a`；根卷文件在卡上**原位覆盖**，不能重建（内核按扇区找它）。
