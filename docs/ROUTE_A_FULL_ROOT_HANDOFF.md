# 完整 macOS 根卷交接（2027-01-03）

替身、停用和缺失的完整清单：[ROUTE_A_STAND_INS.md](ROUTE_A_STAND_INS.md)。补完一项就改那里。

目标：新的 256 GB 卡上跑完整的 macOS 27.3，首次启动走 Apple 的设置助理（账户由用户自己建），全部外设可用。

## 2027-01-02 实机自动登录与新内核

`owner-01` 以 `1a046f4` 为基础，包含 `e3d2a7e` 的 SD 关机路径、
`6b26893` 的显示采样和指针更新、实机 AirPort 选择及板载固件。
校验过 86 个集合记录、31 项匹配配置与启动加载器。首次实机验证使用 `out9`，
启动镜像 SHA-256 为 `c8c90bbbd8f9244ff2cbbb196636da3ed7764778d616dc8ccaec6918f13b6c87`。
这次启动早于 `52ef778` 的指针覆盖范围检查和 `ef1d6ef` 的 SMC 采样改动。

在登录窗口前设置自动登录时，`sysadminctl -autologin status` 虽然显示已选择账户，
系统日志仍报告 `SACSetAutoLoginPassword error:22`，文件的修改时间也早于操作。
先正常登录，再在该用户的图形会话中用 `sysadminctl` 交互式配置，管理员选项放在
`-autologin set` 之前。设置文件的修改时间随即更新，权限为 `0600`，该次调用仍有
LocalAuthentication `Code=-10`，但设置密码的错误消失。会话和参数次序同时发生变化，
单项原因待分离。

从启动菜单选中镜像约 81 秒时仍在登录窗口。到 96 秒采样时，控制台已属于预期用户，
WindowServer、Finder、Dock 和 SystemUIServer 都在运行。整个启动过程只查询状态，
登录窗口未收到键盘输入。随后系统按锁屏设置正常锁定。Apple 账户仍需单独验证。

屏幕为 2944 × 1840，启动参数 `tb371fc-display-hz=144` 允许驱动测量到 144 Hz。
十个完整的 `TB FB: window` 记录中，九个可计算的 DPU 区间为 119.97–120.08 Hz。
在一个 10.005 秒的区间内，502 次提交中有 2 次超过预算，`present()` 均值
3.267 ms，最大 27.881 ms。另一个 10.000 秒区间有 178 次提交，最长一次
1112.747 ms。统计涵盖启动、登录和屏幕状态变化。实际画面更新率和 1% low
需要[独立的可见帧记录](ROUTE_A_MACOS_METAL_BUNDLE.md#measuring-high-refresh-scanout-on-tb371fc)。

`out9` 上原有的 Wi-Fi 循环再次出现链路中断。后续根卷只替换
`/usr/local/libexec/tablet-relay`，内容来自 `f39010a`。本地验证两份根卷的所有
4 KiB 数据块、签名与 APFS 内容。根卷清单版本加一，TrustCache 逐字节一致。
在 recovery 下核对新旧启动镜像，预备双向差分，对原文件原位更新 39 个范围，
合计 5,439,488 字节。前后分别清空页缓存，校验文件和对应物理扇区的范围摘要，
再核对完整的 201,330,688 字节哈希表。原 v83 需要配原 `out9`，新版根卷另配
使用 v83 内核和新清单的回退镜像。Data 卷独立保留。

### 新根卷的首次启动

`owner-01` 配新清单的启动镜像 SHA-256 为
`beb84914b6edd76fbd21a8ea997c7c2ae6c1d3b6067dc451c19161a3f0856f0d`。
第二次无人输入登录在 98 秒采样时已进入同一桌面。设备上的 relay 摘要与
`f39010a` 一致，默认路由使用 Wi-Fi `en2`。启动前几分钟驱动记录了四次
link-up 和三次 link-down，AirPort 的 `set 16`（DISASSOCIATE）成功三次，
随后约三分钟计数稳定。计数重合还不足以认定具体发起者。经 `en2` 请求
`idmsa.apple.com` 一次超时，随后三次 IPv4 请求均为 HTTP 200，TLS 校验成功。
同一 `PerfPowerServices` 进程在接近空闲时仍占用 92–100% 的单核。

多点触控和键盘盖由输入驱动发布，键盘盖报告描述符 604 字节，输入长度 32。
`system_profiler SPAudioDataType` 列出内置 Tablet Speakers 和 Tablet Microphones，
均为系统默认设备，双声道、48 kHz。以登录用户身份运行 `afplay` 播放 2 秒
16 位双声道 PCM 静音文件，退出状态 0，串口未记录声音驱动错误。
扬声器的实际声音和麦克风采集仍待验证。

### SMC 与日常负载

`owner-smc-01` 包含 `ef1d6ef`，使用 `tb371fc-applesmc=1` 与同一份新根卷。
集合 SHA-256 为 `d8a2af3563b110216363ef0111d79522e72a2fdfb60b57a26414472f733c64b6`，
启动镜像为 `5aa3991d9ea34e36c0f6c8fde231a8a4f25e5d44266d8f83fcbfbb4ceccb97a0`。
第三次无人输入登录在 96 秒采样时已进入桌面。`ioreg` 可见 `AppleSMC`、
`Tb371fcAppleSMC` 和 `Tb371fcSmcService`。`kmutil` 列出 AppleSMC 3.1.9、
IOUSBHostFamily 1.2 和 AppleUSBHostMergeProperties 1.2。串口继续工作。

`kern.tb_thermal` 报告 12 个键，温度、电量计和充电输入状态有效。
`kern.tb_smc_enum` 的 YPC 索引读取成功 12 次，越界结束 1 次，拒绝和未知命令均为 0。
`PerfPowerServices` 正常运行，同一 PID 的 CPU 时间在 307 秒内从 3.42 增至
9.86 秒，平均占单核 2.10%。把同一次观察延长到 2,116 秒，累计值为 21.49 秒，
平均占单核 0.854%。一次瞬时读数达 114.2%。[计数器和取样方法](ROUTE_A_FULL_ROOT_FIRST_STARTS.md#checking-perfpowerservices-after-login)
可用于后续内核对照。

启动初期再次出现四次链路建立、三次断开和三次成功的 AirPort `set 16`，
几分钟后稳定。`akd` 在五分钟内仍记录六次生成密钥对失败和三次从
DeviceIdentity 取证书失败。蓝牙控制器枚举为 UART，系统报告电源关闭。

### 锁屏视频与功耗

`owner-smc-03` 包含 `52ef778` 的指针覆盖检查和 `f5de3f1` 的空闲显示采样修复。
集合 SHA-256 为 `7cc94dedf10ecb58806c7e8bfa4b3586717aa31c3aacb4012069ba3faa217273`，
启动镜像为 `3e261ce46fe562d38eb1b918f5333e15d0974942d98b6bca74d6328319884620`。
第四次无人输入启动在 95 秒采样时已进入桌面。YPC 枚举完成，电池、温度可读，
Wi-Fi 取得地址，AirPort `set 16` 随后增至四次。

锁屏航拍动画运行时，`VTDecoderXPCService` 约占四个核，WindowServer 占
42–52% 单核，WallpaperAerialsExtension 约占 23% 单核。已锁屏时执行
`pmset displaysleepnow`，解码进程随后读数为 0%。下表是两个状态的瞬时值，
屏幕背光和合成负载也同时发生了变化。

| 状态 | CPU 温度 | GPU 温度 | 电池放电电流 |
|---|---:|---:|---:|
| 播放航拍动画 | 95.0 °C | 72.9 °C | 3,181 mA |
| 显示器休眠后 | 48.2 °C | 44.8 °C | 910 mA |

### 2027-01-03 的 macOS 菜单入口与锁屏

`owner-smc-04` 在 `03` 基础上合入 `b54ee63` 的 SMC 元类注册与电池并发读取修复。
集合 SHA-256 为 `4eb0b129bb5cffa6bb6a82e0b9d265feebcbc2dc91e6417a029456708dc91762`，
启动镜像为 `db451da0b4149587e9646039ca9a84ac2c38a7d99766443d80aea8a1ed08e03f`。
单次启动在 94 秒采样时已进入桌面。确认 Wi-Fi 租约、SMC 绑定、AppleSMC 和
USB 模块加载，`PerfPowerServices` 同一进程 211 秒内从 6.22 增至 10.42 CPU 秒，
平均占单核 1.99%。首次 YPC 索引读取成功 11 次，结束 1 次，随后遥测表有 12 个键。
下一次启动索引读取成功 12 次，结束 1 次。两次的拒绝和未知命令计数均为零。

在 recovery 下保存 `macos.conf` 原件，核验新旧镜像和匹配当前根卷的
`v83-wifi1`，原子替换入口并清空缓存读回。重新启动菜单后选择 `macos`，
96 秒采样时已进入桌面。菜单设置区仍为 `default=android`、`timeout=30`、`debug=1`。

登录到用户会话和屏幕解锁是两个独立条件。前一次在锁屏状态重启时，
`loginwindow` 的 `lockScreenIfNeeded` 读取了 `screenWasLocked`，
随后出现 reason 7 和 `SASetAutoLoginUserScreenLocked`。此时系统报告的
空闲时间只有 21.3 秒，屏保阈值为 1,200 秒。限时亮屏和测试键盘的 Shift 事件
都无法解除已有锁定。使用本机登录窗口正常解锁后，
[六轮 AppKit 实测](ROUTE_A_MACOS_METAL_BUNDLE.md#appkit-glass-window-on-the-tablet)
均成功。测试结束后在确认屏幕仍解锁时正常重启。

### 2027-01-03 的蓝牙和显示对照

第二次经 `macos` 入口启动 `owner-smc-04`，94 秒采样时已进入用户会话。
随后以单次菜单项启动 `owner-smc-05`。集合 SHA-256 为
`3405492f53bc756245838a739e127a6b0445122817f1a955d33a29c29bc6204c`，
启动镜像为 `8bbfa5ac2849c4d7d051d4e5a80865ee4171899b64b5ab33a4e80db4b6d76d80`。
这次保留 `04` 的显示和电源驱动，加入 `9395fd7` 的蓝牙传输修复与诊断。
从菜单选择开始到第 96 秒，系统已自动进入可交互桌面。
累计八次无人输入登录，确认时间在 94 至 98 秒之间。

`en2` 已取得地址。YPC 索引读取成功 12 次，结束 1 次，拒绝和未知命令均为零。
一次 `tsens0=0` 时 `cpu_mc=-1`，有效键数降为 11。后续采样恢复到
`tsens0=0xffff`，CPU 62.5 °C，GPU 44.2 °C，键数 12。
[蓝牙控制器响应](ROUTE_A_MACOS_PERIPHERALS_PLAN.md#qca6390-scan-enable-on-the-tablet)
和[桌面刷新基准](ROUTE_A_MACOS_METAL_BUNDLE.md#tablet-refresh-control)
分别记录了此次启动的两条故障路径。

### owner-smc-06

2027-01-03（UTC+8）通过两个单次菜单项启动[相同内核与根卷](ROUTE_A_MACOS_METAL_BUNDLE.md#paired-refresh-measurements-on-owner-smc-06)。
启用刷新率上报时第 97 秒已自动进入桌面，对照组为第 94 秒。两次均确认控制台
用户、WindowServer、Finder、Dock 和 SystemUIServer，累计十次自动登录。

第一次串口会话从 01:21:33 持续到 01:27:18。第五轮窗口测试时连接中断，
01:27:36 回到 recovery。最后的常规 CPU 采样前有一条 PID 160
（PerfPowerServices）的 `EXC_CORPSE_NOTIFY` 投递失败，较早的正常重启记录
也有相同现象。最后一次 SD 统计已读 4,292,613 KiB，错误为零。串口未捕获
`panic(cpu`、`MACH Reboot` 或 GPU CP fault，recovery 的 pstore 为空。
目前无法确定复位原因。

对照串口会话从 01:32:35 持续到 01:39:03，完成六轮窗口测试并正常重启。
`en2` 获得地址，经 TLS 验证访问 `idmsa.apple.com` 返回 HTTP 200。
`PerfPowerServices` 同一进程运行 314 秒累计使用 9.02 CPU 秒。
`bluetoothd` 已启动 24 次。两个镜像均早于蓝牙地址修复与 SD 关机诊断。

### owner-smc-07

2027-01-03（UTC+8）以单次菜单项启动。集合 142,819,328 字节，SHA-256 为
`10c5ee7d48dc74d6284eb32a13907142833c6804c1aee467972111c9f19b9f47`，
启动镜像 38,715,392 字节，SHA-256 为
`a2af2507c4c20ce732212d1e76737ed19dd79561e0d7197afe96d5c8eeea772e`。
第 93 秒已有 Finder、Dock、SystemUIServer 和 WindowServer，累计第 11 次自动登录。
Wi-Fi 在 `en2` 取得默认路由。`PerfPowerServices` 运行 935 秒，累计使用 12.44 CPU 秒。

`pmset displaysleepnow` 返回 0，驱动报告 `off (4), status 0`。息屏约四分钟后
CPU 45.1 °C、GPU 41.7 °C、电池 30.25 °C、3,633 mV、−969 mA。
测试键盘按下和释放 Shift 后驱动报告 `on (0), status 0`。
登录窗口仍锁定，经正常解锁回到原本地会话。Wi-Fi 仍有租约，
[蓝牙进程](ROUTE_A_MACOS_PERIPHERALS_PLAN.md#qca6390-scan-enable-on-the-tablet)
跨息屏和亮屏保持运行。此次验证覆盖显示器休眠，整机挂起和唤醒另需验证。

测试还复现了[键盘盖启动超时](ROUTE_A_MACOS_PERIPHERALS_PLAN.md#keyboard-cover-initialization)。
本次系统经正常重启返回 recovery，首次收到两路 [SD 关机应答](ROUTE_A_MICROSD_ROOTFS.md#reading-the-final-sdcc2-result)。

### owner-smc-08

2027-01-03（UTC+8）单次启动。集合 142,819,328 字节，SHA-256 为
`6fe558a6575b526cead398bd6aad599c0f65164255d6a3206671ee19e07eb7b5`，
启动镜像 38,719,488 字节，SHA-256 为
`a4f3582dd7a71dffe25e717630eea6bcd93e150a0cf709ffb9606601d68e1f9d`。
第 94 秒自动进入桌面，累计第 12 次。屏幕以 2× 显示，桌面报告 120 Hz。
[六轮窗口测试](ROUTE_A_MACOS_METAL_BUNDLE.md#six-120-hz-trials-on-owner-smc-08)全部退出 0。
键盘报告描述符 604 字节，IORegistry 中有盖板键盘和触控板。测试触控板在
[Pen Pad](../package/MacPenPad/README.md#state) 中完成拖动、松开和退出。

这次 Wi-Fi 由 `en0` 取得租约和默认路由，USB 以太网为 `en1`。
驱动状态为 `RUN`，连接保持。`bluetoothd` 第二次启动持续运行，息屏后
累计 2,863 条广播，零杂散字节。`first-light-run=forever`。
`PerfPowerServices` 在 485 秒和 534 秒时分别累计 10.50 和 10.60 CPU 秒，
进程号相同。`watchdogd` 第 16 次仍以信号 5 退出，用户 `ctkd` 第 15 次
以信号 6 退出。此次测试超过了 `owner-smc-06` 上次意外复位的时间。

随后 `PerfPowerServices` 在 944 秒内累计使用 12.75 CPU 秒。`bluetoothd`
运行 15 分 11 秒，累计使用 4.71 CPU 秒，收到 3,760 条广播，杂散字节为零。
正常重启时串口记录了两路 SD 供电请求的释放应答。

### owner-smc-09

2027-01-03（UTC+8）先从单次菜单项启动，再将正式 `macos.conf` 从
`owner-smc-04` 切换到同一个 `owner-smc-09` 镜像，回读核对配置与镜像。
保留了原配置、`owner-smc-04` 和当前 Wi-Fi 根卷适用的 `v83-wifi1` 镜像。
内核集合 142,819,328 字节，SHA-256 为
`487b507d0f03bab18eddcbb563eabcc2fa79169e6478c9577418da024802c73a`，
启动镜像 38,719,488 字节，SHA-256 为
`acb7c0ba76372ad49913b2cc0e752ec52ce2fc5f7f13d081fdf4264bc523ccbe`。

两次分别在第 97 秒和第 94 秒自动进入桌面，累计 14 次。两次桌面均报告
120 Hz，Wi-Fi 默认路由在 `en0`，蓝牙收到广播。首次能看到盖板键盘和触控板，
正式入口启动时[读取键盘报告描述符超时](ROUTE_A_MACOS_PERIPHERALS_PLAN.md#keyboard-cover-initialization)，
两个设备均未发布。两次都有 RESET 应答，故障发生在后续的描述符读取阶段。

正式入口启动后，`bluetoothd` 在 974 秒内使用 4.58 CPU 秒，
`PerfPowerServices` 在 1,003 秒内使用 12.03 CPU 秒。COM 连接时电量计
报告 1%，一次采样为 3,442 mV、−1,345 mA、电池 30.35 °C。
锁屏和解锁状态下，登录用户对文件型与数据保护钥匙串的随机空查询均返回
`-25300`。Apple 账户登录和持久存储仍需独立验证。

正式入口运行到 2,128.325 秒时正常重启，串口记录 SDCC2 已隔离，`ldoc9`
和 `ldoc6` 均收到释放应答。随后 recovery 首次识别卡并完成参考镜像回读。
这是[第 4 次同时记录两路应答](ROUTE_A_MICROSD_ROOTFS.md#reading-the-final-sdcc2-result)。

### owner-smc-10 和 owner-smc-11

2027-01-03（UTC+8）两版均完成内核集合构建和离线审计。每份集合
142,819,328 字节，加载状态 `fileset_loaded`，2 项 HMAC 通过，
未解析符号 0 个，3 份板级文件匹配。两份启动镜像均为 38,719,488 字节。

| 版本 | 集合 SHA-256 | 启动镜像 SHA-256 |
|---|---|---|
| `10` | `02a486437a13b0083d36fd942161572a1422e4491fbd6020671344e7d792d7da` | `fd07630847803011516bfc0e535717941d131f9f923d1b5f2f0bd7afbe1a2a34` |
| `11` | `7a40dc5cadfd63997c491218f2ab1b8737543b05f5222b1b5fb3b21246e3db06` | `2bf9ef2e21ca6f501d20c827803bc90f20262f009b7f75b486e3bb11999d050d` |

`10` 含 `afd8955` 的键盘描述符读取恢复。已写入 SD 卡，同步后读回摘要一致。
03:14:21 从 recovery 重启，03:14:39 出现两个 ACM 端口，03:15:17 断开。
工作站一次查询耗时约 97 秒，错过了菜单倒计时。最后一次 recovery 电量读数为
0%，USB 随后离线。串口记录到 Linux 识别卡和启动调试控制台，尚缺 `10` 的
Darwin 启动记录。`11` 加入 `f318a23` 的显示延迟统计，已在工作站封装，待写卡。

正式 `macos.conf` 指向 `09`，已安装的 Linux 7.3.11 菜单保持 `debug=1`。
支持[单次等待串口](https://github.com/cyjin-yl/tb371fc-mainline/blob/06eec070899544965212d0945e98d16816763dff/tools/tb-bootmenu/README.md#wait-for-com-on-one-boot)
的新版 recovery 已离线打包，待上机。下次从单次菜单项验证新内核时，先核对
镜像摘要，再确认串口中的版本、键盘描述符、两个盖板设备和桌面会话。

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
| 功耗 | 本次启动的 `PerfPowerServices` 多次采样占用约一个 CPU 核。[后续 SMC 对照](#smc-与日常负载)记录了 USB、温度和同一进程的累计 CPU 时间。 |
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
