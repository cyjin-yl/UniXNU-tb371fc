# 替身与缺失清单（macOS 27.3，TB371FC）

这份清单如实写出：哪些东西不是苹果原来的实现，哪些没有，现在怎样表现，以后怎样补成真的。做完一项就改一项，并写明证据（编译 / QEMU / 真机）。
**只有"替身"会回应；"缺失"就是没有，系统会看到没有。** 不在清单上的不代表已全部核对过。状态日期：2027-01-01，内核 `v77`/`v78`，根卷 `out5`/`out6`。

数量：替身 6 项，有意停用 4 组，没有转换的程序 41 个，仍在失败的系统服务 11 个，没有驱动的硬件见最后一张表。

## 一、替身（6）

| 替身 | 代替什么 | 现在的行为 | 补成真的要做什么 |
|---|---|---|---|
| `unixnu-absentd`（`scripts/route_a_absent_service`） | `mobileactivationd` | 接管服务名，立刻断开连接；不回答，不造数据 | 它向安全芯片要设备身份，本板没有。**不伪造激活或设备身份**，所以只能如实报"没有" |
| `unixnu-absentd` | `cryptexd` | 同上 | 让系统用真正的 cryptex 卷（嫁接），而不是根卷里的普通目录 |
| `IOAESAccelerator` 的 `performAES`（`patches/route-a-macos-dev-aes-provider-board-hw-12377.patch`） | 苹果的硬件 AES | **到 `v79` 为止：只做异或，却返回成功。** 一律拒绝会让 `AppleImage4` 在启动时崩溃（QEMU）。现在的源码是真正的软件 AES-256-CBC，每次启动一个随机密钥：重启后解不开，苹果用 UID/GID 密钥加密的东西也解不开。QEMU 和真机 `v80` 都能启动，QEMU 里只有 `AppleImage4` 来过（每次 16 字节） | 需要跨重启时，密钥要存到 RPMB 或可信环境里 |
| `AppleKeyStore` 节点（`package/Tb371fcKeyStore/NoKeyStore.cpp`） | 安全芯片的密钥库 | 每个请求都答"没有"；只有系统卷保护状态这一问答"本机没有这种保护"。不造钥匙、不造状态。真机 `v80` 上有效 | 软件密钥库：日志 `TB KEYSTORE` 列出谁问了什么。必须标明不是安全芯片 |
| 密码模块 `PlistFile` 的"有没有资格用安全芯片凭据"（`no_sep_credential.py`） | 安全芯片里的账户凭据（SecureToken） | 一律答"没有资格"，于是走苹果自己的另一条分支：密码存成加盐哈希，和没有这块芯片的 Mac 一样。**在 `out9` 里运行着，还没有用新账户试过** | 软件密钥库加 APFS 的用户密钥；没有它就没有 FileVault |
| 启动清单哈希 `PLACEHOLDER_MANIFEST_HASH`（`pack.py`） | 苹果签名的启动清单 | 一个可认出的固定值，内容是 "route-a: no boot manifest" | 我们自己的启动签名链；不会是苹果的签名 |

`unixnu-absentd` 在 `out6` 里（系统服务必须在信任清单里），真机 `v78` 上两个都在运行。

## 二、有意停用（4 组）

| 停用的 | 为什么 | 以后 |
|---|---|---|
| DriverKit 驱动扩展（`dk=0x1001`） | 原来的 DriverKit 共享缓存没有转换，扩展反复崩溃 | 转换好的缓存已在 `out5`，下一步去掉开关试 |
| `PerfPowerServices`（只在用户的平板上，`launchctl disable`） | 没有 SMC 时它不停地数下去，占满一个核 | PR-2A 键表 + PR-2B `LateMetaClass` 子类 `Tb371fcAppleSMC` 已实现并通过主机测试（`tb371fc-applesmc=1` 门控，默认关闭；先加载苹果 `com.apple.driver.AppleSMC` 再派生，不注册同名 `AppleSMC` 元类）；尚未在真机验证，需先在真机确认 `IOUSBHostFamily` 正常加载且 `PerfPowerServices` 在 `0xb8` 停止枚举不再占满单核，然后再 `launchctl enable` |
| 启动任务：`make_full_root.py` 的 `BOOT_TASKS_LEFT_OUT`（本次根卷里实际去掉了 `init_exclavekit`、`endpointsecurityd`、`mobile_obliterator`、`sysstatuscheck`） | launchd 在它们失败时会重启机器；它们要 Exclave、安全芯片等 | `endpointsecurityd` 要内核的 `EndpointSecurity` 模块，可以补；其余要的硬件本板没有 |
| 苹果的启动约束多数只记录、不强制（日志 `Launch Constraint Violation (not enforcing)`） | 我们转换过的程序不满足苹果清单里的约束 | 给转换后的程序写自己的约束 |

## 三、仍在失败的系统服务（真机，`v77`）

| 服务 | 现象 | 已知原因 |
|---|---|---|
| `watchdogd` | signal 5 | 没有苹果的看门狗服务；应接高通看门狗 |
| `IOMFB_bics_daemon` | signal 11 | 屏幕校准数据，未查 |
| `iomfb_fdr_loader` | 退出 1 | 苹果出厂数据（FDR）没有 |
| `endpointsecurityd` | 78 | 见上一节 |
| `netbiosd`、`smb.preferences` | 78 | 程序没有转换（见下） |
| `xprotectd` | 退出 1 | 未查 |
| `XProtect.app` | 桌面弹窗"已损坏" | 在数据分区，转换后没有苹果签名，被 Gatekeeper 拒绝 |
| `usbmuxd` | 退出 1 | 沙箱不让它在 `/var/run` 建文件 |
| `peakpowermanagerd` | 退出 1 | 未查 |
| `bluetoothd` | 反复退出 | `SetBTPU`/`SetBTLP` 没有实现 |

## 四、没有转换的程序（41）

Sosetta 拒绝转换，所以不能运行。平常会用到的：`wc`、`ping`、`ping6`、`nc`、`split`、`zip`、`unzip`、`zipinfo`、`funzip`、`bzip2recover`、`tcpdump`、`fs_usage`、`latency`、
`smbd`、`netbiosd`、`smb-sync-preferences`、`smb-migrate-preferences`、`cups/apple/smb`、国际象棋引擎 `sjeng.ChessEngine`、屏保 `Flurry`、`AirTrafficHost`、`libgnsdk_manager`、`GPUToolsCapture`、
`gpucapture`、`gpudebug`、`libMainThreadChecker`、`libRPAC`、`rosetta/debugserver`、`BrailleNBSC`、`locate.bigram`、`locate.code`、`kdumpd`、`rpcsvchost`、`wspd`、`nlcontrol`、`unzipsfx`。
其余五个是 `KernelKit` 里的 `Libm`、`pthread` 各版本（链接内核扩展用，不在本机运行）。
要做的：给 Sosetta 补上它们用到的形式。下载的程序以后由 Sosetta 透明转译，是另一项工作。

## 五、内核里没有的苹果部分

苹果的内核集合有 370 个扩展，我们的 `v77` 有 69 个。少的大多是苹果自己芯片的驱动。会影响功能的：

| 缺的 | 影响 | 怎样补 |
|---|---|---|
| `AppleSEPManager`、`AppleSEPKeyStore` | 钥匙串的硬件保护、FileVault、数据保护、激活 | 如实报没有；可行的是软件钥匙库，但必须标明不是安全芯片 |
| `EndpointSecurity` | 安全软件接口 | 加进集合并验证启动 |
| `IO80211Family` | 设置和菜单栏里的 Wi-Fi 列表 | 我们的 Wi-Fi 驱动现在只像一块以太网卡 |
| `IOGPUFamily`、`AGX*` | 用 NativeMetal 代替，是真的在 Adreno 上画 | 每个程序一张 GPU 页表，去掉固定窗口 |
| `IOUSBDeviceFamily` | 平板作为 USB 设备 | 未做 |
| `nfs` | NFS 网络盘 | 六个旧内存接口没有对应的映射 |
| `FairPlayIOKit` | 有版权保护的内容、App Store | **不做**，不绕过 |

16 个苹果扩展为了别人依赖而留在集合里，但去掉了启动项，不会驱动硬件：`AppleARMPMU`、`AppleARMPlatform`、`AppleEmbeddedTempSensor`、`AppleM2ScalerCSCDriver`、`AppleOnboardSerial`、`AppleSMC`、
`CoreAnalyticsFamily`、`IOAVFamily`、`IOAccessoryManager`、`IODARTFamily`、`IOPCIFamily`、`IOReportFamily`、`IOSerialFamily`、`IOSkywalkFamily`、`RTBuddy`、`AppleUSBHostPlatformProperties`。

## 六、硬件

逐项状态在[外设计划](ROUTE_A_MACOS_PERIPHERALS_PLAN.md)，那里为准。还没有的：睡眠、麦克风、指纹、摄像头、自动亮度与旋转、视频硬解、NPU、DP 输出。蓝牙、声音、振动、充电有驱动，还没有做完。
