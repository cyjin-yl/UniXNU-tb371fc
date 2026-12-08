# Route A macOS 27.3 (`26C5035r`) Stage 6C — Cross-Line 9/9 GENI I2C (13/13 Slaves), 19 Apple Kext Roots (`IOSurface`/`IOHIDFamily` Active), & Live `2944x1840x32` `PE_Video` Framebuffer

## Summary

Stage 6C achieves our first **full-board cross-line integration** between
`cyjin-yl/UniXNU-tb371fc` (Route A macOS 27.3 `26C5035r`, XNU `12377.121.6`) and
`cyjin-yl/qemu-tb371fc` (`PR #123` merged `29716314`, all 9 stock SM8250 QUPv3 GENI I2C
buses + all 13 physical board I2C companions), booting **100% zero-GDB, zero-RAMDisk off
VerifiedRoot UFS LUN0 (`/dev/disk1s1`) over native SM8250 GENI UART**:

1. **19-Root macOS 27.3 Kernel Fileset (`0` missing symbols, `0` conflicts)**:
   - Expands Stage 6B's 13 kext roots by adding 6 real Apple macOS 27.3 subsystem families:
     - `com.apple.iokit.IOSurface` (**`IOSurfaceRoot` / `IOCoreSurfaceRoot` active live!**)
     - `com.apple.iokit.IOHIDFamily` (**`IOHIDSystem` and `IOHIDResource` active live!**)
     - `com.apple.iokit.IOGraphicsFamily` (`IOFramebuffer` metaclass loaded!)
     - `com.apple.iokit.IOAudioFamily`
     - `com.apple.iokit.IOMobileGraphicsFamily`
     - `com.apple.iokit.IOUSBHostFamily` (`IOUSBHostController` metaclass loaded!)
   - Lowered `353,799` fixup chain sites (`214,217` authenticated PAC sites cleanly removed -> `0` remaining).
2. **All 9/9 SM8250 GENI I2C Buses (`0x1ff`) & All 13/13 Board Slaves (`0x1fff`) Live in macOS 27.3**:
   - Opt-in boot-arg `tb371fc-board-power-enable=1` (default OFF so physical hardware stays read-only unless opted in) exercises real SM8250 TLMM power/reset rails (`GPIO54` KTZ8866 HWEN, `GPIO114`/`GPIO108` Keyboard Cover, `GPIO115..118` Quad TFA9894, `GPIO160`/`GPIO84` CTN730).
   - Fixed SE16 SMB1396 probe register to real Qualcomm QPNP REVID subtype `0x0105` (returning `0x23 = 35`).
   - Every single one of the **13** board I2C companions responded `0` (`TB371FC_I2C_OK`) live inside XNU and was read out via real Apple `/usr/sbin/sysctl hw.tb371fc`:
     - SE3 `0x55` Mitsumi MM8013C06 (`4144 mV`, `80%`, `100%`, `26950 mC`, `10200 mAh`, `-450 mA`, `18 cycles`, `4400 mV` — explicit synthetic QEMU fixture words)
     - SE5 & SE11 `0x11` Dual Kinetic KTZ8866 (`ktz_a=0 / 2047`, `ktz_b=0 / 2047`)
     - SE9 `0x28` Parade PS5169 (`ps5169=0`, `chip_id=0x6987 (27015)`, `chip_rev=2` — explicit synthetic handoff fixture)
     - SE13 `0x60` Lenovo Keyboard Cover HID-over-I2C v1.0 (`kbd_hid=0`, `vid=0x17ef (6127)`, `pid=0x6175 (24949)`)
     - SE15 `0x34/0x37/0x36/0x35` Quad NXP TFA9894 (`tfa9894_present_mask=0x0f (15)`, all 4 TDM slots `0x1a94`)
     - SE15 `0x1c` ON Semi NB7VPQ904M (`nb7=0`, `version=1`)
     - SE19 `0x42` DIO4480/FSA4480 (`dio4480=0`, `device_id=0xf1 (241)`)
     - SE1 `0x28` NXP CTN730 (`ctn730=0`)
     - SE16 `0x34` Qualcomm SMB1396 (`smb1396=0`, `subtype=0x23 (35)`)
3. **Live `2944 x 1840 x 32-bit` TB371FC Native Panel `PE_Video` Framebuffer (`vc-text=1`)**:
   - Reserved `32 MiB` framebuffer at `0xbe000000` (`2944 x 1840`, stride `11776 B`, `32 bpp`) cleanly outside XNU's `992 MiB` managed DRAM (`-m 1024`).
   - Dynamic `SYSCTL_PROC` `RouteATb371fcBoardHwRefreshLive()` sampled live lit RGB foreground glyph pixels rendered by XNU's video console (`fb_nonzero_samples` climbed from `2,156` at IOKit init to **`3,404`** when queried by Apple `/usr/sbin/sysctl hw.tb371fc` inside `/bin/bash`!).

## Live Boot Receipt (`stage6c-full-9bus-19kext-fb-run001`)

- Elapsed: **`76.27 s`** (`0` panics, `0` exceptions, `gdb_attached: false`, `ramdisk_used: false`, `ufs_lun0_used: true`, `serial.log` `36,027 B`, SHA-256 `7b39946e38ba0c4b3a7b70f390c5ca1515301e912cee439f8b288e660843156e`).
- Dynamic live Apple IOKit subsystem sysctls queried from real Apple `/usr/sbin/sysctl hw.tb371fc`:
  - `hw.tb371fc.apple_subsystems_mask: 79` (`0x4f` = `IOSurfaceRoot` + `IOHIDSystem` + `IOHIDResource` + `IOFramebuffer` + `IOUSBHostController`)
  - `hw.tb371fc.apple_services_active_mask: 7` (`0x07` = `IOSurfaceRoot` + `IOHIDSystem` + `IOHIDResource` instantiated & active!)
  - `hw.tb371fc.i2c_buses_online_mask: 511` (`0x1ff`), `hw.tb371fc.i2c_slaves_present_mask: 8191` (`0x1fff`)
  - `hw.tb371fc.fb_width: 2944`, `fb_height: 1840`, `fb_rowbytes: 11776`, `fb_depth: 32`, `fb_nonzero_samples: 3404`
- Real Apple `/bin/bash` (`exit(0)`) + `/bin/df -h /` (`/dev/disk1s1 72Mi`) + `/usr/sbin/syslogd` (`service state: running`).

## Honest Non-Claims

- QEMU peripheral models (`mm8013-reference`, `ps5169-reference`, `ktz8866-reference`, `kbd-hid-reference`, `tfa9894-reference`, `nb7vpq904m-reference`, `dio4480-reference`, `ctn730-reference`, `smb1396-reference`) are explicit synthetic digital reference fixtures in `cyjin-yl/qemu-tb371fc`, not physical hardware measurements.
- `PE_Video` is a boot-supplied linear framebuffer (`vc-text=1` console rendering), not yet a live WindowServer/GPU compositor scanout over Dual-DSI DSC or Adreno 650.
- `silicon_gid_aes_verified`, `rtc_wall_clock_running`, `dyld_shared_cache_booted`, `os_boot_verified`, and `physical_device_boot_verified` remain `false`.
