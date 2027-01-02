# Peripherals of the TB371FC in macOS: what is there and what is missing

The reference is the Linux series of `cyjin-yl/tb371fc-mainline`: everything that works there should work in macOS on UniXNU too. One row per part. "Tablet" and "QEMU" say where it was really seen; a driver that only compiles says so. Boot-args are described in [ROUTE_A_MACOS_METAL_BUNDLE.md](ROUTE_A_MACOS_METAL_BUNDLE.md).

Updated on 2027-01-03.

| Part | Linux reference | macOS state | Next step |
|---|---|---|---|
| Panel, GPU, backlight | `drm/msm`, `0008` KTZ8866 | Tablet. GPU copy, [120 Hz AppKit callbacks](ROUTE_A_MACOS_METAL_BUNDLE.md#paired-refresh-measurements-on-owner-smc-06) and [backlight sleep and wake](ROUTE_A_FULL_ROOT_HANDOFF.md#owner-smc-07) observed. | Measure distinct displayed frames, repeat the high-refresh test and check slider response |
| Touch | `0023` NT36523 | The controller works on the tablet. Its events did not reach WindowServer until two missing parts were found in QEMU (2026-12-31, see "Touch, keys and pen reach nobody" in the bundle document) | A tap and a stroke on the tablet |
| Pen | `0023`, `0069` | Written: position, pressure, tilt, both buttons as a HID digitizer; fingers are ignored while the pen is near. On the tablet the pen did nothing (2027-01-01): the controller reported valid frames without a pen. The driver had never sent the host command that Linux sends after every download (`0x7b`, on, generation 1: `tb371fc_pen_version=1`). With it the pen moves the pointer and drags on the tablet, but at the wrong place: the driver took 20 units a pixel (`novatek,stylus-resol-double`) where the controller has the 10 of `novatek,super-resolution`, which comes first in the Linux driver. So the pointer went half the way. With the right scale the owner reports the pen as fixed on the tablet (2027-01-02 local time); pressure and tilt have not been looked at there yet. At more than 120 Hz the controller stays in mode 1 | The app Pen Pad (`package/MacPenPad`) shows pressure and tilt; `kern.tb_input="w …"` moves a pen in QEMU. Then the tablet |
| Keyboard cover, touchpad | `i2c-hid`, `0060` | Tablet. [Report descriptor timeout](#keyboard-cover-initialization) on one of two `owner-smc-09` boots. Both received RESET completion. | Verify FIFO recovery, a physical key and touchpad gestures |
| Volume keys, battery, clock, CPU speed, microSD | PMIC, MM8013, RTC, EPSS, `sdhci-msm` | Tablet. `owner-smc-01` reports gauge and temperature data. Writable APFS Data and 100 MHz interrupt-driven SD reads work. [Orderly reboot checks](ROUTE_A_MICROSD_ROOTFS.md#warm-handoff-and-power-off-on-tb371fc-2027-01-02) | Clock offset, physical supply and signalling transitions during shutdown |
| USB network | CDC-ECM gadget | Tablet. With `owner-smc-03`, macOS downloaded a 1,422,258-byte archive over IPv6 link-local TCP bound to `en1` alongside the USB console. Archive and executable digests matched, both signatures verified and the [Sosetta benchmark](https://github.com/cyjin-yl/sosetta/blob/48394c7424da99cfe547061aa80473d176db2076/docs/TRANSPARENT_RUNTIME.md#tb371fc-running-macos-273) ran. QEMU also configured DHCP and DNS. | Repeat across physical unplug and reconnect |
| Wi-Fi | `ath11k` QCA6390 | Tablet. The relay recovered after a radio cycle. Wi-Fi held the default route on `en2` through `owner-smc-07` and `en0` on `owner-smc-08` and both `owner-smc-09` boots. | Identify the cause of the startup disassociations and test the Settings interface |
| Power key, sleep | `pm8941-pwrkey`, `s2idle` | Tablet. [Display sleep, keyboard wake and normal unlock](ROUTE_A_FULL_ROOT_HANDOFF.md#owner-smc-07) preserved the session. Power key and suppression of touches in the dark tested in QEMU. | Whole-machine suspend with a verified wake source, then lid close and reopen |
| Charging | `0007` PM8150B charger | Written: charging stops when the battery is too hot, too cold or too full, and the input limit follows the source's Type-C resistor up to 3 A (`Charging.h`). Host test only | QEMU, then the tablet; USB PD contracts, watchdog |
| Bluetooth | `hci_uart` QCA6390, UART6 | Tablet. On `owner-smc-07` the controller [accepted the initial scan and subsequent restarts](#qca6390-scan-enable-on-the-tablet). The same daemon remained active through display sleep and wake. | Pair a peripheral, use its profile and verify reconnect |
| Cover switch | `0081`, `0082` | Tablet reported lid position. The [display sleep and wake requests](../package/MacSensors/README.md) passed host replay. | Verify repeated lid cycles, screen lock and power draw on the tablet. System suspend needs platform support. |
| Speakers, microphones | `0013`, `0014`, `q6afe`, LPASS macros, WCD938x | On the tablet the default input and output both report two channels at 48 kHz. `afplay` completed two seconds of silent 16-bit stereo PCM with status 0. | Audible output and microphone capture |
| Motion, light, compass | `hexagonrpcd`, `libssc` | Base written: `package/QcomDsp`, host test only | QRTR over GLINK, the DSP's file server, SSC |
| Vibration | `0074` PM8150B haptics | Written: `Haptics.cpp`, run by `sysctl kern.tb_vibrate`. Compiled only; the QEMU model has no haptics block | Tablet; macOS itself has no service that would use it |
| Video decoding | `iris` | On the tablet the aerial lock screen drove `VTDecoderXPCService` to about four cores. [Display sleep comparison](ROUTE_A_FULL_ROOT_HANDOFF.md#锁屏视频与功耗) | Identify hardware decode support and measure the same clip |
| Cameras, autofocus | `camss`, `0010`–`0012` | Missing | CCI, CSIPHY, CSID, VFE, and an image pipeline; CMIO needs a plug-in |
| Fingerprint | `0063` and libfprint driver | Missing | Matching runs in the vendor's secure program and in our own library; macOS's own Touch ID needs Apple's Secure Enclave, so this can only become an authorization plug-in |
| USB host | `dwc3` | Written: `package/Tb371fcUsbHost` gives macOS's own xHCI driver the controllers as PCI functions. QEMU (2027-01-01): hub, keyboard, mouse and a stick attach; ⌘N and a letter from the USB keyboard reach TextEdit; the stick appears as `/dev/disk4`, nothing mounted it | The USB-C port: role from the PM8150B, 5 V to the device, and the console that uses the same port; FAT and exFAT |
| DisplayPort | `0005` PS5169 | Missing | No display to test with here |
| NPU | `npu/` | Missing | After the desktop; Core ML has no public backend interface |

Parts that share a base: ADSP, SLPI and CDSP all need the same three things (loading a signed image through PAS, shared memory with GLINK, and QRTR or APR on top). The first two are in `package/QcomDsp`.

## QCA6390 scan enable on the tablet

On macOS 27.3 `owner-smc-05`, two separate snapshots of
[`kern.tb_bt_hci`](../package/QcaBluetooth/README.md#comparing-le-scan-startup)
each contained three successive scan failures. The controller accepted
LE Set Scan Parameters (`0x200b`, `00 e0 01 30 00 01 00`) for passive
scanning with a 300 ms interval, a 30 ms window and own address type
`0x01`. LE Set Scan Enable (`0x200c`, `01 01`) returned Command Complete
with one command credit and status `0x12`. The UART closed with zero
unread bytes. By launchd run 46 both advertising report counts were zero.

Every complete reset-to-enable sequence in those snapshots lacked
LE Set Random Address (`0x2005`). Bluetooth Core 5.4, Vol 4, Part E,
[§7.8.11](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/host-controller-interface/host-controller-interface-functional-specification.html)
specifies `0x12` for this address type when the random address is
uninitialized. The daemon reported [restart reason 718](../package/QcaBluetooth/README.md#tablet-le-scan-startup).

An independent arm64 program opened the idle controller exclusively
between two daemon runs. On each trial it reset the controller, cleared
the LE event mask to suppress reports, optionally set a fresh non-resolvable
private address and submitted the same parameters and enable flags.
Each command completed with one available command credit.

| Trial | Set Random Address | Set Scan Parameters | Enable | Immediate disable |
|---|---|---|---|---|
| 1 | omitted | `00` | `12` | — |
| 2 | `00` | `00` | `00` | `00` |
| 3 | `00` | `00` | `00` | `00` |
| 4 | omitted | `00` | `12` | — |

The program reset the controller once more and closed the port.
The next daemon runs reproduced `12`. This isolates the missing
address initialization for the captured request. The [controller
model test](../tests/test_route_a_bluetooth_model.py) repeats the
four trials over a local socket pair. Extended scans still receive
the model's fixed reply.

The `owner-smc-07` kernel includes `7550cdf`. On the tablet, the first
open reset the chip and closed with no unread data. The next daemon run
kept the port open. The first passive scan used the same parameters and
enable flags as the failed trial.

| HCI command | Driver-originated | Completion status | Command credits |
|---|---|---|---:|
| `200b` set scan parameters | No | `00` | 1 |
| `2005` set random address | Yes | `00` | 1 |
| `200c` enable scan | No | `00` | 1 |

The first snapshot counted 155 legacy advertising reports. The next
256-record window, sampled 471 seconds later, contained 43 successful
enables and 42 successful disables. Every one of its 128 parameter and
enable command completions returned `00`. At 14 min 59 s of process
uptime the same `bluetoothd` had used 5.19 CPU seconds. The controller
history counted 3,834 legacy advertising reports, zero extended reports
and zero stray bytes. Counts include repeats. The test recorded no
nearby device names, addresses or advertising contents.

## Keyboard cover initialization

The 11 tablet starts from the SD shutdown trial through `owner-smc-07`
all returned length 9 on the first two-byte read after HID RESET. Eight
went on to read a 604-byte report descriptor and publish a keyboard.
One `owner-smc-04` start, the `owner-smc-06` refresh start and `owner-smc-07`
reported a descriptor read timeout (`-6`) and length zero. The last had a
32-byte maximum input length and no cover keyboard or touchpad in IORegistry.

`62e3577` drains complete input frames while waiting for the zero-length
RESET completion, records the pending count, and retries a descriptor
timeout at most twice if SE13 is idle and both FIFOs are empty. The
[host replay](../tests/test_route_a_tb371fc_i2c.py) includes pending
input before the sentinel, a quiet or stuck line, a malformed report,
repeated timeouts and a busy controller.

`owner-smc-08` read all 604 bytes. The two `owner-smc-09` starts with
`62e3577` both took 8 ms to see the RESET sentinel after one pending
input. The one-shot boot read 604 bytes, reported 32-byte input and
published the keyboard and touchpad. The saved entry returned `-6` and
zero descriptor bytes. Its first timeout reported an inactive SE13
master, 16 words in the receive FIFO and an empty transmit FIFO. Both
cover devices were absent from IORegistry. The pending count alone
cannot predict the timeout.

`afd8955` accepts at most 16 residual words from a stopped master with
an empty transmit FIFO. It checks that the count drops by one after
every read and rechecks both FIFOs and the master before retrying the
whole descriptor from byte zero. The total remains bounded at three
attempts. The host tests include the observed 16-word state and reject
unexpected count changes or new activity. A tablet run must check for
a complete descriptor, both devices in IORegistry and actual input.
The `owner-smc-10` image with this change passed the offline audit
and an SD write, sync and digest readback. The last serial capture
ends in recovery before any Darwin output from this image.

### Removing the keyboard cover during a gesture

The controller stays on SE13. The board's [captured status reports](https://github.com/cyjin-yl/tb371fc-mainline/blob/06eec070899544965212d0945e98d16816763dff/docs/sensors.md#rotation)
were `06 00` on removal and `06 03` on attachment. Patch 0068 narrows
the test to bit 0 of the status byte. The lid sensor is independent.

`MacHidInput.cpp` accepts input until a valid removal report arrives.
It then releases held key reports using their observed lengths, cancels
the touchpad button and inertia, and discards pending gestures and scan
history. Contact counters span attachments. A short status leaves the
current gesture intact. Physical input resumes on an attached status.
The diagnostic pointer and the physical cover serialize updates with
the same lock.

The [host replay](../tests/test_route_a_native_input.py) runs the driver
code with a reporting stub. On the tablet, check removal while holding
Command, dragging, scrolling and starting a three-finger gesture. Check
the first stroke and a second detach after reattaching. Also verify
that closing and opening the lid still controls the display separately.

## Interrupts

Until 2026-12-31 every driver but the GPU's polled: the kernel hands shared interrupts to one hook, and the GPU's driver had taken it. `package/Tb371fcCpu/SharedInterrupts.cpp` sets it and gives single GIC lines to drivers (`tb371fc_interrupt_attach`), and pins of the TLMM to a waiting thread (`tb371fc_pin_wait`). A driver whose line cannot be attached polls as before.

| Driver | Before | Now | Seen in |
|---|---|---|---|
| microSD (`GIC_SPI 204`) | sleeps of 1 ms, then asking | end of transfer; `sdcc2-poll=1` goes back | QEMU: 2 ms instead of 6.5 ms of waiting per read in a busy machine |
| Keyboard cover (pin 110, low) | every 4 ms | interrupt | QEMU: attached; no key pressed yet |
| Touch, pen (`Tb371fcTouchBoard.h`'s pin, rising) | every 2 ms | interrupt | Compiled: the QEMU model has no touch firmware |
| DSP messages (`GIC_SPI 229`, IPCC) | every 1 to 5 ms | interrupt, and a look every 100 ms | Compiled; QEMU has no DSP |
| Bluetooth (`GIC_SPI 607`, receiver of the serial engine) | every 1 to 5 ms | interrupt, and a look every 100 ms | QEMU (2027-01-01): 68 in 28 minutes with `bluetoothd` running; before `GENI_IRQ_EN` was set none came |
| Wi-Fi (`GIC_SPI 141`, the root complex's MSI receiver) | every 1 ms | interrupt, else until the next timer | QEMU: 42 up to the firmware's start, where the model ends |
| GPU (`GIC_SPI 300`) | interrupt through a hook of its own | the same through this layer | QEMU: "IRQ attach 0", 75 up to the desktop |
| Buttons (`GIC_SPI 481`, PM8150 arbiter through PDC pin 1) | every 10 ms | both edges; then samples of 10 ms until the keys are at rest | QEMU (2026-12-31): volume up and down pressed through the model's `qom-set /machine/spmi/io volume-up-key true`, four events for two presses |
| Sound and microphone periods (1 ms while they run) | | not converted | |

The run of 2026-12-31 in QEMU with these drivers reached Finder's menu bar after about 700 s and the Dock after about 800 s of guest time, on 1024x768 of the panel. No watchdog bite. The Dock shows question marks for the apps that the root does not contain. Later the same day the whole desktop was there: wallpaper, menu bar with battery, network, control centre and clock, Dock, disk icon. With QEMU's faster TLB flushes (qemu-tb371fc #339) the Dock came after 288 s, the menu bar after 363 s and the wallpaper after 533 s. After the texel, point and derivative fixes in the GPU model (#340) and a pause in `WFE`, the whole desktop is there after 383 s and stays complete, and Calculator opens its window with all keys, the glass sidebar and the blur below the Dock. The counts can be read from `slots` in `SharedInterrupts.cpp` with a debugger. The tablet has not run it yet.

## On the tablet, 2027-01-01

The first start with all drivers that QEMU had (image v35, card at 50 MHz). Read from the USB console:

| Part | Seen |
|---|---|
| Desktop | Wallpaper, menu bar, Dock, Finder; Calculator opens ([picture](images/tb371fc-macos-desktop-2027-01-01.png)). Eight processors |
| ADSP, SLPI | Both start, report ready and hand over; channels for sound (`apr_audio_svc`), QRTR and fastrpc open |
| Sound | No sound: the DSP answers the first question with a header of 32 bytes, and the driver expected 20 |
| Sensors | `hexagonrpcd` attaches and has written its registry of files; no reading seen yet |
| Bluetooth | Chip 0x400a0200 takes its firmware; `bluetoothd` ends with 1 about 30 s after each start |
| Wi-Fi | The card takes its firmware and the start gets past the point where QEMU's model ends; then "failed to receive wmi service ready event" |
| Charging | 500 mA input recognised, charging on |
| Backlight | Both controllers answer, level 259 |
| Touch | The controller answers and counts touches |

Second start the same evening (image v37):

| Part | Seen |
|---|---|
| Wi-Fi | Starts as `en1` and lists networks of both bands (`sysctl debug.tb371fc_wifi`). Not joined to one yet |
| Sound | `afplay` runs in real time without an error from the DSP. Nobody has confirmed yet that it is heard |
| Sensors | The cover's position is read |
| Keyboard cover | The user types in TextEdit. Its Windows key and Esc are the consumer controls 0x390 and AC Back; Linux needs a hwdb entry for them |
| Bluetooth | The chip stops answering after its setup |
| Interrupt limit | XNU's built-in 625 us came back after the start and ended the first desktop after ten minutes. The device tree now gives `interrupt-masked-b` too |
| Restart | `launchctl reboot halt`: 30 s, then "Halt/Restart Timed Out", and the tablet stood still until the power key was held. `PE_halt_restart` was empty; it is now PSCI SYSTEM_RESET / SYSTEM_OFF. In QEMU `launchctl reboot` ends cleanly in about 20 s; not seen on the tablet yet. `launchctl reboot halt` now switches the tablet off, so use `launchctl reboot` |

## Touch and touchpad

Seen working in QEMU on 2027-01-01 (host tests for the gestures). On the tablet the owner reports on 2027-01-02 (local time) that the pointer no longer springs back.

![A finger held on the desktop opens the menu, with the wide spacing for fingers](images/tb371fc-macos-direct-touch-qemu-2027-01-01.png)

- **Touch.** macOS 27 has direct touch in WindowServer: `WSModernSidecarEventProcessor` takes the events of a HID service with usage page 0x0d, usage 4 (or 1) and passes them to BackBoard's direct touch processor. "TB371FC multi-touch screen" is such a service with ten fingers. `tb371fc-touch-direct=1`, or `sysctl kern.tb_input="d 1"` while running, uses it; otherwise the fingers stay the pointer. The service must name its display (`displayUUID`; a built-in display has the fixed `37D8832A-2D66-02CA-B9F7-8F30A301B230`), or the log says "No display UUID for sender" and nothing is hit. In QEMU taps press the right keys of Calculator, a tap on the wallpaper shows the desktop, and a held finger opens the context menu.
- **Touchpad of the cover.** It reports contacts like a Windows precision touchpad, and macOS reads those only from Apple's own pads. `Tb371fcTouchpad.h` makes a trackpad of them: move, tap, two-finger scroll with run-out, two-finger tap or click for the right button, and three fingers for Mission Control, program windows and spaces. In QEMU, `kern.tb_input="p ..."` moves the pointer; the other gestures have run in the host test only.
  On the tablet the pointer sprang back during a stroke. `sysctl kern.tb_touchpad` showed one reason: single frames with a contact up to 2941 units
  from the last (the pad is 2998 wide) within 34 ms, and a clock that the cover never fills in (790 of 793 frames repeat it). A frame that no finger
  can have made, faster than 50 units a millisecond, now moves nothing and is counted as `jumps`. The second run on the tablet had no such frame in
  799 and the pointer still sprang back, so the pad was not the whole cause. The display was: WindowServer moves the pointer from two threads, and
  a swap with a lower number can be queued after a higher one. The display driver drew it, and the pointer went back for one frame. In QEMU
  `kern.tb_input="g 60 5 2"` (a stroke at the pad's own rate) gave 7 such swaps in 127; `kern.tb_cursor_trace` shows the swaps with the places.
  One line of `p` at a time is too slow to show it. The driver now keeps the place of the newest swap. It also puts the pointer's area together
  before it shows it, and a swap that only moves the pointer copies nothing else: before, each move redrew the whole panel and the pointer was away
  for that time. Not yet on the tablet.
- **Keys.** The driver corrects the cover's report descriptor: the Windows key is Command, the key left of 1 is Escape. Ctrl stays Control, Alt is Option.

### Pen service and raw reports

On `owner-smc-09` IORegistry listed the SPI pen and its interface with
vendor 6127, product 3 and usage 13/2. Both `hidutil` checks found five
event services and zero devices. The second Pen Pad build opened the
HID manager successfully but its device snapshot was empty. Zero of six
pen points and zero of three touch points matched raw reports. The
brush used its 0.300 fallback pressure. The plug-in passed strict
signature verification. The [device creation probe](../package/MacPenPad/README.md#empty-device-snapshot)
is built and awaits a run in the graphical session.

### Big and little processors

The kernel (`VMAPPLE` configuration) has one processor set and no notion of fast and slow processors. `choose_processor()` takes the lowest
idle number, which is a Cortex-A55. Apple's performance controller steers it with two masks in the processor set (`perfcontrol_cpu_preferred_bitmask`,
`perfcontrol_cpu_migration_bitmask`); nothing sets them here, and the kernel's setter is empty in this configuration. `ml_prefer_cpus()`
(`patches/route-a-first-light-evidence-12377.patch`) sets them: the Cortex-A77 (4-7) first, and a thread that last ran on a Cortex-A55 moves when a
Cortex-A77 is idle. A thread that never sleeps stays where it is. `sysctl kern.tb_big_cpus` shows and changes the mask; 0 gives the old order, to
compare. The QEMU board of these tests starts processors 0-3 only, so there the mask is 0.

On the tablet (2027-01-01, `xnu-desktop-v40`): a loop of 300000 additions in bash takes 1.1-1.3 s with the mask `0xf0` and 4.8-5.2 s with `0x0f`, so until
now a thread could be four times slower by where it woke up. In the same run the GPU is at 670 MHz instead of 305 MHz (the earlier images
named the lowest level), and a frame's copy to the panel takes about 4 ms (earlier 14 ms).

## Memory shared with other processors

Two starts on the tablet on 2027-01-01 ended at 34 s with "Unaligned kernel data abort", the first in `strlcpy` into the shared memory at `0x80900000`, the second in `memcpy` of the firmware's headers. Both times the memory was mapped as Device memory, where an unaligned access faults:

- `kIOMapWriteCombineCache` gives Normal non-cacheable memory only inside `dram-base`/`dram-size` of the device tree's `chosen` node, and Device-GRE outside (`wimg_to_pte` in XNU's `pmap.c`). The tree named only XNU's own block from `0xc0000000`. It now names everything from `0x80000000`, where the shared memory and the DSPs' memory lie. Which memory XNU hands out does not change.
- `kIOMapInhibitCache` always gives Device memory, also for XNU's own. Buffers that a driver copies to and from take `kIOMapWriteCombineCache`, as Linux's `dma_alloc_coherent` does.

QEMU raises the same fault, but the test guest had run with `tb371fc-dsp=8`, which leaves this code out. With `smem-profile=reference-empty`, `-global qcom-tcsr-mutex.boot-unlocked-reference=on` and `tb371fc-dsp=1` both panics appear in QEMU at the same places.

`scripts/route_a_first_light/qemu_firmware.S` now also says yes to the loader calls for the two DSPs, so that the guest writes the firmware to its place. That showed the next fault before the tablet did: the last segment of the ADSP's image is empty and names a place behind the end of the file, and the loader refused it. There is still no DSP in QEMU; what follows the start is tested on the tablet only.

## USB host

Boot-arg `tb371fc-usb-host`: 1 is the USB-C port, 2 the second controller, which is not connected on the tablet and serves the test in QEMU. With `dwc3-console=1` the USB-C port stays the computer's console, and the 1 is ignored.

`UsbPort.c` starts clocks, high-speed PHY and host role with the values of Linux 7.3 (USB 2 speeds only). `HostBridge.cpp` derives a PCI bus from the user's IOPCIFamily, with one function whose memory window is the controller's; everything above is Apple's. What Apple's side needed:

- **Roots of the collection.** Only kexts that are roots keep their IOKit personalities. Without IOUSBHostFamily as one, the controller waits for `AppleUSBHostResources` for ever. The list is `KEXTS` in `scripts/route_a_native_usb.py`.
- **Three interrupters.** The driver refuses fewer. Only the first one's line is known to reach the GIC, so the others are looked at every millisecond while something is plugged in.
- **A power tree.** XNU's own `IOPlatformExpert::PMRegisterDevice` hangs every device below the root domain, so a port could not keep its controller on: it was switched off 100 ms after the start. It now looks for the nearest provider that takes part (`patches/route-a-first-light-phase2a-12377.patch`), which changes the tree for all drivers.
- **Three corrections in QEMU** (qemu-tb371fc #347): the hub flag in the slot context, no false port errors from the hub, more than one interrupter.
