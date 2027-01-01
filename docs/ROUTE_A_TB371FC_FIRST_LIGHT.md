# TB371FC first light: XNU on the tablet's panel

Status on 2026-12-22: **ready for a first try on the tablet; checked on QEMU only.** Every run
recorded in this file was on QEMU. The image is private (it contains corecrypto); this repository holds the
source, the checks and the digests ([second image](evidence/route-a-tb371fc-first-light-kexec-20261222.json),
[first image](evidence/route-a-tb371fc-first-light-20261222.json)).

**Reported on the tablet on 2026-12-26; not re-verified.** The coordinating agent's memory entry of
that date records one zero-flash start at 23:45 CST: `bootmenu.once` and kexec from the boot menu,
the panel lighting, the APSS watchdog resetting the tablet back to Android 14, and `misc` cleared.
The entry also has the words `vnguard all successfully`. `vnguard` is XNU's Guarded vnode policy;
its line, `Security policy loaded: Guarded vnode policy (vnguard)`, is on the panel console of a
QEMU boot recorded in [the hardware loader page](ROUTE_A_TB371FC_HW_LOADER.md). The first-light
records below do not mention it, so what the entry means by it is not established.
No film, no card log and no `bootreason` is behind it, and the tablet could not be reached for a
read-only check on 2026-12-30. The entry does not say which image was started, which bands and
blocks were seen, or whether the panel showed `image4 interface not available`. See
[the note](evidence/route-a-tb371fc-first-light-tablet-20261226.json). Until the card's
`tb371fc-linux/logs/last-kexec.txt` and `bootmenu.log` have been read, read every table below as a
QEMU result.

**First try: [start it from the boot menu](#start-from-the-boot-menu).** That writes one file to the
card and flashes nothing. Flashing `recovery_a` is the second choice, further down.

The image is the smallest one that shows a full XNU start: kernel, corecrypto self-tests, IOKit,
IONVRAM. It has no Apple kext, no root volume and no user space. **It is meant to end in a panic**,
`image4 interface not available`, because Apple's Image4 kext is absent. That panic is the success case.

## What the image does

| Topic | Behaviour |
| --- | --- |
| Entry | The boot menu's kexec enters the loader stub at EL1 near `0x90600000`; the bootloader would near `0xa0080000`. The stub needs only 4 KiB alignment, copies XNU to `0xc0004000` and checks the sum. |
| RAM given to XNU | `0xc0000000`-`0xe8000000` (640 MiB). It ends below the reserved `0xea000000` and touches no range of the tablet's reserved map. |
| Panel | Writes to the framebuffer the bootloader left on: `0x9c000000`, 2944x1840, stride 11776. No display, clock or SMMU register is written. |
| Watchdog | The APSS watchdog (`0x17c10000`) gets 8 s per loader stage, 16 s from kernel entry, 24 s from the first kernel thread, 32 s from a panic. The stub renews its 8 s for every MiB it copies. **Nothing feeds it periodically**, so every boot ends in a reset, unless the bus itself is wedged ([limits](#not-verified)). Since 2026-12-30 `first-light-run=SECONDS` (at most 3600) lets the timer interrupt renew it once a second from `bsd_init` until that time is over, for runs with a user space; a panic, a dead timer or the end of the time still lead to the reset. |
| Interrupts | Only the virtual timer, PPI 27, as a Group 1 IRQ. All others, including those the bootloader or Linux left enabled, active or pending, are cleared first. |
| Storage | Impossible by construction: the device tree has a CPU and a GIC only, and the kernel has no UFS, SD or NVMe driver and no `IOStorageFamily`. |
| CPUs, idle | All eight, on the tablet and in QEMU (2026-12-30). cpu0 starts the others with PSCI `CPU_ON` (`package/Tb371fcCpu/SecondaryCpu.cpp`). `cpus=N` limits them. No CPU idle state is used. See "Eight processors" below. |
| CPU clocks | `package/Tb371fcCpu/CpuFrequency.cpp`, off without a boot-arg. `tb371fc-cpu-mhz=1` only says at which EPSS levels the starting system left the three CPU domains and the L3 cache. `tb371fc-cpu-mhz=N` sets the highest level up to N MHz and the last L3 level. There is no thermal driver, only the hardware's own throttling. In QEMU's reference profile the driver raised all three domains from 307 to 1843 MHz with N=2000 (2026-12-30); not run on the tablet. |

### What differs from QEMU's ordinary board

| Assumption | Tablet | What was done |
| --- | --- | --- |
| Entry level | EL1; QEMU's default is EL2 | Checked with an EL3 fixture that enters at EL1, `SCTLR_EL1=0x30500800`, address `0xa0080000`. |
| GIC | Two Security states (`DS=0`), Group 0 belongs to EL3 | XNU's GICv3 code used Group 0 and FIQ. **That could not have worked on the tablet.** `pe_fiq.c` and `sleh.c` now detect `DS` and use Group 1 and IRQ. |
| Refusable registers | A hypervisor may trap the EL1 physical timer, `ACTLR_EL1`, set/way cache operations, IMPDEF registers; EL3 traps Group 0 registers | The fixture traps and records all of them. The previous kernel made 3 such accesses, this one makes none. |
| Watchdog | Left armed by the bootloader, about 35 s; by Linux, 30 s | Re-armed by the stub's first statement. |
| Caches | Real; QEMU has none | The stub invalidates the destination and the RAM log, and copies with the instruction cache on. Not testable on QEMU. |
| RAM after a reset | **Lost**, see below | The panel and the time to reset carry the evidence. |

## Evidence without a serial port

1. **The panel**, the main source. Film it from before the reboot until Android appears.
   - Rows 0-448, one band per loader stage: blue entered, yellow accepted, orange invalidated, cyan
     copied, green verified. Cyan and green grow from the left, one step per MiB. Red in the sixth
     place: refused. Magenta in the seventh: fault in the stub; the three rows of squares below it are
     `ESR_EL1`, the offset of the instruction in the stub, and `FAR_EL1`, bit 63 on the left, the colour
     changing every four bits. The kernel's console clears these bands when it starts.
   - Below them, eight blocks, one per kernel level (table below), grey until reached. A full red row
     above the blocks means panic, also for one inside `arm_vm_init`, before XNU has a console.
   - Below the blocks, the kernel's text in 16x32 characters. It wraps to the top instead of scrolling;
     two blank lines follow the newest line.
2. **The time from the last change on the panel to the reset.** 8 s: the loader. 16 s: levels 0-3.
   24 s: levels 4-7. 32 s: a panic.
3. **A RAM log** at physical `0x1f9000000`, 256 KiB, in Linux's `persistent_ram` format (`DBGC`, start,
   size, text). **Do not count on it.** On this tablet RAM did not keep its content across a reset in
   either earlier test: a ramoops zone at this same address came back empty, and sixteen sampled blocks
   all changed over a normal reboot. On QEMU the next boot reads it, because QEMU keeps RAM. If
   somebody looks anyway: read from Android as early as possible, with the BPF reader of the
   direct-boot notes, and accept it only with the `DBGC` signature. Never read it from Fedora: two
   resets later, and Linux uses that RAM.

   With `dwc3-console=1` the text also goes out over USB, but a host needs about five seconds to open the
   port. A machine that stops before that leaves nothing (2026-12-30: the first kernel with the display and
   GPU services stopped before the port was open, and it stayed silent). **`dwc3-wait=10`**
   makes the kernel wait up to ten seconds, once, until the port is open; after that every line is on the
   host before the next step runs. Use it for each new kernel. The card reader names its steps for the same
   reason, and `sdcc2-default-speed=1` keeps it at 19.2 MHz.
   `sdcc2-uhs=1` asks the card for 1.8 V signals and SDR50 (100 MHz, twice the speed). A card or a line
   that does not follow costs one power cycle, and the card then runs at 3 V and 50 MHz. Host test only
   (2026-12-31); neither the tablet nor the QEMU card has tried it.

| Level | Block | Text | Meaning |
| --- | --- | --- | --- |
| 0 | blue | `arm_init entered` | MMU on, C code runs, panel mapped |
| 1 | yellow | `arm_vm_init enter` | device tree parsed |
| 2 | orange | `arm_vm_init returned` | XNU runs on its own page tables |
| 3 | cyan | `vm_mem_bootstrap` | early console works |
| 4 | green | `load_context - done` | first kernel thread |
| 5 | white | `first timer interrupt` | GIC, timer and IRQ path work; normally lit after level 6 |
| 6 | purple | `PE_init_iokit` | corecrypto self-tests done, IOKit starts |
| 7 | pink | `bsd_init enter` | not expected with this image |

## Start from the boot menu

`tb-bootmenu`, the menu in `recovery_a`, starts any Android boot image on the card with kexec. The
flashable image is one. Nothing on the tablet's own storage changes, and Fedora stays available.

There are two versions of the menu. **The installed one is enough for the first try.** The newer one
(TB371FC-6.12, branch `claude/bootmenu-kexec-guard-1797979800`) makes a failure inside Linux end by itself and
needs a new recovery image; use it if one is being flashed anyway.

| | Installed menu (PR 177) | Newer menu |
| --- | --- | --- |
| Linux hangs while shutting down | **No reset, ever.** Linux keeps feeding the watchdog | Reset within 30 s |
| Linux crashes while shutting down | Falls into the diagnostic shell on half a machine | Reboot 10 s after the panic text |
| Kernel text on the panel | Only errors, and only with `bootmenu.once` (`loglevel=4`) | Always |
| Addresses on the card | Usually lost | `tb371fc-linux/logs/last-kexec.txt` |
| XNU's own place in RAM | Not known; the stub would refuse with the red band | Kept free |
| Started after the display driver loaded | Starts, with a dark panel | Refused with a message |

**1. Copy, from Fedora or a PC.** The card's exFAT partition is `/mnt/sd` in Fedora. Keep a second copy of
the image elsewhere.

```sh
C=/mnt/sd/tb371fc-linux; mkdir -p $C/images
cp xnu-first-light.recovery.img $C/images/ && sync
sha256sum $C/images/xnu-first-light.recovery.img      # b37c1256..., see "Runs"
echo xnu-first-light.recovery.img > $C/bootmenu.once && sync && cat $C/bootmenu.once
```

`bootmenu.once` starts the image without a key press, once: the menu deletes the file before it starts.
With the installed menu it is also the only way to see Linux's last lines, so use it for the first try.

**2. Prepare.** Battery above half, charger attached. Unplug USB devices and the PC. Put the tablet in
front of a second device that films the whole panel, 60 frames per second if possible, with a clock or
sound in the recording. Start filming **before** the reboot and stop only when Android is up.

**3. Start.** `systemctl reboot --reboot-argument=recovery` in Fedora. From Android, `reboot recovery`
works too, but it writes `misc`, so the reset at the end may lead back to the menu instead of Android. Never start the image from the diagnostic shell or from Fedora with
`tb-bootmenu kexec`: the display driver is loaded there, turns the panel off on the way out, and XNU
would run unseen.

Without `bootmenu.once`: wait until the menu is visible, press Volume Down until `xnu-first-ligh...` is
marked, then Power. The first press stops the countdown. If Fedora starts instead, the
countdown ran out; nothing is lost, try again.

**4. Watch.** T is the first blue band. The seconds are QEMU's, where the copy costs nothing.

| Time | Panel |
| --- | --- |
| T - 5 s to T - 1 s | the menu says that it starts the image, and this picture stays until the first band, at most with a few error lines over it. Images with `loglevel=4` (since `perf1`) do **not** print `Starting new kernel`, `CPUn killed` or `Bye!`; older ones with `ignore_loglevel` do |
| T | blue, yellow, orange bands from the top |
| T + 0-6 s | cyan grows, then green. Real memory with caches off is slow; how slow is unknown. As long as a band grows, all is well |
| then + 0.5 s | black below the bands, kernel text, blocks 0-3 light up |
| + 1-2 s | block 4, FIPS lines, blocks 6 and 5, red row, `image4 interface not available`, `MACH Reboot` |
| + 32 s | reset; then **Android** starts by itself |

**5. If nothing resets.** 60 s after the last change on the panel, hold Power + Volume Down for about 12 s.
Note that you did it, and when.

**6. Record.** The film. From the film: the time of the menu's `starting` line, of the first blue band, of the last
change, and of the reset. In Android: `getprop | grep -i bootreason`. From the card:
`tb371fc-linux/logs/last-kexec.txt` and `bootmenu.log`. The `initramfs-dmesg.txt` next to them holds the
serial number: keep it on the card.

**7. Get back.** There is nothing to restore. After the reset Android starts; go to the menu as always. The
next start of the menu shows its normal countdown. Delete `images/xnu-first-light.recovery.img` when done. The
installed menu leaves the card mounted when it starts another kernel, so check the exFAT partition once
(`fsck.exfat -n` on the unmounted partition).

### What each outcome means

| Last thing seen | Then | Meaning | Next step |
| --- | --- | --- | --- |
| Red row and `image4 interface not available` | reset 32 s later | **First light reached** | Next, the collection with Apple's Image4 kext |
| The menu picture, with or without error lines, no band | no reset (installed menu); reset within 30 s (newer) | Linux hung while shutting down; XNU never ran | Read the last line: it names the driver or the CPU. Try once more, then use the newer menu |
| `Kernel panic`, `Rebooting in 10 seconds` | reboot | Linux crashed on the way out (newer menu) | Same |
| The menu picture, no band | reset about 8 s after the jump | The stub ran, but its writes are not on the panel | Run the control below |
| The menu picture, no band | reset 15-30 s after the jump | Lost between Linux and the stub | Run the control below |
| Black or frozen at the jump, no band | reset about 34 s later | XNU probably reached its panic; the panel lost its picture when Linux turned the SMMU off | Run the control below; it draws on the same framebuffer |
| Magenta band | reset 8 s later | Fault in the stub | Read the three rows of squares from the film |
| Anything with a blue band | | As with a flashed image | [Reading the result](#reading-the-result) |

**The control.** Neither the menu's kexec nor any kexec from Linux 7.3.10 has a recorded run on this tablet.
Linux 6.12 has (TB371FC-6.12, `docs/research/direct-abl-boot-20261216.md`): with the `schedutil` governor it died with
`Failed to offline CPU7 error=-16`; with `performance` it worked. The installed menu does not change the governor, and
7.3.10 still has the check behind that error, so this is the likeliest failure. In QEMU 7.3.10 passes with `schedutil`.
If XNU shows no band, spend the next run on a copy of the *working* recovery image in
`tb371fc-linux/images/`, started the same way. If its menu appears, kexec and the panel are fine and
the fault is in the stub. If not, it is on the Linux side.

## Flash `recovery_a` instead

Use this only if the boot menu cannot start the image: it takes the menu and Fedora away until
`recovery_a` is restored.

**Before.** Battery well charged. Tell the user, and start filming. Know this: `recovery_a` also holds
the menu that starts Fedora. **After the flash Fedora does not start until `recovery_a` is restored**,
which is done from Android as root. Check beforehand that root works in Android and that the card is
visible there. Keep a second copy of the current `recovery_a` image off the tablet.

**1. Flash, from Fedora.** Copy the image to the card and run the existing script. It backs up
`recovery_a` next to the image, checks size, name and AVB footer, writes, reads back, and reboots
once into recovery:

```sh
sudo tools/flash-from-fedora.sh /path/on/card/xnu-first-light.recovery.img <sha256>   # tb371fc-mainline
```

Use this path, or `reboot(RESTART2, "recovery")`, which asks for recovery once. **Do not use
`adb reboot recovery`, `reboot recovery` from Android or `fastboot reboot recovery`:** they write
`misc`, and the tablet would come back to this image after every reset.

**2. Watch.** T is the moment the bootloader's logo gives way to the first blue band. The seconds are
QEMU's; the tablet's own are unknown, and the copy runs there with caches off.

| Time | Panel |
| --- | --- |
| T | blue, yellow, orange, cyan, green bands from the top |
| T + 0-3 s | five bands complete; kernel text starts; blocks 0-3 light up |
| + 0.3 s | block 4, then the FIPS self-test lines |
| + 1 s | blocks 6 and 5, red row, `panic(...): image4 interface not available`, `MACH Reboot` |
| + 33 s | reset; then **Android** starts by itself |

**3. If it does not reset** within 60 s of the last change on the panel: hold Power + Volume Down for
about 12 s. If it returns to this image instead of Android, use Power + Volume Up during the reset
for fastboot.

**4. Restore, from Android as root.** Use the backup from step 1. Resolve the partition by name, check
that it is 104857600 bytes, write the whole backup, read back, compare. The backup has the partition's
full size, so this also restores the settings block and the footer:

```sh
P=$(readlink -f /dev/block/by-name/recovery_a); B=/path/on/card/recovery_a-before-xnu-first-light.recovery.img
[ "$(blockdev --getsize64 $P)" = 104857600 ] && [ "$(stat -c %s $B)" = 104857600 ] || exit 1
dd if=$B of=$P bs=1M conv=fsync && blockdev --flushbufs $P && sha256sum $P $B
```

**5. Record.** The film; the time of the reboot command and Android's start (`date` minus
`/proc/uptime`); `getprop | grep -i bootreason`. Remove serial numbers before anything is committed.

## Reading the result

The times count from the last change on the panel. They hold for both ways to start.

| Last thing seen | Likely fault | Next step |
| --- | --- | --- |
| Bootloader logo, no band, Android or fastboot follows at once | The bootloader refused the image (header, size, device tree) | Compare with the last image that booted; try the same device tree with a Linux kernel |
| Unchanged panel, reset after about 8 s | The stub ran and stopped before it could draw | Overlap with the framebuffer: compare its address in the bootloader's device tree |
| Flashed: unchanged or black panel, reset after 33-36 s | Ambiguous: the stub never ran (the bootloader's own watchdog, about 35 s), or everything ran with the framebuffer elsewhere | Boot the entry probe with this packaging |
| Cyan or green band stops half way | One MiB took more than 8 s, or the bus stopped | Compare the speed of the steps in the film |
| Red band after yellow or cyan | Overlap or checksum: something else wrote to the image or to `0xc0004000` | Move the window (`pack.py --ram-size`, base); note which bands were lit |
| Magenta band | Fault in the stub; [the squares](#evidence-without-a-serial-port) hold `ESR`, offset, `FAR` | Look the offset up in the disassembly of `loader.c` |
| Five bands, no block | Fault between XNU's entry and `arm_init`: MMU setup, translation registers, cache state | Add bands to `start.s` before and after `SCTLR_EL1` |
| Block 1 last, red row, `early panic` | A panic or fault in `arm_vm_init`; the line has caller, `pc` and `lr` | Symbolise them with the private kernel |
| Block 1 last, no red row, reset after 16 s | `arm_vm_init` hung, or the switch to its page tables failed | That switch does not follow break-before-make; see [Not verified](#not-verified) |
| Blocks 2-3 last, red row with text | Read the panic. `far` near a device address: a mapping; `SError`: a protected range was touched | Symbolise `pc` and `lr` with the private kernel |
| Blocks 2-3 last, no red row | GIC access hung or trapped (`pe_init_fiq` runs just before level 3) | Print the GIC registers from the entry probe |
| `NO TIMER INTERRUPT` | Interrupt path. `ISR` 2: masked in the CPU. `ISR` 0 with `PMR` 0: EL3 keeps the mask closed. `ISR` 0 with `PMR` above 0: group or enable bit | Correct `pe_init_group1` |
| Blocks 0-6, `image4 interface not available` | **None: first light reached** | Restore; next, the collection with Apple's Image4 kext |
| Text stops in the FIPS lines | Slow or faulty crypto code on the real cores | Compare the times; the self-test needs 0.5 s on QEMU |
| Reset, but Android does not follow | The recovery request survived the watchdog reset | Fastboot, then restore |

## Building and checking

The kernel comes from `build_route_a_first_light.py`, on top of the `--with-launchd` kernel of
[the hardware loader page](ROUTE_A_TB371FC_HW_LOADER.md). It relinks that kernel byte for byte first.

```sh
python3 $R/scripts/build_route_a_first_light.py --build-root $BUILD --build-report $W/startup-launchd/report.json \
  --loader-sources $W/loader-src --nm llvm-nm --output $W/first-light
python3 $R/scripts/route_a_tb371fc_hw_loader/pack.py --first-light --kernel $W/first-light/kernel.first-light.macho \
  --ram-size 0x28000000 --command-line "-v debug=0x144 -noprogress wdt=-1 first-light-hang=-" --output $W/fl.Image
python3 $R/scripts/route_a_first_light/recovery_image.py --image $W/fl.Image --dtb $BOARD_DTB --output $W/fl.recovery.img
python3 $R/scripts/route_a_first_light/first_light_check.py --qemu $QEMU --recovery-image $W/fl.recovery.img \
  --output $W/run1 [--hang 2 | --corrupt]
```

`wdt=-1` turns off XNU's checks for long interrupt-off sections, which slow panel writes could trip.
`first_light_check.py` runs the kernel taken out of the finished recovery image. `--hang N` and
`--corrupt` change one place in the copy in memory; the file stays as it is.

For a root with the desktop the same program gives QEMU the rest of the board:

```sh
mkdir $W/sock
python3 $R/scripts/route_a_first_light/first_light_check.py --qemu $QEMU --recovery-image $W/desktop.recovery.img \
  --output $W/run2 --pcie-gpu --card $W/sdcard.raw --shared-memory --wifi --sockets $W/sock --usb-stick $W/stick.raw \
  --threads --pause-at-watchdog --seconds 3600 --snapshot 120 480 900
```

`$W/sock/acm.sock` is the guest's USB console (also in `run2/acm.log`), `mon.sock` QEMU's monitor, and `bt.sock` the UART of
`bluetooth_model.py`. Use the boot arguments of the tablet's image, so that the same drivers run: a part left out here is
a part first tried on the tablet. Exceptions are `tb371fc-gpu-model=1`, `tb371fc-gpu-pool=16`, a real
`tb371fc-cpu-mhz=`, and the small display area. With `--threads` no number is a measurement.
Checked on 2027-01-01: the desktop with menu bar, Dock and wallpaper is on the panel's picture of 540 s, and the always-on
processor's model takes the votes for both DSP images.

### The second image

`sha256 b37c125638a4c4dbb610fac85255a31ce88d9679d77c17970f776209e2aa0456`, 7,610,368 bytes. **Use this
one**; the first image, `5a952b1a...`, has the defects below. They were found by reading the binary and by
rehearsing the start from the menu.

| Defect of the first image | Now |
| --- | --- |
| `boot_progress.c` asked the MMU with `"at ...; isb; mrs ..."`. Darwin's assembler takes `;` as a comment, so the answer was never read and every address counted as writable | Newlines; the build checks the object code |
| XNU keeps a panic to itself until `PE_init_printf`, so nothing in `arm_vm_init` could be seen | `debug.c` hands the text to the panel, and the identity map comes back for it |
| The stub had 8 s for the whole copy, with the instruction cache off. Its real speed is unknown | Instruction cache on, pairs of registers, 8 s for each MiB, the band shows the progress |
| If the RAM log could not be written, the fault handler faulted again, re-armed the watchdog each time and hid everything: no band, no reset | The log comes last; a second fault stops without touching the watchdog |
| Linux's cache lines could be written back over the RAM log | Invalidated first |
| PPI state left active or pending by Linux stayed; with one Security state nothing was disabled at all, and a start by kexec ended in a wrong panic or a hang | `gic_quiesce` for both cases |

**The whole path on QEMU:** Linux 7.3.10, the real `tb-bootmenu` and `/init`, an exFAT card, kexec, this
image, the reset, and Linux back at its menu. Seconds count from the jump.

| Run | Result | Reset |
| --- | --- | --- |
| Chosen with the keys; `bootmenu.once` (newer menu) | expected panic, then the menu again | 34.2 s; 35.1 s |
| The same two with the installed menu's source | expected panic | 34.0 s; 34.4 s |
| Forced hang at level 2 | `LEVEL 2`, then the menu again | 15.9 s |
| Entered at EL2; one Security state; loaded above the panel | expected panic each time | 33.8 s; 34.3 s; 34.5 s |
| 4 GiB of RAM, so that the log does not exist | blue, magenta, readable `ESR` and `FAR` | 8 s |
| Linux hangs in `device_shutdown`, newer menu | text stays on the panel | 30 s after the last feed |
| The same, installed menu | nothing more happens | none in 75 s |
| Linux crashes while it stops the CPUs, newer menu | `Kernel panic` | 10 s |
| The same, installed menu | diagnostic shell, no reset | none |
| Panic, and a jump to an unmapped address, forced inside `arm_vm_init` | red row, `early panic`, `pc` and `lr` | 32 s; first image: silent, 16 s |

Directly at `0xa0080000`, as in the table below: normal boot 32.9 s, hang at level 0 16.3 s, at level 5 25.0 s,
damaged payload 8.0 s; no refusable access and no guest error. The Linux kernel of these runs is a
reduced build; its device tree lacks the L3 votes and the card's SMMU link, and UFS is off. QEMU had a
local change for two Security states below a directly started Linux.

### Runs of the first image

`sha256 5a952b1a88ad3f0405c969e8a00ff435c622207c5a8d9a6a56c698431ae5b30f`,
7,610,368 bytes (`recovery_a` limit 103,809,024), entered at EL1 at `0xa0080000` with `DS=0`:

| Run | Last level | Reset at (guest time) |
| --- | --- | --- |
| Normal boot, twice | 5 and 6, then the expected panic at 1.01 s | 33.0 s |
| Forced hang at level 0 | 0 | 16.2 s |
| Forced hang at level 2 | 2 | 16.2 s |
| Forced hang at level 5, inside the timer interrupt | 5 | 25.0 s |
| One payload byte flipped | none; the loader refuses with the red band | 8.1 s |

In each run the next boot read the RAM log, no refusable access occurred, and QEMU logged no access to
a missing or misused device. Controls: the previous kernel makes three refusable accesses in the same
fixture (`ICC_BPR0_EL1`, `ICC_IGRPEN0_EL1`, `CNTP_CTL_EL0`); on the ordinary board with one Security
state the same image takes its timer as FIQ as before; with `ICC_PMR_EL1` left at 0 by EL3 an earlier
build reported `NO TIMER INTERRUPT` and still reset. The recovery image was also accepted by the
separate packer of `tb371fc-mainline`, and writing it over a 100 MiB file left the last 8 KiB alone.

### Not verified

- Anything on the tablet, including that the watchdog resets it from this state. Linux programs the same
  registers there, and the watchdog has reset the tablet several times while the SoC still worked. It did
  **not** when the whole bus was wedged. An access to a protected or unclocked address may end like that:
  hence the power key after 60 s. A reset on time is itself a result worth recording. The run reported
  for 2026-12-26 says the watchdog reset the tablet from this state; nothing was recorded at the time.
- Kexec from Linux 7.3.10 on the tablet, and that the panel keeps its picture when Linux puts the SMMU
  into bypass. Both are read from source only. The reported run went through the menu's kexec; the entry
  does not say which of the two menus it was, or how the picture survived the bypass.
- The speed of the stub's copy, and what the squares below a magenta band look like on film.
- `arm_vm_init` installs new page tables that map the same addresses with other block sizes before it
  invalidates the TLB. The architecture allows a conflict abort there (`ID_AA64MMFR2_EL1.BBM` is 0). It
  is XNU's own code, unchanged; a fault there now shows as `early panic` unless the handler hits it too.
- That a watchdog reset boots Android. This was seen after other kinds of reset. The reported run says
  Android 14 followed the watchdog reset with `misc` cleared.
- That the bootloader accepts this image when it is flashed. The header and the device tree follow images that booted.
- Cache behaviour, and whether the tablet's hypervisor refuses something the fixture does not model.
- The watchdog's real clock. 32765 Hz is the vendor driver's number.

## Eight processors

Status 2026-12-30: all eight processors start and run launchd, its services and WindowServer, on the tablet and in QEMU. On the tablet the first copy of a frame takes 135 ms, 968 ms before.

What XNU's build for this board needed:

- **CPU number.** On SM8250 the number is in MPIDR affinity level 1 and level 0 is always 0. `start.s` looked at level 0 only, so every processor would have taken cpu0's data. It now uses both.
- **Signals.** The GICv3 path had no inter-processor interrupts. SGI 0 is enabled on each redistributor, sent through `ICC_SGI1R_EL1`, and `sleh_irq` hands it to `cpu_signal_handler()`.
- **Start.** cpu0, and only cpu0, starts a thread from `PE_cpu_machine_init` that registers each `/cpus` node and calls PSCI `CPU_ON`. `PE_cpu_machine_init` runs on every processor: without the check each new processor starts the thread again, with interrupts off, and `zalloc` panics.
- **Boot arguments.** The eight nodes do not fit in the old 12 KiB for the device tree; the hardware tree gets 32 KiB now. The QEMU boards keep their recorded layout.
- **Caches.** A processor starts with its caches off and reads memory, not what cpu0 still holds in its cache. The first run on the tablet ended with `cpu 1 failed to boot for the first time`: `start.s` reads `cpu_ttep`, the address of the kernel's translation table, before it turns the MMU on, and cpu0 had never written that line back. `startCPU()` cleans everything that is read before that point. QEMU has no caches and cannot show this kind of error: **when a processor or a device reads memory without the caches, look for the clean by hand.**
- **Where a processor stopped.** Each one writes 1 in `reset_vector`, 2 with its MMU on, 3 in `initCPU()`. A processor that does not reach 3 is reported as `TB CPUn: stuck at step s of 3`, before XNU's own panic a second later.
- **ArmCpu** is used for cpu0 only. Do not pass `smp=1`: it would probe the secondaries too.

In QEMU pass `interrupt-masked-debug-mode=0` when the host has fewer than eight free processors. XNU panics when an interrupt handler takes over 625 us, and a virtual processor that the host put aside exceeds that. Do not pass it on the tablet, where the check is meaningful.

## Typing on the console

The USB console takes input. What the host sends to `/dev/ttyACM0` goes to the console's tty, on the path of a serial keyboard (`cons_cinput`). The roots of `make_launchd_root.py` run a bash on the console, so this is a root shell on the tablet:

    printf 'ps -axo pid,stat,time,comm\n' > /dev/ttyACM0

Another program can keep the port open to record the answers. `log show --last 5m --predicate 'process == "loginwindow"'` tells what a program waits for.

### When a program ends by an exception

There is no crash reporter in the roots. The kernel says it on the console, at most 256 times:

    TB USER: opendirectoryd[105] exception 1 code 0x1 0x... pc 0x... (instruction) lr 0x... x0 ... x1 ... slide 0x... frames ...

Subtract `slide` from an address of the shared cache and look it up in the cut cache (`scripts/route_a_guest_lab/dsc/syms.py`). A program that ends itself (`abort()`) is not in it; `log show` has launchd's line with the signal, and the reason of an uncaught Objective-C exception.
