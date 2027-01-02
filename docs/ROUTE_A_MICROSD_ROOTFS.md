# Route A on a separate TB371FC microSD

## What the running Fedora card establishes

Read-only observation, 2026-12-26. The 1 TB SanDisk Extreme (SN01T) was
`mmcblk0`, 1,023,871,549,440 bytes, 512-byte logical and physical sectors,
GPT usable LBAs 34–1,999,749,086. The last two columns below are in sectors.

| Partition | GPT type | Content | Start | Count |
|---|---|---|---:|---:|
| 1, tb371fc-card | Microsoft basic data | exFAT TB371FC, /mnt/sd | 2,048 | 16,777,216 |
| 2, fedora-root | Linux filesystem | Btrfs subvolume root, / | 16,779,264 | 1,982,969,823 |

The kernel command line included `rdinit=/init rootwait` and Android slot
`_a`, with no Linux `root=`. The recovery initramfs mounts exFAT **p1** and
reads `tb371fc-linux/entries/fedora.conf`. The observed entry has `kind sd`,
`root PARTLABEL=fedora-root`, `rootfstype btrfs` and
`rootflags subvol=root,compress=zstd:1`. The menu mounts the root before
switch_root. fstab requests noatime, zstd:1 and systemd growfs. The live mount
also had SSD, async discard and space_cache=v2. The card reported a 512-byte
erase unit and 4 MiB preferred erase size. Its starts are 1 MiB aligned.
SDCC2 at 0x08804000 ran at 201,999,975 Hz, SDR104, 4 bits, 1.8 V signaling.
Neither tablet nor workstation enumerated a separate 256 GB card during the
survey. No physical macOS boot or write to either card has been performed.

## 256 GB SanDisk Extreme Pro profile

Use a fresh disk GUID and a dedicated, nonzero GPT unique GUID for p3.
The input is a **raw APFS container** of exactly the signed length. Build it
at a multiple of 4 MiB before signing. Never pad a signed image or sign the
entire nominal card. The VerifiedRoot table alone costs 8 MiB per GiB of root
and must fit with the kernel in the loader window. Leave unused space free.

| GPT entry | Start LBA (512 B) | Length | Function |
|---|---:|---:|---|
| 1 tb371fc-card | 8,192 | 1 GiB | exFAT menu and kexec files |
| 2 ESP | 2,105,344 | 256 MiB | FAT32 EFI system partition, initially empty |
| 3 macos-root | 2,629,632 | signed image length | Apple APFS, read-only in XNU |

The reader accepts this ordered three-entry profile, 128 × 128-byte GPT
arrays, matching primary and backup tables and headers, disjoint 4 MiB
aligned extents, and no hybrid MBR or extra partitions. It never falls back
to the whole disk. Partition selection and APFS volume authentication are
separate. Supply `--sd-part-guid` for the GPT partition and `--boot-uuid`
for the volume. Use `--sd-part-guid boot-uuid` only when the two IDs coincide.

## Rehearse without a device

On Linux install exfatprogs, dosfstools, gdisk and a C compiler. Use a new
path. The synthetic root contains markers only and cannot boot.

```sh
prepare=scripts/route_a_rootfs/prepare_microsd.py
guid=$(uuidgen)
python3 "$prepare" --image card.raw --part-guid "$guid" --fixture --dry-run
python3 "$prepare" --image card.raw --part-guid "$guid" --fixture --apply
sgdisk -v card.raw
TB371FC_SD_QEMU=/path/to/qemu-system-aarch64 python3 -B -m unittest discover -s tests -p test_route_a_microsd.py -v
```

Use the [TB371FC QEMU build](https://github.com/cyjin-yl/qemu-tb371fc/tree/507ab80bf1212e62fa80f5c036dbfd349827e9fb).
The default board has no SD card. The optional test requests
`sdcc2-reference=on`, attaches `sd-card` on `sd-bus` using a disposable
snapshot (the SD model requires a writable backend), and drives the production
C host via QTest MMIO. This exercises the controller separately from XNU.

## Prepare physical media only after separate authorization

1. Shut down before removing the Fedora card. Keep it physically separate.
   Use a dedicated reader on a maintenance host. Recheck `lsblk -b -o
   NAME,TRAN,RM,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINTS` and the printed label.
   A reader's serial may identify the reader alone. Keep the card inserted
   throughout. Back up all contents. Stop if identity is ambiguous.
2. Use an unmounted whole-card `/dev/disk/by-id/usb-…` or `mmc-…` link.
   The script rejects fixed media, partitions, active mounts/holders, sectors
   other than 512 B and sizes outside 240–260 billion bytes. The apply path
   requires exclusive access. Disable automount for the operation.
3. Set `card`, `root` and `guid` to the verified link, private APFS image and
   intended p3 GUID. Run `python3 "$prepare" --device "$card" --root "$root"
   --part-guid "$guid" --dry-run`. Inspect the size and geometry. Only with
   explicit permission to destroy the target contents, replace `--dry-run`
   with `--apply --confirm 'ERASE:<by-id basename>:<exact byte count>'`.
   This formats p1/p2 and copies p3. It verifies both GPT copies and reads
   back all three extents. Compare p3's SHA-256 with the signed input. A
   partial write is possible on interruption. Reinsert in the reader and
   verify `sgdisk -v` and `lsblk` before proceeding.
4. Keep the owner's kernel, cache, manifest, loader and APFS image private.
   When creating the input for step 3 use `make_launchd_root.py --normal-boot
   --root-medium sdcc2` with a positive multiple of four for `--mib`. Sign
   that exact `root.raw` using `scripts/route_a_owner_ram_root/sign_root.py`
   and its APFS volume UUID. The loader rejects a conflicting `--boot-uuid`.
   Build with `build_route_a_macos_startup.py --with-launchd
   --with-ufs-normal-boot --owner-ram-root-key … --verified-root …`. This
   shared owner bridge includes SDCC2. Pass the resulting kernel and matching
   owner manifest to `scripts/route_a_tb371fc_hw_loader/pack.py` with
   `--sd-root --sd-part-guid "$guid" --boot-uuid "$volume_uuid"`, the
   required trust cache and the normal loader options. Check the reported
   load window and `rootdev=sd0 root-transport=sdcc2`. No `rd=` or RAM disk.
5. Mount only the verified exFAT p1. Put the packed arm64 Image at
   `tb371fc-linux/unixnu/loader.bin` and create
   `tb371fc-linux/entries/macos.conf` with the following content only when
   the payload has been checked. Unmount cleanly. The menu can select the
   first card entry automatically. Do not create `bootmenu.once` or change
   recovery settings, misc, UFS, Android slots or firmware boot variables.

```text
title       macOS Route A
kind        xnu
linux       unixnu/loader.bin
```

The [mainline recovery menu](https://github.com/cyjin-yl/tb371fc-mainline/tree/2dac663e9ed930393b50d8deaba7b7cccbe33936/tools/tb-bootmenu)
uses kexec for this entry. A separate UEFI route would require an authorized
AA64 EFI loader on the ESP. The Linux Image above is not an EFI application.
The SM8250 UEFI patch 0004 clears clock and power on ExitBootServices. The
kernel reinitializes GCC, the MSM host and GPIO75/BH201 with a 100 ms delay,
then uses 3 V, SDHC/SDXC PIO on four data lines, at 50 MHz when the card takes high speed mode and at 19.2 MHz otherwise. The board
must supply the regulator rails and SD pin configuration (DTS patch 0085).
Power handoff, card detect and timing still need physical validation. To
return to Fedora, power off fully and reinsert the untouched 1 TB card.
Never hot-swap a mounted root. No card switch can guarantee a successful boot.

## Use the running Fedora card: the root as a file

**Cards partitioned with `sfdisk`:** write `first-lba: 34` in its script. Kernels before 2027-01-02 refuse its default, 2048, with errno 22. This and the
other pitfalls of a new card: [ROUTE_A_FULL_ROOT_FIRST_STARTS.md](ROUTE_A_FULL_ROOT_FIRST_STARTS.md).

A second card is not required. The root can be one contiguous file on the exFAT partition of the card that already
boots Fedora. No partition is changed, and XNU only reads.

- `--sd-part-guid` names the exFAT partition, and `--sd-lba-range START:COUNT` (boot argument `sd-root-lba=`) the file,
  in 512-byte sectors of the whole card.
- `sudo python3 scripts/route_a_tb371fc_hw_loader/card_root.py ROOT.img /mnt/sd/.../macos-desktop.img [--replace]` puts
  the image there without gaps, reads the sectors back, and prints `lba=`, `sectors=` and the hash. An exFAT file may be
  larger than 4 GiB, a FAT one not.
- When `card_root.py` finds no free run although the card has the space: exFAT goes on behind the last place it gave, and
  small holes at the start come first. What worked on 2027-01-01: delete the old image, unmount and mount the card,
  fill the small holes with one file (`fallocate -l 860M filler`; the size is that of the holes), run `card_root.py`,
  delete the filler.
- The kernel checks both GPT copies, that the partition is a basic-data one, and that the whole range is inside it.
  It does not read exFAT. The owner manifest signs every 4 KiB block, so a file that was moved, changed or
  defragmented fails authentication instead of being used.
- Nothing may write to the file after its place was read. Copying it again gives a new place: pack again.

Find the place on Fedora. The file must be **one** extent:

```sh
f=/mnt/sd/tb371fc-linux/unixnu/root.raw
sync; sudo filefrag -b512 -v "$f"                      # one line; the first physical_offset is relative to the partition
cat /sys/class/block/mmcblk0p1/start                   # add this
lsblk -no PARTUUID /dev/mmcblk0p1                      # --sd-part-guid
sudo dd if=/dev/mmcblk0 bs=512 skip=START count=COUNT status=none | sha256sum   # must equal: sha256sum "$f"
```

Tested so far: the reader on synthetic cards with this layout, and on 2026-12-30 a full start in QEMU from a 16 GiB card laid out like the Fedora one: XNU found the range (`mode=3 part#0`, 720,896 sectors), mounted `RouteALaunchd` read-only as `/`, and launchd ran `/bin/bash`, `id`, `uname`, `mount`, `df` and `ps`; no refused access, no guest error. 

**On the tablet, 2026-12-30** (serial log over the USB console, 488 lines): XNU found the range on the card (`mode=3 part#0`, LBA 2,431,488, 720,896 sectors), mounted `RouteALaunchd` read-only as `/` 3.2 s after kernel entry, and `launchd` started as PID 1 about 10 s after it. The last line is the start of `fsck`; 29 s later the watchdog reset the tablet. The run from a RAM disk earlier that day was reset after the same 40 s, so this is the end of the watchdog's time and says nothing about `fsck` itself. No panic, no read error. It never reached `/bin/bash`.

The likely reason is speed: the reader used one data line at 19.2 MHz, 2.4 MB/s at the very best, and without the shared cache every program loads its libraries from the card. That is an inference, no rate was measured. Changed since, not yet run on the tablet:

- four data lines (ACMD6), 9.6 MB/s at best; a card that refuses stays on one;
- one line in the log per 8 MiB read, with the time spent, so the next run shows the rate;
- `first-light-run=SECONDS` keeps the watchdog fed for that long, see [first light](ROUTE_A_TB371FC_FIRST_LIGHT.md).

**Second run on the tablet, 2026-12-30, with those changes** (serial log):

- four data lines accepted; 57,389 KiB read in 9,960 ms, 5.9 MB/s, no read error;
- the four memory volumes made and mounted; `launchd` went through all its boot tasks in 20 s and the root's test script printed `Darwin 25.5.0`, `arm64`, 2,147,467,264 bytes of memory and `uid=0(root)`;
- then a panic at 49.4 s: `preemption disable timeout exceeded: gross 7.582 ms ... >= 6.250 ms`.

The limit is XNU's default for the iPhoneOS platform (120,000 ticks), and this kernel is compiled for that platform. For macOS the same file has the check off, so the images now start with `sched_preemption_disable_debug_mode=0`. What held the processor for 7.6 ms was not measured; scrolling the text console, a copy of the whole panel in uncached memory, is the likely one.

The same image, without that panic, ran to the end of its 180 s in QEMU. QEMU did not show the panic because its clock does not count the time of a slow copy.

Next step in the reader: high speed mode (CMD6, function 1) with SDCC2's clock at 50 MHz from GPLL0, 25 MB/s at best. It is used only when GPLL0 runs and the card answers with function 1. A read that fails at 50 MHz is repeated at 19.2 MHz, and the reader stays there. Checked in QEMU's board model with and without GPLL0.

**Third run on the tablet, 2026-12-30, 50 MHz:** the card and the host switched to high speed mode, `launchd` started, and 8,201 KiB took 1,569 ms, 5.2 MB/s, without a read error. That is no faster than at 19.2 MHz, so the bus is not the limit. A block takes about 97 us where the four data lines need 21 us; the rest, about 0.6 us for each 32-bit read of the data port, is the processor's copying (an inference from the two rates). Hence ADMA2, below.

**Starts that failed, 2026-12-30:** three of seven starts ended before the card was identified (errno 19 or 5, `IOFindBSDRoot: selected block root initialization failed`), and in the last one four tries in a row, each after 100 ms without power:

```
RouteA SDCC2: start failed at CMD8: 19, status 0 present 3f800f0 response 1aa; power cycle
RouteA SDCC2: start failed at CMD3: 5, status 0 present 3f800f0 response aaaa0520; power cycle
```

The card answered; the controller did not report the end of the command. The reader had set 400 kHz for the identification with the divider in the SDHCI clock register. Linux's driver says that this controller has none ("MSM controller do not use clock divider") and changes the root clock instead, so the card was probably identified at 19.2 MHz, 48 times the limit, which works by luck. The reader now sets the root clock to 400 kHz with the values of Linux's table, waits for the controller's power request before it answers it, and still tries up to three times more after a power cycle.

**ADMA2:** reads of two sectors and more go through one 64-bit descriptor and a 64 KiB bounce area, as Linux uses this controller. The controller's stream (0x4a0) gets a context bank that does not translate. A transfer that fails turns DMA off for the session and the data port takes over; `sdcc2-pio=1` does so from the start. The microSD test runs both ways on QEMU's board. In the log, `flags` 16 means ADMA2, 2 four lines, 4 high speed.

The run ended in the GPU service, not in the reader: see [the GPU on the tablet](ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md#the-service-on-the-tablet-2026-12-30).

### A command took the completion of the one before, 2026-12-30

With the root clock at 400 kHz and ADMA2, one start read 57,389 KiB in 3,769 ms (about 15 MB/s; it was 5.2 through the data port). The next start, with the desktop kernel, failed four times:

```
RouteA SDCC2: start failed at CMD8: 19, status 0 present 3f800f0 response 1aa; power cycle
```

The response register held the right answer when the line was printed, and there was no error bit: the driver had read it too early. The controller clears its status bits in its own clock domain. CMD8 still saw the completion bit of CMD0 and took it for its own. `CMD3: 5` with the valid response `aaaa0520` in an earlier run is the same fault. So the slow identification clock was not the cure for the failed starts, only a change of timing.

The driver now clears the status until it reads as clear before it sends a command, and waits for the command line to be free before it reads the response.

The first run with this change still failed once, at `CMD3: 5` with the valid response `aaaa0520` and no error bit, and then started on the second try. The driver now also waits 50 us (20 cycles of the 400 kHz clock) before it reads a response during identification. Whether that ends the first failure is not known yet.

It does not end it, and one desktop start failed four times in a row. The times say what happens: every failed try is about 0.8 s longer than a good one, which is one full timeout of the wait for the completion bit. So the answer comes, no error bit is set, and at 400 kHz the completion bit sometimes never does. (The explanation above, a stale bit from the command before, is therefore not the whole cause; the check stays, because it costs nothing.)

The driver now also takes a command as ended when the command line has been free for 2 ms without an error bit. The start line counts these: `N commands without a completion bit`. Why the controller drops the bit is not known. The vendor register `0x20c` is written as `0xa1c` here and as `0xa9c` by Linux; what bit 7 does is not in the public driver.

## Warm handoff and power-off on TB371FC (2027-01-02)

The SanDisk SR256 failed twice after Android with Linux 7.3.11 reporting
`-84 writing Cache Enable bit` at CMD49. Masking SDR104 and DDR50 in the
recovery device tree before the first probe kept UHS SDR50 at 100 MHz.
The kernel reported four lines, VDD 2.9–3.0 V and 1.80 V signalling.
Three recovery restarts and two normal macOS v83 restarts back to recovery
each produced a full 38,699,008-byte image read matching the original
digest, with zero data and command CRC errors and timeouts. The test
isolates a mode-dependent failure. Pin voltages and timing margin would
require electrical measurement. See `tb371fc-mainline` patch 0098 and
its `docs/debugging.md` for the Linux probe.

The shutdown changes below postdate v83. The disk's synchronize
methods wait behind the same lock as a complete request. The driver waits
for CMD13 after writes and keeps the card write cache disabled. On an
orderly halt or restart the platform hook closes admission to SDCC2 before
PSCI. It polls an existing transfer for up to 100 ms. Busy DAT0 or an
active command or data path keeps the bus powered. The panic path skips
the hook.

With an idle bus, stop interrupt delivery, gate SDCLK, turn bus power off,
isolate the BH201 on GPIO75 and apply the SM8250 `sdc2_sleep_state` pad
settings. Release the `ldoc9` and `ldoc6` votes through the cached RPMh
mapping. A failed vote is reported to the power controller and the other
vote is still attempted. The next probe starts with the redriver isolated
and a 100 ms off interval before either rail requests 2960 mV. CMD11
remains the entry to 1.8 V. A failed clock start or reset excludes SDHCI
registers from the failure diagnostics and cleanup.

`tests/test_route_a_microsd.py` exercises the controller and the extracted
C++ transport against synthetic hardware. It covers a late open, an
outstanding operation completing or timing out, both rail failures and
each partial enable, a busy or absent card, clock timeout and repeated
shutdown. On Crater, nine tests passed including formatted exFAT and FAT
media. Two board-emulator cases skipped. The separate `sdcc2` case in
`test_route_a_first_light.py` passed.

The private lab build from base `1a046f4` with the five production
shutdown sources from `e3d2a7e` passed DarwinBoot's offline loader
(`fileset_loaded`, 142,802,944 bytes, SHA-256
`e095e45ee2fcd9767b001934781f9318a18bae5e6405f6bc4314d22d2a947eea`).
The assembler recipe and SMC integer overload were adjusted for that
build. In the first-light, native and final kernels the linked ARM64
instructions take `halt_restart` through the strong
`RouteASdcc2Shutdown` to `sdcc2_shutdown`. This lab collection has a
different root verifier and omits board firmware. Hardware acceptance
requires a matching owner build, an orderly restart and a fresh probe
and integrity check in recovery.

The subsequent `owner-01` build carried the matching root verifier and the
board firmware. Its 142,802,944-byte collection passed the loader and the
same call-site check (SHA-256
`c8b54464b3b697a3d8f09841d70236d6112e67b5eecd7b3b4893ffb05fdb78c7`).
On 2027-01-02 the tablet booted this collection with `out9`. UniXNU
reported 100 MHz, interrupt-driven ADMA2 and zero commands missing a
completion bit. After unattended desktop login, an orderly Darwin restart
returned to 7.3.11 recovery. The initial probe found the card at SDR50,
100 MHz, four lines, 1.80 V signalling and 2.9–3.0 V VDD. The complete
v83 image read matched the reference, with zero command/data CRC errors
and timeouts. The same checks also passed on one additional v83 restart
and one additional recovery restart. This brings the cumulative count
to four recovery, three v83 and one `owner-01` transitions into recovery.
The hook discards the shutdown return code. Its exact branch, rail vote
results and physical voltage transitions still require instrumentation.

On the next run with the signed Wi-Fi root, `owner-01` reported one
command without its completion bit during startup. This counter increments
when the command line has become free after at least 2 ms and a fresh
status read has no error bits. UniXNU entered the desktop at 100 MHz with
interrupt-driven ADMA2. A second orderly restart of this kernel passed
the same SDR50 and full-file checks, bringing the total to nine.

One further recovery restart raised the total to ten (five recovery,
three v83 and two `owner-01` boots returning to recovery). All ten
matched the 38,699,008-byte reference and reported zero command and
data CRC errors and timeouts. The next `owner-smc-01` macOS boot
reported zero missing command completions.

By 2027-01-03 (UTC+8), two more recovery restarts and one orderly
restart each from `owner-smc-01` and `owner-smc-03` brought the total
to 14. All four additional probes reported SDR50 at 100 MHz, 4-bit,
1.80 V signalling, 2.9–3.0 V VDD and caps `0x4047020f`. The same
full-file checksum matched and all four CRC and timeout counters
were zero on each pass. The `owner-smc-03` macOS boot logged one
command without a completion bit. The recovery readings describe
the controller after reinitialization. The shutdown waveform is open.

Two more recovery restarts and three orderly `owner-smc-04` restarts
raised the total to 19. All five first probes and full reference reads
passed with the same settings and zero CRC errors or timeouts. The
three `owner-smc-04` startups counted 1, 1 and 0 commands without the
completion bit. The following `owner-smc-05` startup counted 1.

One orderly `owner-smc-05` return, one more recovery restart and two
`owner-smc-06` returns raised the total to 23. The refresh entry reset
unexpectedly. Its return counts toward first probes only. The control
entry completed an orderly Darwin restart. Both macOS starts reported
zero commands missing their completion bit. All four recovery probes
matched the full v83 digest at the same SDR50 settings with all four
error counters at zero.

### Reading the final SDCC2 result

In builds with the shutdown diagnostics, look for `RouteA SDCC2: shutdown`
between `MACH Reboot` and USB detach. The driver uses the first-light
console, whose poll and lock waits are bounded. A missing line leaves
the outcome unknown. The panic path skips the transport.

| Message | Observed operation |
|---|---|
| `shutdown busy, keeping power` | A request was still active at the end of the drain wait. |
| `shutdown incomplete` | The controller or rail-release step failed. Check for a missing RPMh mapping and individual `ldoc9` or `ldoc6` release errors. |
| `shutdown isolated, ldoc9 and ldoc6 votes released` | The driver gated the SD clock, issued isolation writes and received completion for both RPMh requests. Other power clients and the voltage at the pins require separate observation. |

The host test exercises each release failure, both together, missing
mapping, a late request, timeout and a repeated shutdown. The images
through `owner-smc-06` predate these diagnostics.

On 2027-01-03 (UTC+8) the [owner-smc-07 tablet](ROUTE_A_FULL_ROOT_HANDOFF.md#owner-smc-07)
reported one missing command completion during startup. Its last SD
sample showed 4,751,369 KiB read and error 0. The polled console captured
the following sequence on a normal Darwin restart.

```text
MACH Reboot
[1014.661] RouteA SDCC2: shutdown isolated, ldoc9 and ldoc6 votes released
```

The Linux 7.3.11 menu returned 17 seconds after detach. At Linux time
1.947809 s it found the card on the first probe. The preceding recovery
restart and this return raised the total to 25 initial probes. Both
negotiated SDR50 at 100 MHz, four lines, 1.80 V signalling and 2.9–3.0 V
VDD, matched the full v83 digest and returned four zero error counters.
The first observed successful release confirms the two RPMh completions.
Pin voltage through the transition and a separate cold power-off test
remain open.

Three more recovery restarts and one orderly return each from
`owner-smc-08` and `owner-smc-09` raised the total to 30 successful
first probes. All five negotiated SDR50 at 100 MHz, 4-bit, 1.80 V
signalling and 2.9–3.0 V VDD with caps `0x4047020f`. The complete
38,699,008-byte reference matched each time. Both CRC counters and
both timeout counters stayed at zero.

| Outgoing Darwin build | Both RPMh releases acknowledged at Darwin uptime (s) | First card detection at Linux uptime (s) |
|---|---:|---:|
| `owner-smc-07` | 1014.661 | 1.947809 |
| `owner-smc-08` | 1043.011 | 2.033980 |
| `owner-smc-09` one-shot | 249.238 | 2.063515 |
| `owner-smc-09` saved entry | 2128.325 | 2.049634 |

The next recovery restart after changing the saved menu entry found
the card at 2.071370 s. UniXNU counted one missing command completion
on startup of `owner-smc-08`, one on the first `owner-smc-09` start
and two on its saved-entry start. These counts are independent of
Linux's error counters. Only the four rows above have direct evidence
of both releases. The unexpected `owner-smc-06` reset contributes one
first probe only.

The saved-entry return was probe 31. Linux reported SDR50 at 100 MHz
on four lines, 1.80 V signalling and 2.9–3.0 V VDD. The full reference
read matched and all four counters were zero. On the following recovery
restart the card appeared at 1.996113 s and the debug console started
before mount at 2.817590 s. The host missed the countdown. This brings
the total to 32 successful first probes and 31 complete read and counter
checks. The last probe supplied no new shutdown or pin-voltage data.
