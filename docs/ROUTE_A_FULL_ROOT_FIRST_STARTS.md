# The first starts of the full macOS root on the tablet: pitfalls

State: 2027-01-01, macOS 27.3 (26C5035r), new 256 GB card without Linux. How the root is made:
[ROUTE_A_TB371FC_HW_LOADER.md](ROUTE_A_TB371FC_HW_LOADER.md). What it lacks: [ROUTE_A_FULL_ROOT_LOSSES.md](ROUTE_A_FULL_ROOT_LOSSES.md).

## How far it gets

Root and Data mount, `launchd` ends its boot tasks ("Early boot complete"), the services start, `en0` is up, the touch screen and the card answer, and
there is a root shell on the USB console. **The login window does not come: `loginwindow` crashes and is started again.** `watchdogd` and `apsd` do
the same, and `init_featureflags` crashes once. Their causes are open. No Setup Assistant yet.

## The pitfalls, in the order met

| What was seen | Cause | What to do |
|---|---|---|
| panic `IOFindBSDRoot: selected block root initialization failed, errno 22` | The card was partitioned with `sfdisk`, which writes 2048 as the first usable sector of the GPT. The kernel's reader took only 34. The partitions themselves were right | `first-lba: 34` in the `sfdisk` script. `sdcc2_gpt.c` takes 34 to 2048 now |
| the same panic with errno 60, log `start failed at CMD0: 60`, four tries | The SD controller did not start; no command was sent. Seen in two starts that came directly from the boot menu, which had used the card. Other starts from the menu worked. **Cause not proven** | Start again, or switch off and on. `sdcc2.c` resets the whole controller first now, as Linux does; not tried on the tablet yet |
| panic `init_featureflags[21] exited`, SIGABRT | `launchd` marks some programs so that their crash stops the system. Why it aborts is open | boot-arg `panic_on_crash_disabled=1`. It hides nothing: the crash is still in the log |
| the tablet restarts about 50 s after the kernel's start, without a panic | **Our mistake:** the image had no `first-light-run=`. Without it nothing feeds the watchdog | `first-light-run=3600` for a test, `first-light-run=forever` for a system that is used (new, not tried on the tablet yet). A kernel that stands still is reset in all cases |
| the console is silent and takes no input, as if the system had stopped | The USB console had stalled. The system went on running | Switch the host's USB port off and on: `echo 1` and then `echo 0` to `…/9-2-port2/disable` under `/sys/bus/usb/devices`. Do this **before** calling it a hang |
| the boot menu does not start an image named in `bootmenu.once` | Not looked into. The name of an entry (`macos`) works | Change `bootimg` in `entries/macos.conf` and write `macos` to `bootmenu.once` |

## What to do differently

1. **Read a new card with the kernel's own code before handing it over.** `sdcc2_gpt.c` compiles on a PC. Run on the card's two tables it showed the
   first fault in a minute. `sfdisk --verify` and the hashes had all passed.
2. **Compare the boot-args of a new image with those of the last image that worked.** The missing watchdog argument cost two starts, and looked like
   a fault of the SD card.
3. **Change the kernel without taking the card out.** In the menu's diagnostic shell, send the 38 MB image over the USB console (2 s), compare its
   SHA-256 there, point the entry to it and restart.
