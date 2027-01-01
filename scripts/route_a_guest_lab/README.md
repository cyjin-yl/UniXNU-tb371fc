# Guest lab: the loop for macOS user space in QEMU

The scripts with which loginwindow and SecurityAgent were brought up on 2026-12-25. They are the working copy of one
machine, not a product: short, with fixed names. They hold no Apple file and nothing derived from one.
Published so that somebody else can take over ([handoff](https://github.com/cyjin-yl/tb371fc-index/issues/1)).

Set two variables first: `LAB` is a working directory with `unixnu/` (this repository), `qemu/`, `qbuild/`, `ext/`
(extractor and extracted files) and `work/` (copy these scripts there); `HWWORK` holds the kernel and toolchain builds of
[ROUTE_A_TB371FC_HW_LOADER.md](../../docs/ROUTE_A_TB371FC_HW_LOADER.md). The Apple inputs you extract yourself, and they
stay private. Needed: 16 GB of memory, 25 GB of disk, Docker, `envsubst`, `zstd`.

## The loop (about 8 minutes)

1. `bundle.sh` builds the Metal bundle and the check programs.
2. `l1.env` lists launchd jobs, trees, files and links of the root. `b16.sh` builds the root (`r11.sh`, `rootc.sh`,
   `mlr.py`), packs it (`repack.sh`, `packq.py`), boots it (`gpuk.sh`, `lbk.sh`, `live.py`) and saves the guest at the
   shell prompt (`cycle3.sh`). It ends with `CYCLE-OK`.
3. `go.sh` resumes that guest in about 10 s and types one command (`mc.sh`, `snap.py`). While it runs, write text to
   `/dev/shm/snaprun/type` to type it; the serial log is `/dev/shm/snaprun/serial.log`. `shot.py` takes the panel.

`cycle3.sh` defaults to the board maximum of 8192 MiB. At `LOADAT=0x1c0000000` the packed image has
3072 MiB available. `RAMSZ` controls the kernel window separately. An oversized image or an early boot exit
leaves `root.raw` available for a retry. Run `bash cycle3.sh` again with the same `COLL` and `XARGS` after
correcting the configuration. For a standalone boot, `sh gpuk.sh r16` now runs in the foreground.

For a new dyld cache (about 10 minutes), follow the [external Sosetta build](../../DEVELOPMENT.md#sosetta)
from `$LAB/unixnu` using the [pinned revision](../../upstream/sources.lock.json). Export an absolute
`SOSETTA_BIN` in the shell that runs the lab. The scripts change directories and read `SOSETTA_BIN`
directly, falling back to `$LAB/work/st/release/sosetta`. Setting `SOSETTA_ROOT` alone does not select the CLI.

For both `root.sh` and `rootc.sh`, select the same CLI before building the root. Only when `SOSETTA_BIN`
is unset or empty and the lab default is absent do these two scripts try the older
`$HWWORK/sosetta-target/release/sosetta` location. Copy both wrappers and `mlr.py` together.
`rootc.sh` reuses programs from `$LAB/work/lowered/v2` for identical input bytes, translator, kernel
and lowering scripts. Keep this directory private and local to the lab. Its checksums detect incomplete
or damaged records. Older entries are ignored. Keep tool inputs fixed during a build. A translator change
also needs a fresh dyld cache and guest snapshot.

Extract `dyld_shared_cache_arm64e` to `/dev/shm/dsc/o`,
then run `dsc/cut.sh` (`sosetta cache-cut` with `images.txt` and `progs2.txt`, `sosetta cache-translate` via `tr.sh`,
`sosetta cache-seal` via `seal.sh`, and symbols via `syms.py`).

The full `cut.sh` pipeline uses up to four available workers for translation and sealing.
Set `SOSETTA_THREADS=1` for a serial comparison or a memory-limited builder. A positive decimal override
selects a different worker count. The scripts inherit the caller's CPU affinity. Running `tr.sh` or `seal.sh`
separately still defaults to one worker.

**`cache-cut` writes zeros over everything it leaves out**, in the extracted files. Extract again before a second plan;
otherwise the translation stops with "unsupported __unwind_info version". The translation keeps a copy of its input, about
4 GB, beside the lab. "… is not in the image" from the root build means either that a library was cut, or that it is a file
of its own in the second disk image (`--dmg sys`), as PlugInKitDaemon is.

A framework's code comes with the cache, its other files do not, and a program rarely says so. `log show` on the running
system found these: `containermanagerd` answers `INVALID_CONFIG_FILE` without the settings of ContainerManagerCommon, and
then every sandboxed program stops in `_libsecinit_appsandbox`; without `/System/Library/FeatureFlags` launchd takes every
feature as off and leaves MenuBarAgent out; `biomed` needs its home directory. `res.txt` lists the settings and texts of
all frameworks in the cut cache; `resources.py` makes it and says which frameworks it left out for their size.

`lost_services.py LOG --library EXTRACTED/System/Library` lists the services that programs asked launchd for in vain, most wanted
first, with the plist and the program that offers each; its help has the `log show` command.

Without a shell in the guest, `guest_memory.py REGEX` searches its RAM while it runs. Answers between processes and log lines stay
there for a while. It found why sandboxed programs stopped although `containermanagerd` was well: `secinitd` answered
`Incoming message euid:501 does not match secinitd uid:0`, because the root had only the daemon of the two secinitd jobs.

## Optional Finder and Dock inputs

Leave `ROUTE_A_DESKTOP` unset for the existing login-screen configuration. To add both application bundles,
put their complete, same-build directories in the private `26C5035r` overlay under `System/Library/CoreServices`.
Keep the installed `SystemVersion.plist` there. Copy `desktop.py` along with the current lab scripts.
Export `ROUTE_A_DESKTOP=1` **before both** the dyld cache rebuild and the new root build.

The selector finds `com.apple.finder` and `com.apple.dock` by bundle identifier and checks each declared
`CFBundleExecutable`. It supplies their Mach-O inputs, including nested helpers, to `cache-cut` once.
The root build requires those program paths in `dsc/plan.json` and matching image lists in `dsc/seal.json`.
Rebuild both stages whenever overlay contents change. The lists alone cannot detect replacement at the same path.
Both bundles enter the existing `--tree` conversion and readback path. No launchd jobs or login settings change.

Budget additional space for the root and cache. Check the build report and packed-image limit before booting.
Including these files does not demonstrate a working desktop or an active user session.

## Finding out why a program stops, in this order

1. **`log show` inside the guest.** It names most causes at once.
2. **`crashw.py PORT SECONDS`**: waits at the kernel's exception entry and prints user faults with symbols and a backtrace.
   An `abort` below a function `get…Class_block_invoke` means a soft link: the library is not in the cut cache.
3. **`sosetta cache-soft-links`**: paths of libraries that stand as text in the images of the login programs but are not in the cache (pure-Rust subcommand in `cyjin-yl/sosetta`, replacing the retired Python script).
   `libswiftPrespecialized.dylib` names over a thousand; ignore it.
4. `ps.py`, `psb.py` list the processes and their stacks. `cdis.py` and `sel.py` disassemble a function of the cache with
   names and Objective-C selectors; the output stays private.

User breakpoints (`bp.py`) slow the guest so much that a small check program is the better way.

Memory: a guest takes about 10 GB, and `/dev/shm` counts towards the same limit. `cycle3.sh` therefore deletes the
packed image as soon as the guest is at its prompt. Stop an older guest first and wait until it is really gone, else
the new QEMU is killed while it loads the image; the sign is an empty `serial.log` and `Killed process` in `dmesg`.
