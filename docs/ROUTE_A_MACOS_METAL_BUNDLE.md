# The A650 as a Metal device of macOS 27 (QEMU, in progress)

WindowServer needs a Metal device and stops without one
([services section](ROUTE_A_TB371FC_HW_LOADER.md)). This page puts the project's own driver there: the kernel driver
in `drivers/Adreno650`, and NativeMetal as the Metal bundle. Nothing of Apple's check is changed, and nothing says
"a Metal device is present" without a device that executes work.

## Parts

| Part | Source | What it does |
| --- | --- | --- |
| Kernel service | `package/Tb371fcGpu/RouteAAccelerator.cpp` | An `IOAccelerator` service. macOS has `IOAccelerator` in a kext that this collection lacks, so the abstract class is defined here. It names the bundle (`MetalPluginName`) and opens the driver's user client |
| User client | `drivers/Adreno650` | Unchanged in its work. WindowServer gets the rights that backboardd has on iOS (one render server) |
| Metal bundle | `scripts/route_a_native_metal` | Builds NativeMetal (read only here; our changes are a patch) for macOS on Linux |
| Root | `make_launchd_root.py --own-tree DIR` | Adds our own files: plain arm64 code gets an ad hoc signature, an entry in the trust cache and the restricted flag |

**Why the bundle is trusted.** Metal accepts a bundle in `/System/Library/Extensions` if the Sandbox refuses to
write there. Apple's `rootless.conf` protects that path, and the root gives our files the same flag as Apple's. So
no check is patched.

**Why the code is plain arm64.** The Cortex-A77 cores of the SM8250 have no pointer authentication, and the
converted Apple libraries pass plain pointers. dyld asks for `arm64` in these processes and refuses an arm64e label.

## Checking submission and fence retirement separately

[Host results and input identities](evidence/route-a-native-metal-fence-20261227.json) cover the acceptance rules and
NativeAdreno ring code with synthetic timestamp writes. The new guest program has not been built or run in this record.

```sh
python3 -B -m unittest discover -s tests -p 'test_route_a_native_*fence.py' -v
```

For the guest, use [NativeMetal 232a723](https://github.com/cyjin-yl/NativeMetal/tree/232a723ca2d573414436b9fa3dc5526e5d5bd999)
with the A650 patch and rebuild the bundle and root as in the [guest lab](../scripts/route_a_guest_lab/README.md).
In a fresh QEMU guest run `/usr/local/bin/metal_fence_check` with a free second accelerator connection and no other
work on the process's Metal device. Require exit 0 and all three rows. A timeout, exception, missing telemetry or
missing final PASS leaves the run unqualified. Keep the SDK, guest image and serial log private.

The first two rows must each show a GPU command without deferred segments, one submission, one retirement, an
increasing nonzero 32-bit fence and one scheduled callback followed by one successful completion. In that callback
an independent user client polls NativeAdreno WaitFence with timeout zero. On this driver's shared ring, even a
previously retired job goes through `observeFence` and reads the CP timestamp at +4 again. The ABI returns a
comparison result. The raw timestamp stays in the kernel. After the handlers drain, the probe checks both entire 64 KiB buffers
against the seed, including the untouched guards.

The third row exercises the pinned driver's unaligned copy path. It must have the deferred CPU blit segment and
no GPU copy. An empty tail batch can submit a NOP and obtain a fence. A matching payload and that fence still
count only as software. The probe reads the pinned command buffer's encoding fields before commit clears them.
Recheck those fields when changing NativeMetal. Neither the host test nor a QEMU pass establishes physical IRQ,
DMA visibility or tablet execution.

## Precompile QuartzCore shaders for the A650

Use a fresh, private cache directory and the same patched NativeMetal 232a723 and Mesa builds as
the bundle. Use the guest's exact QuartzCore `default.metallib` AIR slice. To include specialized
variants, collect a matching `NM_AIR_HARVEST_FC_LOG` JSONL file from the guest and pass it as
`FC_LOG`. Omit the two `--fc-manifest` arguments for a generic-only run.

```sh
NATIVE_METAL_SINGLE_SAMPLE=0 NATIVE_METAL_TIER2_ARGBUF=1 \
  nm_air_precompile "$QUARTZCORE_METALLIB" --chip a650 --fs-desc-set-1 \
    --fc-manifest "$FC_LOG" --cache-dir "$PRIVATE_CACHE"
MESA="$MESA_SRC" AIR_CACHE_DIR="$PRIVATE_CACHE" \
  sh scripts/route_a_native_metal/build_metal_bundle.sh "$NM" "$SDK" "$CLANG" "$OUT"
```

Check the compiler's per-function results before packaging. The build checks A650 headers and payload
checksums, then runs NativeMetal's packer on the `.nmir3` tree. Rebuild the guest root from `$OUT/tree`.
The driver still checks each requested key, compiler revision and shader payload. Confirm `nmv2-air-cache`
pack hits in the guest. Cold misses still compile through Mesa. Keep the inputs, cache, pack and root private.

Unset `AIR_CACHE_DIR` to remove a previously generated pack on rebuild. The ownership receipt
`$OUT/air-cache.sha256` stays outside the guest. A missing receipt or a manually changed pack stops the
build and preserves the pack. Move it aside or use a fresh output directory. Run the host packaging
tests with `NATIVEMETAL_ROOT="$NM" python3 -B tests/test_route_a_native_metal_air_cache.py`.

## Limits found

- The driver takes its GPU memory pool as one contiguous block. With the default pool this kernel panics with
  "preemption disable timeout exceeded" (9.4 ms, limit 6.25 ms) at 96 MiB. `tb371fc-gpu-pool=16` boots.
- The A650 has no concurrent binning, no A7xx packets and other register numbers than the A740 that NativeMetal
  was written for. The patch makes the A650 always render without tiles (sysmem).
- The A650 path refuses, rather than fakes: tiled rendering, LRZ, occlusion queries and timestamps, clearing of a
  multisampled target.

## State on 2026-12-24

**Metal copies, clears, computes and draws a triangle in QEMU; WindowServer's first frame reaches the boot framebuffer.** What ran in QEMU, in order:

1. The bundle loads in WindowServer and opens the driver's user client. It closed it again, because `GetStatus`
   returned `e00002c7`: no status object was attached on this board. `drivers/Adreno650/NativeAdrenoPublish.cpp`
   now has one, and it counts real faults of the GPU SMMU and jobs that were given up.
2. With that kernel `metal_check` passes service, open, selector, query, device info, queue and status. Metal then
   goes on to `IOSurfaceClientCopyGPUPolicies` and waits for the `IOSurfaceRoot` service for ever, because the
   kernel collection did not hold Apple's IOSurface kext.
3. The collection needs `--root com.apple.iokit.IOSurface --root com.apple.iokit.IOMobileGraphicsFamily
   --root com.apple.iokit.IOHIDFamily`. With it, Metal in the guest reports the device
   **"Qualcomm Adreno 650 (NativeMetal V2)"**, a 64 KiB buffer copy on the GPU model arrives byte for byte, and
   the three kernels of `a650_compute.metallib` compile to pipelines. This is QEMU, not the tablet.
4. The first render pass (a plain clear) was refused by our own emitter with status -1: it put `SP_WINDOW_OFFSET`
   (0xb4d1) into `CP_CONTEXT_REG_BUNCH`, but on A6xx that register is outside the context bank. The patch writes such
   registers with a type 4 packet. It also leaves out `GRAS_LRZ_CNTL2`, which the A650 does not have.
5. The clear then reached the model, which had two faults of its own (fixed in qemu-tb371fc): the A650 firmware's
   `CP_CONTEXT_REG_BUNCH` takes its words from the *first* source of `(rep)(xmov3)or $usraddr, $data, $02`, and 16
   registers of a sysmem pass were unknown. **Now the clear arrives in memory with its color.**
6. **All of `metal_check` passes** with qemu-tb371fc pull request 264: the kernels `a650_half_fma`, `a650_subgroup`
   and `a650_compute` with 0 wrong words each (64 threads wide), and a triangle with interpolated colors into BGRA8
   (`a650_draw.ll`: 0 wrong pixels, 1024 covered, the rest keeps the clear color). The model was missing buffer loads,
   16-bit buffer elements, constants of compute shaders, `shfl.xor` and the queue of draw-state groups. The driver had
   one fault: it set `READ_IMM_SHARED_CONSTS` (bit 9 of `SP_CS_CONST_CONFIG`), which exists from A7xx on.

7. **WindowServer accepts the device and logs "Metal compositor activated".** It then died of an undefined instruction,
   `paciza x16` in `libCGInterfaces.dylib`: vImage opens that library at run time, so it was not in the set of
   libraries that the shared cache is converted for. A library that is opened with `dlopen` must be named with `--image`
   for `sosetta cache-cut`. Strings that are paths of cache images in the converted libraries show the candidates.
8. CoreAnimation needs QuartzCore's own `default.metallib` in the root. It holds one slice for each GPU family; the
   slice with the plain AIR (CPU subtype 0x1000017) is enough, 2.8 MB instead of 188 MB.
9. **WindowServer composes.** A 2D fill of a 1920 pixel wide UBWC target, textured draws, the tone curve and dither
   shaders all run on the model without a fault (qemu-tb371fc pull request 265). QuartzCore's shaders brought one real
   fault of the driver to light: a 32-bit `isam` through a 16-bit descriptor reads 32 bits only with `isam.v`, which
   the A650 does not have. Mesa gives such a buffer a second descriptor with `FMT6_32_UINT` (`lower_ssbo_descriptor_instr`),
   and the patch now does the same (slots 200 to 230).

**The A650 model.** NativeMetal's emitter test writes about 110 registers that the model refused, and `CP_BLIT` was not
modelled. qemu-tb371fc has both since its pull request 263 (merge 1298893044), behind
`qcom-adreno-a650.extended-3d-g6=on` (needs g1 to g5 too):

- the driver state: it is stored, and a draw stops with the register's name if a value selects something that the
  model lacks;
- the 2D engine: solid fills and unscaled copies, linear or TILE6_3, no UBWC. The unchanged SQE microcode runs
  `CP_BLIT` as `CP_2D_EVENT_START`, event 0x2a and event 0x2b (each to HLSQ and PC), `CP_2D_EVENT_END`, with an
  alternating state id. `tb371fc/tests/test_adreno_a650_2d_blit.py` passes with it.

**Finding the next gap in seconds.** A start of macOS in QEMU takes about four minutes. Two things avoid it:

- An emitter error does not need a guest: compile `cpp/pm4-a740` on the host with `-DNM_PM4_A6XX`, build the same batch as
  the pass in question and let every `return NM_EMIT_ERR_...` print its line.
- QEMU can save the guest at its shell prompt and resume it in 6 s (`migrate "exec:zstd ..."`, then `-incoming defer`).
  The A650 model refuses this once the GPU has started, because its microcode processor has no saved state yet. A
  local debug patch that writes the structure as it is was enough; it is not fit for the model's repository.

**The display service.** `package/Tb371fcDisplay/MobileFramebuffer.cpp`, on with the boot-arg `tb371fc-display=1` or
`=0xWWWWHHHH` (a smaller mode in the top left corner; QEMU draws every pixel in software). It is a subclass of the
unchanged `IOMobileFramebufferLegacy` of the user's kernelcache, which keeps the swap queue, the power states and the
user client. Ours takes a swap at a 60 Hz timer and copies its layers to the boot framebuffer: BGRA or half float RGBA,
no scaling. What it took:

- `scripts/route_a_native_display.py` makes the class declaration from the kernelcache's symbols and vtable and compares
  the compiled vtable with the original, slot by slot. The generated files hold Apple's names and stay private.
- **WindowServer counts displays in the device tree.** It wants as many IOMobileFramebuffer services as `/arm-io` has
  children with `device_type` `display-subsystem`. With none it makes a virtual display and is content: no error, no
  frame. `route_a_tb371fc_boot.py` adds the node when the boot-arg is there.
- The family reads the pixel density from an `AppleARMIODevice` provider without a check, so the driver answers it itself.
- CoreAnimation first compiles a generic fragment shader with nearly all features: 380 KB of code, because one `noinline`
  function is called 12 times and ir3 has no calls. That takes 7 s and 230 MB on a PC and did not finish in the guest. The bundle can hold a pack of compiled shaders
  (`Contents/Resources/air-cache.nmpack`), made on the host with NativeMetal's `nm_air_precompile` and
  `pack_air_cache.py` from the user's own `default.metallib`. It is derived from Apple's shaders: never publish it.
  A new build of the bundle can change the keys, and then no entry of an old pack fits: the driver's log line
  `nmv2-air-cache` shows `pack=0 cold=1`, and WindowServer spends about 15 minutes in the guest before its first frame.
  The guest's own work can be kept: send each `*.nmir3` file under `/private/var` to the host
  (`cat FILE > /dev/tcp/10.0.2.2/PORT`), put them in one directory and run `pack_air_cache.py` on it. The login screen
  makes 14 of them, 460 KB.
- The same shader used all 512 constants that both stages share, and QuartzCore aborts when a pipeline cannot be linked
  (the reason is in the abort payload). A shader over 384 vectors is compiled again with fewer, as Turnip does.

**2026-12-24: the first frame of WindowServer is on the screen of the QEMU model**: black, with the pointer of macOS (one
full-screen half float layer; needs the half float render targets of qemu-tb371fc after pull request 265). This is QEMU, not the tablet.

**2026-12-25: the first window of an application is on that screen.** `window_check` opens a borderless window through
CoreGraphics' window server interface and draws colour bars and a grey ramp; WindowServer composes it with Metal, and the
colours and positions are right. The compositor's shaders needed much more of the 3D model (qemu-tb371fc pull request
266): prefetched textures, all shader instructions that a scan of the compiled shaders found missing, derivatives, R8
targets, scissored copies. A scan of the shader words, one instruction at a time, finds such gaps far faster than one
boot for each.

Later that day all frames of that test ran, 8 swaps without a GPU fault, until the picture stood still. From the third
frame on, the compositor uses its general fragment shader (48,577 instructions, compiled in the image). It needed storage
buffers in the vertex stage, registers r48 to r55 for values that are equal in a wave, and lookups in 3D textures.

**2026-12-25, later: loginwindow runs.** launchd starts logind and loginwindow of the image from a larger RAM root, and
loginwindow opens its windows through WindowServer (black background, 8 swaps, no GPU fault). There is no login screen
yet: a Mac without `/var/db/.AppleSetupDone` starts Setup Assistant instead, which this root does not have. This is QEMU,
not the tablet.

What that took:

- **A larger RAM root, not a disk.** The 2 GiB were only the default of `pack.py`. With `--ram-size 0x100000000` XNU gets
  4 GiB from 0xc0000000, and a root of 2.1 GB with a shared cache of 1.77 GB fits. In QEMU the file is loaded at
  0x1c0000000 with 7936 MiB of RAM. That lies over memory that the tablet reserves, so `pack.py` and `qemu_check.py`
  refuse it; the experiment lifts the check for QEMU only. The tablet needs a disk-backed root (UFS) or a smaller cache.
- `pack.py` no longer holds several copies of the image, so a 2.1 GB root packs in under 6 GB of memory.
- `/usr/lib/libobjc-trampolines.dylib` and `libffi-trampolines.dylib` are not part of the dyld cache. Without the first,
  the first `imp_implementationWithBlock` aborts the program (libobjc: `_objc_fatal`).
- OpenDirectory: opendirectoryd ends the system with a userspace panic if a file in `Configurations` names a module that
  is not there. Ship a configuration only with its module (here without Active Directory, NetLogon and PlatformSSO).

- XPC services of a framework: libxpc looks for them through the link `X.framework/XPCServices`. An extracted tree has no
  symbolic links, so `make_launchd_root.py` makes it now. Without it `com.apple.authd` is not found, AuthorizationCreate
  fails with -60008, and loginwindow ends and starts again for ever.
- A password set with `dscl -passwd` crashes opendirectoryd: its PlistFile module creates a SecureToken credential, which
  needs the key store of a Secure Enclave, and then locks a context that is NULL. A user record in the data template
  (`System/Library/Templates/Data/private/var/db/dslocal/nodes/Default/users/`) avoids that for making the account.

- Libraries that are loaded at the first call: newer images have `LC_LAZY_LOAD_DYLIB_INFO` (0x3a), and in the shared
  cache such a call goes straight into the other library. `sosetta cache-cut` follows it. Before, authd crashed in
  `xpc_connection_set_peer_code_signing_requirement`, because XPCSupport had been cut away. In this root 11 libraries
  were missing that way. `--without-lazy` leaves out the two large ones (MediaAnalysis, Translation); a call into them
  crashes. A jump to an address of zeros inside the cache is the sign of this fault.

- authd ended in `_xpc_api_misuse` because libxpc could not read the requirement `identifier "com.apple.SecurityAgent"
  and anchor apple` (`xpc_support_check_token`, status -50, result 22). The parser of such texts is a plug-in,
  `Security.framework/Versions/A/PlugIns/csparser.bundle`, and it is found through the link `PlugIns` of the framework
  (`cached_links` makes it). With it the check passes and **SecurityAgent starts and loads its window**. That a converted
  program with an ad hoc signature meets `anchor apple` is probably due to the trust cache of the root (not checked).
- SecurityAgent then stopped in `NSImageSymbolRepProvider` with "a symbol that wasn't found in the asset catalog". The
  symbols are in `SFSymbols.framework/Versions/A/Resources` (`CoreGlyphs.bundle` 120 MB, `CoreGlyphsPrivate.bundle`
  26 MB), but AppKit opens them as `/System/Library/CoreServices/CoreGlyphs.bundle` and `CoreGlyphsPrivate.bundle`.
  These are links, which the extractor does not give, and `--link` of `make_launchd_root.py` makes them. Without them
  AppKit has no system catalog, takes the missing catalog of any program for it and ends that program.
  `symbol_check` asks CoreUI and AppKit for symbols step by step and tells the two cases apart.
- With the links the symbols are drawn, and SecurityAgent gets as far as its panel. The panel draws the caution icon
  through IconServices, and AppKit ends the program in `_NSISIconImageRepGetCGImage` when that gives no picture
  (`symbol_check` shows the same for `NSCaution`). `iconservicesagent` and `iconservicesd` run and are not
  enough: the icons are in `CoreServices/CoreTypes.bundle` (`Assets.car` 21 MB and the small icons; the folder icons are
  left out). With it `NSCaution` gives a picture of 32x32.
- SecurityAgent then builds the windows of the login screen and shows them (`LUI2MultiWindowController`). It aborts in
  `LUI2StatusViewController viewWillAppear`, in `getMBLockScreenMenuBarConfigurationClass`: LoginUIKit opens
  `MenuBarClientCore` by its path at run time, and the cut cache does not have it. **Such soft links are in no load
  command**, so `sosetta cache-cut` cannot see them; they must be named with `--image`.
  `sosetta cache-soft-links` lists the candidates. With a cut that names
  `MenuBarClientCore` and ten more of them (`dsc/images.txt`) this abort is gone.
- The next stop (2026-12-25) is the picture of a user: `LUI2UserCollectionViewItem loadView` makes an `AVTView` of
  AvatarKit, and SecurityAgent ends with an Objective-C exception below it. The resources of AvatarKit, AvatarKitContent
  and SceneKit were missing in the root; they are in `l1.env` now. **That was the cause**: SecurityAgent no longer ends.
- After that everything waited for the desktop picture: `LUI2DesktopImageForGUID` asks StorageKit, which needs
  `storagekitd` (and Restore.framework in the cut). The daemon then waited for itself, and authd and loginwindow for the
  daemon. `-[DMManager initWithSK_DM_Delegate:]` takes the languages of the bundle `com.apple.DiskManagement`; the bundle
  was not in the root, so it gave up, and its clean-up opened a connection to the daemon that was just starting. With
  the `Resources` of DiskManagement, StorageKit and DiskArbitration it starts. **In general: a framework that is only in
  the shared cache has no bundle. `NSBundle` finds it by the `Info.plist` on disk, so ship `Resources` for each
  framework that looks itself up.**
- Then the login window draws text: glyphs are 8-bit alpha textures, which the A650 model refused (qemu-tb371fc #269).
- The windows drawn after that needed two things of the A650 model in QEMU: tiled RGBA16F with UBWC flags as source and
  target (qemu-tb371fc #267), and a higher instruction limit for one draw (#268).
- `dscl -authonly` crashes opendirectoryd in the same way as `dscl -passwd`, also with a `ShadowHashData` record. So a
  password login does not work yet either.

**How to find out what a program is waiting for:** `log show` works in this root. For example
`log show --info --debug --style compact --predicate 'process == "loginwindow"'`, without the subsystems
`com.apple.xpc` and `com.apple.launchservices`. It named the Setup Assistant at once; backtraces of blocked threads did not.

The scripts of the whole loop, from the root to the backtrace of a fault, are in
[`scripts/route_a_guest_lab`](../scripts/route_a_guest_lab/README.md).

**Next steps**

1. The login screen: see what is drawn after the first text, then password checks without a Secure Enclave.
2. Later gaps of the 3D model name themselves in the QEMU log (`extended-3d-g6=on`, `-d guest_errors`). Likely:
   10-bit targets, mipmaps with derivatives.
3. On the tablet: a real page flip of the display pipe in place of the CPU copy, and the root on UFS.

## A protocol without methods

2026-12-30, found on the tablet with `log show` over the USB console. The login screen stayed black because `storagekitd` ended with

    -[__NSXPCInterfaceProxy_SKHelperClientProtocol disksAppeared:]: unrecognized selector

and SecurityAgent waits without a limit for its answer about the desktop picture. (It also waits when the daemon is not registered.)

The method is in the daemon's own protocol. libobjc does not use that one: the shared cache has one canonical definition of each protocol, and its method lists stand in whichever image the cache builder saw first. Our cut had dropped that image, so the lists were zeros. Of 29,004 canonical protocols 257 were defined by an image that we keep and pointed into one that we do not, among them `MTLRenderCommandEncoder` and the other encoders.

`scripts/route_a_guest_lab/dsc/protocols.py CACHE REPORT` points them at the kept definition and renews the page hashes. Run it after each `cache-seal`. 20 have no kept definition with the same fields; it lists them in the report. A protocol that no kept image defines needs nothing: libobjc then uses the program's own.

Checked on the tablet, 2026-12-30: with the repaired cache `storagekitd` stays up and the login screen is there 2 minutes and 15 seconds after the start. It took 13 minutes before.

## What kept the machine busy after the start

Found in QEMU on 2026-12-31:

- **The index of the account records.** For minutes after the start `opendirectoryd` kept all CPUs busy, and even `id` waited. Samples of its threads showed that each question about a user opened, mapped and parsed every record. Its index `sqlindex` belongs beside the records, and those are on the read-only root. `make_launchd_root.py` makes a link there to `/private/var/db/caches/opendirectory/sqlindex`; SQLite follows it and creates the file. The place matters: the daemon's sandbox refuses a file in `/private/var/db` and in `/private/var/db/dslocal` with EPERM, and lets it write in its caches. Two other ways did not work. With `Default`, or its `users`, as a link in a real `nodes`, `opendirectoryd` says `Failed loading node configuration for /Local, directory named "Default" wasn't found or didn't contain users/groups` and panics the kernel. With real directories and a link for each record it starts and makes its index, but ends with SIGSEGV when somebody logs in, as the directory is not on APFS (see below).
- **The extension points.** `lsd` opened every framework to look for extension points when it made its database. Apple's list of them is `/System/Library/xpc/extensions.plist`, which the root lacked, and `launchd.plist` had lost its `AppExtensions`.
- **`/bin/sh`.** `systemkeychain` starts its script with `system()`. Without `/bin/sh` it ended with status 71, and `bluetoothd` waited for the keychain forever.
- **`writeconfig.xpc`.** loginwindow asks it for the machine's settings. The root lacked it, loginwindow ended with a bad access in `WriteConfigClient`, and WindowServer started again, twice in one run. It needs `libBSDPClient`, so the shared cache was cut again, now also for secd, symptomsd, audiomxd, airportd, BluetoothUIServer and BTLEServer. The cut keeps 2.75 GB, 26 MB more than before.

## From the login to the desktop (2026-12-31)

What stopped the desktop after the login, each found in the guest's own log (`log show`) or in a crash's program counter:

| Sign | Cause | Correction |
| --- | --- | --- |
| WindowServer ends with SIGABRT at the first blur | No metallibs of MetalPerformanceShaders in the root | `l1.env` copies every metallib of the frameworks but the archives, which hold programs for Apple's GPUs |
| iconservicesagent ends with EXC_BAD_ACCESS in CoreImage (`create_program_and_arguments` returned nothing) | The same, for `ci_*.metallib` | The same. Not yet confirmed by a run |
| Plain yellow desktop; "extension point not found for query ... com.apple.wallpaper" | No `/System/Library/ExtensionKit/ExtensionPoints` in the root: no wallpaper, widget or settings page can be found without them | `l1.env` copies the directory, the aerials extension and `DefaultDesktop.heic` |
| "Could not find plist for domain attribute" from runningboardd's clients | No `/System/Library/LifecyclePolicy` | `l1.env` copies it |
| audiomxd ends every 5 s: "failed to resolve user's home directory" | `/var` is a memory volume and has no home directories of the services' accounts | `make_launchd_root.py` lists them from the account records, `ufs_volumes.sh` makes them. SIP keeps four of them (appinstalld and others) for their own program |
| Black screen, "failed to allocate graphics bindless pool" | A blit that the QEMU model refused had stopped the command processor; the pool never got a finished frame back | In the model (RGBA32F to RGBA16F in the 2D engine; samples ready at the shader's start with linear coordinates; compression flags that no one initialized). The driver now restarts a stopped GPU, see below |
| Finder, audiomxd and coreaudiod end with SIGABRT after "SoftLinking client failed to load dependency" | SharePointManagement, BluetoothAudio and AudioDSP are linked when they are first used, so no list of dependencies names them, and the cut cache had left them out | `dsc/images.txt` names them |
| TextInputMenuAgent ends with NSInternalInconsistencyException in `addItemWithTitle:` | `/System/Library/CoreServices/TextInputMenuCore.bundle` was not in the root: no bundle, a nil title | `l1.env` copies it, and the keyboard layouts, text encodings and certificates that other libraries open by path. `resources.py` takes the resources of every framework in the cut cache |
| Finder aborts about 11 s after each start | `/System/Volumes/Data` was a link to `/` (tried for the wallpaper). Without the link it runs | no link: a Data volume of its own is mounted there (see "A writable Data volume") |
| no wallpaper: WallpaperAerialsExtension ends with "attempt to insert nil object" from CacheDelete | the default wallpaper is a video that is purged and loaded again on the Data volume, which does not exist here; a link does not help | choose a picture in `~/Library/Application Support/com.apple.wallpaper/Store/Index.plist` (provider `com.apple.wallpaper.choice.image`) |
| the picture is chosen but the desktop stays black: "NULL _blockArray", VTDecompression -12906 (no decoder found) | `DefaultDesktop.heic` is HEVC. With Apple's software decoder `VCPHEVC.bundle` in the root the search for a decoder of tiles still ends with -12906 | open; use a picture that is not HEIC (a JPEG made from it on the build machine) |
| WindowServer composes without a pause, with "IOMFB was not able to set accessibility matrix" for each frame | the family's own method refuses every colour matrix, and WindowServer tries again with every frame. The matrix is 15 signed 32.32 fixed-point numbers; a null pointer means none | `swap_set_color_matrix` in `MobileFramebuffer.cpp` |
| Kernel panic "Found at least one mapping" (`pmap_assert_free`) when a program with Metal is killed | `removeMappingForDescriptor` hands its reference to the caller. The driver never dropped it, so the forced unmap did nothing and the buffers' pages went back to the kernel while the dying program still had them mapped | `dropViews` in `NativeAdrenoPublish.cpp` unmaps and releases |
| The desktop's picture stands still in QEMU although WindowServer runs; the log has `nm_v2_wait_fence failed`, then "previously faulted" for ever | a frame took the model longer than NativeMetal's 30 s; its buffers count as damaged from then on | `NATIVE_METAL_FENCE_WAIT_TIMEOUT_MS` for WindowServer (`GPU_WAIT_MS` in `l1.env`) |
| the memory volumes `var` and `Volumes` stand on the desktop as disks | they were mounted without `nobrowse` | `MNT_DONTBROWSE` in `ram_root.c` |
| QEMU: menu bar, icons and Dock come and go while only the pointer moves; the clock stands still | a shader wrote NaN or an infinity, the GPU model took that for a fault, and the lost frame left three buffers of different age | qemu-tb371fc: clamped and 0, as Direct3D has it |
| QEMU: after the first partial update (clock, a bouncing icon) the rest of the desktop is one flat green | WindowServer copies the undamaged part with a sampler that counts texels (`UNNORM_COORDS`). The model took the coordinates as 0..1 and read the last texel for every pixel | qemu-tb371fc #340 |
| QEMU: a program's window has its frame but nothing in it | its GPU jobs ended in `CP fault`: points, derivatives inside of a branch, vertex formats with fewer components than the register | qemu-tb371fc #340 |
| QEMU: seconds per frame although only WindowServer draws | four guest processors waited for a kernel lock in `WFE`, which QEMU ends at once, and took the host from the GPU model's threads | a pause in QEMU's `WFE` |
| some Dock icons are the blue print of an application, others each time | the icon was not ready in time and the Dock does not ask again. In QEMU only so far; nothing is missing in the root | none; expected to go away on fast hardware |
| after a stop of the GPU that the driver recovered from, the picture stays as it was for ever | the driver counted the restart as a fault. For the Metal driver that means a lost address space: WindowServer refused all its buffers | a restart counts as a suspend; only the jobs that ran are lost |
| After 15000 GPU submissions each one takes 370 ms, the desktop stands almost still | The driver cleaned all read-only imports from the caches every 50 ms, and they had grown from 10 to 290 MB | The A650 snoops the caches for pages that are mapped so; Linux relies on it. `tb371fc-gpu-coherent=0` brings the cleaning back. Not measured on the tablet |
| The display's copies stay with the processor | One GPU copy had waited more than 1 s behind a slow frame, and the driver never tried again | The limit is 10 s |

### A GPU that stopped

`GpuProbe.cpp` looks at the command processor every 2 s. If it reported an error and stands still, or stood still for 10 s with work in the ring, `restartGpu()` does what Linux's `a6xx_recover` does for a GPU that keeps its power: halt the microcode, drain the bus, reset the core (`RBBM_SW_RESET_CMD`), then the same start as at boot. The zap shader stays authenticated; only the switch out of the secure mode is sent again. Everything that was submitted before counts as finished, so one broken job costs its picture and not every later one; the fault counter of the clients goes up. The log says `TB GPU: stopped (interrupt ...), restart N ok, M jobs lost`; after 20 restarts it leaves the GPU alone. On the QEMU model only the reported error counts, because a slow frame stands still there too. `sysctl kern.tb_gpu_stop=1` stops the GPU on purpose. Not yet seen on the tablet.

## Automatic login

`/private/etc/kcpassword` and `autoLoginUser` in `/Library/Preferences/com.apple.loginwindow.plist` (from the data template) make loginwindow log the account in once after each start. On the tablet this works since 2026-12-31: `launchctl print gui/501` shows a login session, and talagentd, WindowManager, pboard and Dock run as the user. It needed three things.

- **The account records on APFS.** With `/private/var` as a tmpfs, `opendirectoryd` accepted the password, logged `Post-authentication: Adding SRP hash` and ended with SIGSEGV: its secure token step asks for the APFS volume below the record. `make_launchd_root.py` now keeps `private/var/db/dslocal` on the APFS root and data.list makes a link to it.
- **Apple's `/etc/pam.d`.** Without it loginwindow stops at `pam_setcred`.
- **Four programs that launchd can start.** loginwindow asks launchd for `com.apple.Finder`, `com.apple.SystemUIServer.agent`, `com.apple.controlcenter` and `com.apple.MenuBarAgent`. If one is unknown it logs `Failed to launch quorum of system applications, logging out immediately` and ends the session about 20 s after the Dock appears. The first root with a Dock had none of them, so the session did not stay.

![The Dock on the TB371FC](images/tb371fc-macos-dock-2026-12-31.png)

The Dock's question marks are applications that this root does not have. The desktop picture is black because WallpaperAgent is not in the root.

With the root of 2027-01-01 the session stays and the desktop is complete:

![The desktop on the TB371FC](images/tb371fc-macos-desktop-2027-01-01.png)

### Finding the cause without a restart

The root shell on the USB console is enough for most questions:

- `launchctl kickstart -k system/com.apple.loginwindow` repeats the login.
- `log show --last 8m --info --style compact --predicate 'subsystem == "com.apple.loginwindow.logging"'` gives loginwindow's own steps. Its reason for a logout is `directLogoutReason`.
- `launchctl reboot halt` ends the run cleanly; the watchdog then restarts the tablet.

## The frame copy

WindowServer hands the display service a half float frame of 2944x1840 (43 MB, uncached). The processor needs about 660 ms to convert it for the panel. `NativeAdrenoPublish.cpp` can let the GPU's 2D engine do it: `native_gpu_scanout_batch()` caches the panel and up to four surface mappings and submits streams from `NativeAdrenoScanout.h`. If the engine refuses, the display service goes back to the processor for good. A copy that takes more than 10 s is only late: the last picture stays on the panel until it comes. (Before, that also meant the processor for good. It then copied surfaces the GPU still drew into, and in QEMU, where a frame can take that long, the Dock and the menu bar came and went.) The display log counts frames `copied by the GPU`, `late` ones and the time. **Not yet run on the tablet; no figure.**

When the pointer and the background both change, the processor composites the pointer patch. The GPU copies the area around it in up to four rectangles. These copies share one ring submission and completion fence. Each rectangle keeps its own indirect buffer (IB), waits and cache flush. The caller waits for the entire batch before reusing the command page. A rejected rectangle prevents submission of the entire batch. The host test in `tests/test_route_a_native_adreno_scanout.py` checks the command bytes, submission count and late-fence handling with a mock ring. It does not measure GPU time or panel cadence.

On the physical tablet `owner-smc-04` copied 794 of 798 swaps on the
GPU in one startup sample. Four swaps had identical content. The driver
reported 4,584 ms of cumulative copy time, zero late copies and zero
patch geometry fallbacks. That kernel waited 200 µs between fence polls.

The subsequent `scanoutWait` change uses the board's existing `naIdle`
callback after a pending fence. The waiter drops the GPU lock first.
When the thread can sleep and SPI 300 is attached, a GPU interrupt can
wake it before the 100 µs timeout. An unrelated interrupt simply leads
to another poll. Nonblocking contexts use the board's short delay.
Clocks without an idle callback retain the original delay. The mock
ring test exercises unrelated wakes, a stopped wait, late completion
and reuse of the command page. A comparison on the tablet is pending.

The compositor needs unscaled overlays and a background under the entire
visible pointer patch. If either check fails, the display now goes directly
to the ordinary layer path. Previously it could copy around the pointer,
wait for that batch and then copy the entire background again. For a reused
IOSurface with a new CPU seed, each batch requests a full cache clean.
After a failed clean or a CPU-only update, the next GPU read of that new
seed still requires publication.

Compare the cumulative `patch geometry fallbacks` counts on consecutive
`TB FB:` copy summaries to see how often this case occurs. `copied by the
GPU` counts successful nonempty batches. In the host test a cursor crossing
the left edge of an inset background needs one batch, one fence wait and
one explicit publication. A fully covered background needs only the CPU
patch. Mapping failures discovered after the fence can still lead to a
second copy.

For a pointer-only move the driver now compares the area of the bounding
rectangle with the two individual areas before merging them. Moving a
32 × 32 pointer by 160 pixels on each axis touches 2,048 patch pixels
instead of 36,864. The fixture checks that both methods yield the same
final image. The 60 Hz timer uses the same deadline calculation as the
higher rates, so a slow copy skips expired ticks while keeping the
original phase. A direct DPU flip invalidates the previous software
composition before the next fallback.

### Measuring high-refresh scanout on TB371FC

With the native display enabled at the panel size, `tb371fc-display-hz=144` opts into measuring the already running DPU interface. The driver matches the boot framebuffer to its active pipe. No DSI clock changes are made. Page flips remain a separate opt-in. Without this option the work loop keeps its original 60 Hz timer.

The default work loop begins at 60 Hz. Two consecutive frame-counter windows of 0.5 to 2 seconds must agree on 90, 120 or 144 Hz within the selected cap. A missing counter, a stale sample or an unrecognized rate returns the timer to 60 Hz. The other accepted caps are 90 and 120. Use the 120 Hz panel mode for pen tests where the controller needs it. A timer cap alone cannot change the panel mode.

With measurement enabled and the display powered, the same timer samples the counter
every 500 ms when there are no vsync clients and the queue is empty or waiting on a fence.
The idle callback leaves the queue and frame deadlines alone. A swap or fence notification
replaces that timeout with the next frame deadline. The `tick` field gives the selected
frame rate even during idle sampling. Each `TB FB: work-loop` transition logs the sample
duration and frame delta. A valid sample over two seconds indicates a gap in counter
sampling. Power loss discards the estimate and the partial statistics window.

In a Crater host replay with a synthetic 120 Hz counter, both an empty queue and a
blocked head for 3.1 seconds caused `52ef778` to select 60 Hz on the next frame.
Six idle reads kept the selection at 120 Hz in both cases. The callback regression in
`tests/test_route_a_display_timing.py` also delays timer delivery past the stale limit
and checks recovery after two samples. Real work-loop latency and panel timing require
a device trace.

The nominal 144 Hz mode scans at about 144.151 Hz. The dual-link DSC timing
in `tb371fc-mainline` panel patch 0001 gives `375888000 / (2 × 636 × 2050)`
scans per second. Depending on the boundary, a ten-second interval can
contain 1441 or 1442 scans. The timing tool uses this physical limit with
one count of boundary uncertainty when checking for counter discontinuities.

During a continuous animation, compare consecutive `TB FB: window` lines. The monotonic
`end` time is in microseconds from `mach_absolute_time()`. Check that the current
`end_us - window_us` equals the previous `end_us` before dividing the unsigned 32-bit
counter difference by elapsed seconds. A dropped line, a duplicate or a power gap yields
`contiguous: false` and `dpu_counter_hz: null`. The next intact pair can supply a rate.
Older logs lack timestamps and require a continuous capture (`contiguous: null`).

The swap count includes unchanged frames and late copies. The over-budget count compares time inside `present()` to the active timer interval (6.94 ms at 144 Hz). These counters cannot prove distinct displayed frames, compositor render time or tear-free output. Use actual presentation timestamps and an external scanout trace to verify the end-to-end result. The work loop still uses a timer, and a client that paces itself independently may continue to render at 60 Hz.

Run `python3 scripts/route_a_display_timing.py serial.log` on a continuous capture from one boot.
Keep the raw log private. The JSON includes the final timer setting, observed DPU rate and time
inside `present()` for each window. A missing or reset counter can leave the rate unknown.
`frame_timer_fires` counts calls to `verticalBlank()` and excludes idle samples.
`vsync_dispatches` counts calls to the family's notification function with clients
present. Both values are null for older logs. Divide by the actual window length
in seconds to compare with display-link callbacks. A 120 Hz `tick` with zero
dispatches is possible even while swaps are arriving.

With `owner-smc-08` and later, keep the `layers end` and `copy end` lines
with their `window` record. The reader checks their common end time and
rejects incomplete pairs and inconsistent totals. `swaps_per_second` uses
the actual window duration. `layers` counts the surfaces present before
the unchanged-frame check. A candidate meets the single-layer BGRA
geometry and length checks. Its physical layout still needs checking
before a flip. `copies` groups timed attempts including timeouts. A
pointer takes precedence over the general multi-layer class. An unchanged
frame contributes a swap and zero copy attempts. Divide total microseconds
by total attempts when combining windows. A missing class measurement
has a null mean. Older windows have neither companion record.

With cadence measurement active, `tb371fc-display-latency=1` adds statistics
for callbacks entered without vsync clients. Keep `TB FB: latency end` followed
by `TB FB: delay end` with the preceding `window`. Both stamps must match
its `end_us`. The reader rejects incomplete, duplicate or inconsistent pairs.
Windows without the pair keep their original JSON fields.

`latency.begins` counts both swap and fence notifications. `coalesced` counts
notifications with a pending timer and `failed` counts unsuccessful arms.
Of the `fires` frame callbacks, `busy`, `empty` and `blocked` identify a current
swap, an empty queue and a head that failed the readiness check, respectively.
`past` counts waits ending at or after the next frame slot. A notification
and its timer callback can land in adjacent windows.

Each entry under `delays` gives `count`, `total_us`, `max_us` and `mean_us`.
The mean is null for zero samples. The driver rounds the total and maximum
down independently, so several sub-microsecond samples can give a positive
total with a zero maximum.

| Field | Interval |
|---|---|
| `arm` | Gated notification to successful timer setup |
| `to_due` | Time remaining until the requested deadline at setup |
| `timer_late` | Positive lateness at timer entry, averaged over late fires |
| `empty_gap` | Empty queue with no frame armed until the next gated notification |
| `blocked_gap` | Unready queue head with no frame armed until the next gated notification |

Compare `empty_gap` and `blocked_gap` totals with `timer_late` for the same
windows. The first two measure completed waits within a window. A long stall
can put the timer's lateness in the following window. Idle counter samples
contribute zero frame callbacks.

For a matching external trace, add `--scanout scans.csv` with header `timestamp_ns,frame_id`,
one sample per physical scan and a stable ID for each displayed image. Record a moving test
pattern with a visible sequence number. A buffer address or a submitted swap ID cannot identify
an image on screen. The tool reports repeated scans, changes per second, completed intervals
between changes and the final hold separately. Missing scan samples or mismatched capture intervals
invalidate the comparison. Without this trace the external result stays null.

For the 144 FPS mean and 120 FPS 1% low targets, use `changes_per_second`
over the full recording and `one_percent_low_fps` from the same trace.
The latter divides one second by the mean duration of the slowest 1% of
completed intervals between visible changes, rounding the sample count up.
It stays null below 100 completed intervals. A repeated image extends its
interval. An unfinished final hold counts toward elapsed time and appears
as `trailing_hold_ms`. End a moving trace at a visible change to avoid
leaving a long stall out of the slowest group.

### Tracing the 60 Hz AppKit limit

The owner observed `window.screen.maximumFramesPerSecond == 60`, a backing
scale of 2 and about 120 DPU scans per second. The scale describes pixels per
point. `Tb371fcMobileFramebuffer` derives from `IOMobileFramebufferLegacy`.
The existing timer passes its interval to `swap_notify_dispatch_gated` for
subscribed clients. The family's timing query and its `IOMFBDisplayRefresh`
registry dictionary provide a separate path for reporting display limits.
The generic macOS 27.3 query has been observed returning 1/60 second on
another platform. The [paired tablet measurements](#paired-refresh-measurements-on-owner-smc-06)
below exercise the family query on TB371FC.

For a baseline, use `tb371fc-display=1 tb371fc-display-hz=144`. For the
comparison add `tb371fc-display-refresh=1` to the same build. Check
`native_display.refresh_abi` in the build receipt. The generator requires
unique timing query and publisher symbols from IOMobileGraphicsFamily,
one family query slot, matching compiled relocations and the normal named
function import checks. The macOS slot is discovered from the collection.
`NativeLegacyDisplay.cpp` describes a different, older ABI.

With the option enabled and a matched full panel, `start_hardware()` spends
about 1.02 seconds sampling the DPU before registration. Two agreeing windows
use the same checks as the timer. The driver preserves an existing dictionary.
Otherwise it asks the family to publish the inherited values first. Look for
`TB FB: inherited refresh` with minimum `0x4444444` in 32.32 seconds.
Only a 1/60 minimum and a 1/60 or 1/24 maximum with matching Mach ticks qualify.
The family then publishes the measured fixed period as both bounds, with
zero step. `TB FB: IOMFBDisplayRefresh verified 120 Hz` means all six values
matched on readback. Failure restores the inherited query and removes the
trial publication. The measured period seeds the work loop. Its later
fallbacks still apply. The display capability lasts for the single loader
mode through backlight changes. A mode switch would require revalidation.

Run `/usr/local/bin/display_refresh_check` from the Metal bundle in a logged-in
desktop session on each boot. Match the `NSScreen` display ID to the window
under test. The tool prints the first matching IOFramebuffer and TB371FC
services as diagnostics, the current CG mode and AppKit limits, then observes
the screen's default `CADisplayLink` for ten seconds. A zero CG refresh rate
leaves the mode rate unknown. The driver supplies no new `TimingElements`
or `DPTimingModeId`. A verified registry value alongside a 60 Hz CG or
AppKit report would point to a separate mode or policy decision.

Compare the capture's Mach `start_us` and `end_us` with the console windows.
`duration` and `targetTimestamp - timestamp` describe the link's advertised
and scheduled intervals. Arrival p50/p95/p99, maximum and `low_1pct_hz`
use the main run loop's actual callback times. The last metric uses the mean
of the slowest 1% of at least 100 completed intervals, rounding the count up.
The first and trailing waits are separate. The probe draws nothing. Use the
external frame-ID trace above for visible changes and end-to-end tail latency.

The ABI reference is `lenzhang/UniXNU-xiaomipad8pro` at
`10a5f74186b2c263a7a6c287e2112ed247dcf9bb`. The source manifest records
the original file hashes and licenses. The TB371FC implementation uses its
own DPU counter, generated declarations and registry checks. Validation here
covers synthetic host callbacks and family responses, arm64 kernel object
relocations against a synthetic class and an Objective-C compile with
declaration stubs. Actual family binding, SDK linkage, desktop reports and
performance on the panel require separate measurements.

### Tablet refresh control

On 2027-01-03 (UTC+8), `owner-smc-05` used the earlier display driver
with `tb371fc-display-hz=144`. The signed arm64 display probe ran on the
tablet in the logged-in session. The mobile framebuffer exposed none
of the three timing properties queried above. Core Graphics returned
2944 × 1840 at 60.0000 Hz. AppKit reported a maximum of 60 Hz at 2×,
with both intervals 16.6667 ms. `CADisplayLink` reported the same
duration and target spacing.

The probe ran from 369843564 to 379844964 µs on the Mach clock.
Its 599 completed intervals measured 60.000 Hz, 45.170 Hz for the
slowest 1%, p50/p95/p99 of 16.665/16.727/16.823 ms and a maximum
of 38.950 ms. The two overlapping driver windows ended at 372477783
and 382495627 µs. Each counted 1,202 DPU scans in about 10.018 s
and zero swaps. This probe schedules callbacks without drawing.

### AppKit glass window on the tablet

Build [glass_check.m](../scripts/route_a_native_metal/glass_check.m)
with an SDK that includes AppKit's glass views. Run it in an unlocked
desktop session. The window draws its own moving color tiles. `separate`
adds twelve `NSGlassEffectView` instances. `grouped` uses the same views
and positions under one `NSGlassEffectContainerView` with zero spacing.
The plain run draws the moving tiles and counter alone.

```sh
xcrun clang -arch arm64 -O2 -fobjc-arc -Wall -Wextra -Werror \
  scripts/route_a_native_metal/glass_check.m -framework AppKit \
  -framework QuartzCore -framework Foundation -o /tmp/glass_check
for mode in grouped separate plain plain separate grouped; do
  /usr/bin/caffeinate -du /tmp/glass_check "$mode" || break
done
```

The probe warms up for two seconds, then samples at least 15 seconds.
It exits with status 2 if the window becomes hidden during sampling,
receives fewer than 100 intervals or misses its deadline. A locked
session produced zero intervals and status 2. The 16 tiles along the
edge show the sequence number in binary with the low bit on the left.
Use only that strip for an external trace. The counter increments in
the same transaction as the backdrop.

On 2027-01-03 (UTC+8) a cross-compiled arm64 build passed strict signature
verification on macOS 27.3 `owner-smc-04`. All six visible runs in order
reported a 60 Hz screen maximum and a 2× backing scale. The table uses
callback arrival times. Low Hz is the reciprocal of the mean of the
slowest 1% of intervals, rounding the interval count up. `Past` counts
callbacks that began at or after `targetTimestamp`.

| Mode | Intervals | Hz | Low Hz | p50 ms | p99 ms | Max ms | Past |
|---|---:|---:|---:|---:|---:|---:|---:|
| Grouped | 901 | 60.029 | 53.731 | 16.667 | 16.742 | 27.173 | 0 |
| Separate | 901 | 60.000 | 51.692 | 16.667 | 16.772 | 26.885 | 0 |
| Plain | 900 | 59.978 | 47.561 | 16.667 | 16.763 | 30.550 | 0 |
| Plain | 900 | 59.933 | 45.380 | 16.667 | 16.980 | 35.185 | 0 |
| Separate | 900 | 60.000 | 49.363 | 16.666 | 16.745 | 30.007 | 0 |
| Grouped | 901 | 60.000 | 47.353 | 16.667 | 16.729 | 39.368 | 1 |

Six contiguous DPU counter deltas captured during this series measured
119.981–120.047 Hz. The two glass configurations both reached the
AppKit callback ceiling. Their low rates changed order on the reverse
pass. Distinct images on the panel and their 1% low still need the
[frame-ID measurement](#measuring-high-refresh-scanout-on-tb371fc).

After an orderly restart from the unlocked desktop, `owner-smc-05`
completed one visible grouped run immediately after automatic login.
The 900 intervals measured 59.934 Hz, low 46.874 Hz, p50 16.668 ms,
p99 16.951 ms and maximum 34.772 ms. All callbacks began before
their target time.

### Paired refresh measurements on owner-smc-06

On 2027-01-03 (UTC+8) both single-use entries loaded the same 142,819,328-byte
collection and Wi-Fi root with `tb371fc-display-hz=144`. Direct DPU flips
were off. The first entry added `tb371fc-display-refresh=1`. The image
timestamps also set different minimum clock values. The PMIC clock was
above both minima on the respective boots.

| Artifact | SHA-256 |
|---|---|
| Collection | `8d73a55791fbf9e63e4ea23bc5ffb249175cedd5514bf18266aacba17b767451` |
| Refresh enabled | `912531e39418bcdaf7ba2ebf3313abf225e584131520d7d1a97bdf758a7245e3` |
| Control | `0460f304bb8e71d3de451d8b4d19931ae30a675ad08b791d80f6d5961b572940` |

The driver read inherited minimum and maximum periods of `0x4444444`
(319,999 ticks), then verified 35,791,394 in 32.32 seconds and 159,999
ticks for 120 Hz. Core Graphics and AppKit both reported 120 Hz and
the display link advertised 8.3333 ms. The control exposed no refresh
dictionary, reported 60 Hz in both APIs and advertised 16.6667 ms.
Both reported 2944 × 1840 at 2× with `DPTimingModeId` and `TimingElements`
absent. The control's driver timer also reached 120 Hz.

| Probe | Mach start–end µs | Intervals | Hz | Low Hz | p50 ms | p95 ms | p99 ms | Max ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Refresh | 267984803–277985691 | 1194 | 119.500 | 52.870 | 8.331 | 8.533 | 14.511 | 32.914 |
| Control | 466998382–477000228 | 599 | 59.901 | 27.452 | 16.664 | 16.869 | 25.236 | 52.767 |

The moving windows used the same order and visibility checks as above.
Each row covers at least 15 seconds of completed callback measurements.

| Entry | Mode | Intervals | Hz | Low Hz | p50 ms | p99 ms | Max ms | Past |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Refresh | Grouped | 1788 | 119.200 | 60.786 | 8.334 | 9.686 | 36.414 | 1 |
| Refresh | Separate | 1789 | 119.201 | 61.379 | 8.333 | 10.944 | 31.408 | 2 |
| Refresh | Plain | 1779 | 118.534 | 52.929 | 8.334 | 11.716 | 31.608 | 3 |
| Refresh | Plain | 1798 | 119.867 | 100.396 | 8.334 | 8.414 | 18.067 | 0 |
| Control | Grouped | 861 | 57.336 | 10.987 | 16.667 | 34.480 | 198.088 | 1 |
| Control | Separate | 901 | 60.000 | 42.484 | 16.667 | 17.706 | 29.561 | 0 |
| Control | Plain | 899 | 59.933 | 33.731 | 16.666 | 26.261 | 34.964 | 0 |
| Control | Plain | 899 | 59.933 | 37.726 | 16.668 | 21.885 | 32.164 | 0 |
| Control | Separate | 897 | 59.734 | 36.199 | 16.666 | 17.891 | 41.712 | 0 |
| Control | Grouped | 899 | 59.867 | 38.300 | 16.667 | 17.885 | 35.780 | 1 |

The refresh boot reset during the second separate run. The sixth run
never started. The control returned through an orderly restart after
all six runs. [Boot evidence](ROUTE_A_FULL_ROOT_HANDOFF.md#owner-smc-06)
records the outstanding stability issue.

In one refresh window ending at 369881465 µs, 576 swaps took 3,888,820 µs
of presentation work over 10,008,122 µs. The last complete window ending
at 389898609 µs counted 462 swaps, 462 timer fires, zero family VSync
dispatches and 60 presentations over budget. Mean presentation time was
6.21 ms and the maximum was 10.874 ms. The control also reached 576 swaps
in 10,000,124 µs. The panel's distinct visible frame rate and slowest
1% still require a [frame-ID recording](#measuring-high-refresh-scanout-on-tb371fc).

The last `SUBT` samples counted 23,860,447 maintenance calls over 94,492
MiB in 6,455 ms with refresh and 42,286,460 over 167,246 MiB in 10,847 ms
in the longer control. These totals cover all GPU work. With `9803d60`,
the [host replay](../tests/test_route_a_native_adreno_cache.py) groups a
fully fragmented 2944 × 1840 RGhA surface into 166 batches for 10,580 pages.
It checks every line and bounds the time with preemption disabled to 64
pages per batch. Compare bytes and time on the device because `SUBT` now
counts batches for imported pages.

### Six 120 Hz trials on owner-smc-08

On 2027-01-03 (UTC+8) the tablet completed all six visible tests in
the same order. The display API returned 2944 × 1840 at 2× and 120 Hz.
The independent probe recorded 1,186 callback intervals between
216343176 and 226344008 µs with 118.699 Hz, 47.623 Hz for the slowest
1%, p99 9.351 ms and maximum 66.167 ms. All six application exits were 0.

| Mode | Intervals | Callback Hz | Low Hz | p50 ms | p99 ms | Max ms | Past |
|---|---:|---:|---:|---:|---:|---:|---:|
| Grouped | 1779 | 118.600 | 49.376 | 8.333 | 13.721 | 37.993 | 4 |
| Separate | 1795 | 119.600 | 75.443 | 8.334 | 9.395 | 19.876 | 0 |
| Plain | 1798 | 119.800 | 82.558 | 8.333 | 8.894 | 17.820 | 1 |
| Plain | 1785 | 119.000 | 56.547 | 8.334 | 12.069 | 28.734 | 3 |
| Separate | 1800 | 119.933 | 104.056 | 8.333 | 8.400 | 16.636 | 0 |
| Grouped | 1801 | 120.000 | 115.530 | 8.333 | 8.387 | 13.358 | 0 |

For a matched comparison, take complete driver windows between the
first launch marker after the independent probe and the fourth result.
Discard the window crossing the start. Both runs then contribute nine
windows, including application startup, teardown and gaps. Use sums
of time and count before dividing. The most recent `SUBT` record at
each boundary supplies cumulative GPU maintenance counters.

| Refresh build | Duration s | Swaps | Mean present ms | Max ms | Over budget | Peak swaps/s | Maintenance MiB / ms | µs per MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 06 | 90.651259 | 3399 | 6.043 | 13.231 | 453 | 57.55 | 73591 / 5048 | 68.595 |
| 08 | 90.280824 | 4099 | 2.216 | 4.980 | 0 | 76.10 | 89037 / 2791 | 31.347 |

The maintenance cost per logged submission fell from 716.944 to
324.648 µs over 7,041 and 8,597 submissions. The sample covers all
GPU clients and the two builds also differ in Bluetooth and diagnostics.
It cannot isolate the contribution of batching alone.

Across all six trials, the 14 complete windows ending at 242185402
through 372755850 µs contained 6,521 swaps and 6,521 timer fires over
140.574878 s. All had a single full-screen BGRA candidate, zero bad
offsets and zero short surfaces. Copy attempts took 14,044,522 µs of
14,059,873 µs inside `present()`. No swap counted as unchanged, late
or over budget. The peak window held 761 swaps in 10.000069 s.
The boot framebuffer remained the destination. The startup window
ending at 130721229 µs had a 1,082,469 µs outlier before these tests.
The next measurement needs to cover the time between ready surface
submissions, timer arming and GPU fence completion. Distinct visible
frames still require an independent capture.

### Measuring the interval before a swap

The offline `owner-smc-11` build includes `f318a23` with cadence and
`tb371fc-display-latency=1` enabled. The collection and boot image passed
the [offline checks](ROUTE_A_FULL_ROOT_HANDOFF.md#owner-smc-10-和-owner-smc-11).
For the next tablet run, match the latency and delay records to the same
framebuffer window by `end_us`. Keep the full six-trial sequence and
the independent callback sample. The first tablet trace with these
records is still pending.

For a retained 2944 × 1840 RGBA8 image, the [Sosetta CPU benchmark](https://github.com/cyjin-yl/sosetta/blob/33f665f023459569f0191876595ccaeb6569201a/docs/GLASS_FILTER_OFFLOAD.md#paired-damage-benchmark-on-vm100)
on x86-64 took 0.2313 ms median for a 512 × 256 edit and 6.8116 ms for
its paired full pass. A full-screen edit took 8.6747 and 8.6952 ms
respectively. All ten filter checks passed with the Linux CPU reference.
Integration with a real compositor requires complete damage information
and a retained destination. WindowServer and NPU execution remain untested
for this filter.

### Cache maintenance before the 2D copy

For a complete 2944 × 1840 BGRA image, a 64-byte line size gives
338,560 lines across 5,290 pages. The old ARM64 inner loop tested the
operation on each line. `NativeAdrenoCpu.cpp` selects the operation
once per mapped range or physical page. Its 64-byte path issues four
ordered operations per iteration, giving 84,640 loop iterations for
the same 338,560 lines. Other line sizes use the stride reported by
`CTR_EL0`. Each imported batch still covers at most 64 pages between
two `dsb sy` instructions with preemption disabled.

Clang produced the four-operation loops in extracted ARM64 builds at
`-O2` and `-Os`. The [host replay](../tests/test_route_a_native_adreno_cache.py)
checks the addresses, operation and barriers for all three operations
and all eleven supported line sizes, including partial failure. For
a tablet comparison use the same window sequence, cache bytes, elapsed
time per MiB and `present()` tail as in the `owner-smc-08` run. The
iteration counts above describe generated code. Tablet timings are pending.

## Touch and the keyboard cover

`package/Tb371fcInput/MacHidInput.cpp` gives macOS two HID devices. Both are subclasses of the unchanged `IOHIDDevice` of the user's own IOHIDFamily, registered late like the display service. `scripts/route_a_native_input.py` makes the class declaration from the names and the vtable in the kernelcache and compares the compiled vtable with the original slot by slot. Build with `--with-native-input` next to `--display-kernelcache`; the collection needs `com.apple.iokit.IOHIDFamily`, and its contract is `native-input/contract.json`.

| Boot-arg | What it starts |
|---|---|
| `tb371fc-touch=1` | The Novatek controller as an absolute pointer. macOS has no touch interface, so `Tb371fcPointer.h` turns fingers into a mouse: a tap clicks, a stroke drags, two fingers scroll, a tap with two fingers is the right button. A pen is a second device with pressure, tilt and its two buttons. The controller has no firmware of its own; pass the user's copy with `--touch-firmware`. |
| `tb371fc-keyboard=1` | The keyboard cover, HID over I2C on SE13 (interrupt line GPIO 110, wake 108, reset 114, as in the Linux device tree). macOS gets the cover's own report descriptor and reports. Reports are never logged. |
| `tb371fc-buttons=1` | The volume keys. `Tb371fcButtons` reads them from the PMIC every 10 ms and never writes to it; macOS gets a consumer control. The power key switches the backlight off and on (needs `tb371fc-backlight`); while it is off, touches are ignored. macOS's own display sleep switches the light off too, and then the key (and only it) wakes the display: macOS gets a consumer "Power" for that press. At other times macOS does not see the key: it would put the machine to sleep, and nothing can wake it yet. |
| `tb371fc-battery=1` | The battery. `package/Tb371fcInput/Battery.cpp` reads the MM8013 gauge on SE3 every 10 s, writes nothing, and shows an `IOPMPowerSource`, which powerd turns into the menu bar's battery (the root needs the `powerd` job). The PM8150B's charger says whether a source is connected and whether it charges (`Tb371fcPmic.h`, read only); if it cannot be read, the direction of the current decides. |
| `tb371fc-charging=1` | With `tb371fc-battery=1`: supervises the PM8150B's charger every 10 s by the rules in `Charging.h`, which are those of the Linux driver. Without it the charger stays as the boot loader left it. |
| `tb371fc-haptics=1` | The vibration motor: `sysctl kern.tb_vibrate="200 60"` runs it for 200 ms at 60 % (at most 1000 ms). |
| `tb371fc-clock=1` | The time of day. `Clock.cpp` reads the seconds counter of the PM8150 and adds `tb371fc-clock-offset`: the counter does not start at 1970, and Android and Linux keep the difference in a file. If the sum is below `tb371fc-clock-min` (pass the time of the build), that time is used. Without this the calendar starts at 1970. Nothing is written. |
| `usb-ethernet=1` | Network over the USB cable, together with `dwc3-console=1`. The computer at the other end sees a second function, a CDC-ECM network card (`cdc_ether` in Linux), and macOS gets `en0` (`UsbNetwork.c`). Both addresses are made up. The console stays as it is. The frames go through the console's poll, so the speed is far below what the cable can do. Both ends need an address set by hand (`ifconfig en0 inet …`): there is no DHCP server. **Checked with the host test of the descriptors and rings only; not yet run on the tablet, and QEMU has no model of the controller's device side.** |
| `tb371fc-bluetooth=1` | The Bluetooth half of the same card, see `package/QcaBluetooth/README.md`. Needs its firmware on the root volume |
| `tb371fc-dsp=1`, `2`, `3`, `8` | The DSPs, see `package/QcomDsp/README.md`: 1 sound, 2 sensors, 3 both. 8 starts no DSP and gives macOS a sound device that plays nowhere, for QEMU |
| `tb371fc-wifi=1` | The QCA6390 Wi-Fi card as a network card: OpenBSD's driver and 802.11 stack, see `package/QcaWifi/README.md`. Needs its firmware on the root volume. QEMU only so far |
| `tb371fc-backlight=N` | The backlight. `package/Tb371fcInput/Backlight.cpp` drives both KTZ8866 (SE5, SE11) and offers macOS a service with `backlight-control`, `IODisplayParameters` and `brightness-nits`. 1 keeps the level found, 2 to 100 starts with that percentage. The nits are nominal, the panel is not calibrated. Do not use the I2C library's `tb371fc_ktz8866_set_brightness_*`: it writes 0x3f to `BL_EN`, without the enable bit 6, and the panel goes dark. Nothing calls it; the constant belongs to the pinned kernel sources and has to be 0x7f at their next update. |
| `tb371fc-input-test=1` | A pointer and a plain keyboard that root moves: `sysctl -w kern.tb_input="t 1 1472 920"` puts one finger on that panel pixel, `"t 0"` lifts it, `"k 0 4"` holds the key A, `"k 0 0"` lets go. For tests over the USB console with nobody at the tablet. |

Checked in QEMU, 2026-12-30: the class registers and the pointer device is published. The gestures have a host test.

**On the tablet, 2026-12-31**, one run of 25 minutes with all of these boot-args (read from the serial log and panel captures):

| Part | Result |
|---|---|
| Clocks | Reported for all eight processors and the L3; already at the top level. |
| Backlight | Both chips answer, level kept, service published. Changing the level was not tried. |
| Volume keys, pointer | Devices published. No event was sent. |
| Battery | No values: `tb371fc_mm8013_read_snapshot()` returns -8. It refuses everything if register 0x2c or 0x3c is above 100. `Battery.cpp` now reads the words itself and leaves 0x3c out, whose meaning on this gauge is not confirmed. |
| Touch | The chip is identified, then the firmware download stops with an SPI error at 64513 bytes, transmit FIFO at 15 of 16 words. |
| Keyboard cover | The HID descriptor is read, then -7. The library reads the answer to RESET at once; the HID over I2C specification says to wait for the interrupt line, up to 5 s. The driver now does. |

The likely cause for touch: `geni_spi_transfer()` clears the FIFO watermark before it fills. The engine sets the bit again at once, so the next round writes into a full FIFO (Linux clears last for this reason). `GeniSpi.c` belongs to the pinned kernel sources, so `Tb371fcTouchRuntime.cpp` instead sends parts that fit the first fill and keeps the chip selected in between. The library should be corrected at the next update of the kernel sources.

**Second run with these three changes, 2026-12-31, 18 minutes:**

| Part | Result |
|---|---|
| Battery | 41 %, the level that Fedora showed shortly before. |
| Touch | The firmware loads and starts. The controller reports its size (18400x29440) and sent 919 packets, all of them valid. Nobody touched the panel, so gestures and coordinates are still untested. |
| Keyboard cover | RESET is answered, the 604 byte descriptor is read, and macOS gets the device. No key was pressed. |
| Desktop | Finder and Dock stay alive. The Dock shows question marks for its programs; no menu bar and no wallpaper. |

The missing parts had two causes: `containermanagerd` had no settings of its own and refused every sandboxed program (INVALID_CONFIG_FILE), and without `/System/Library/FeatureFlags` launchd leaves MenuBarAgent out. The root now has both. **In QEMU** ControlCenter then stays alive and MenuBarAgent starts; MenuBarAgent, NotificationCenter and WallpaperAgent still stop in libsecinit because they get no container. Their reason stood in secinitd's answer: `Incoming message euid:501 does not match secinitd uid:0`. secinitd, lsd, iconservicesagent and sharedfilelistd each have a daemon and an agent with the same label, and `make_launchd_root.py` took only the daemon. It takes both now; the root with this change is not tested yet. This root has not started on the tablet yet. The charger's state and the clock ran in QEMU on 2026-12-30: the charger is read (its model has no source connected), and the clock takes the least time, because the model's counter starts at 0. On the tablet neither has run.

## Touch, keys and pen reach nobody: two parts were missing

The devices were published and their reports sent, but the cursor never moved, on the desktop in QEMU (2026-12-31). A report passes three places, and each can be looked at alone:

| Place | How to look | What was missing |
|---|---|---|
| `Tb371fcHidDevice` → `IOHIDInterface` | `ioreg -w0 -l -r -c Tb371fcHidDevice` | nothing |
| `IOHIDEventDriver`, which makes events of the reports | `ioreg -w0 -r -c IOHIDEventDriver`: one for each device; `HIDRMDeviceState` is `Allowed` | No personality. macOS 27 has the class in the kernel, but the match for keyboards is in the codeless `IOHIDEventDriver.kext`, and mice and digitizers belong to a driver extension. `MacHidInput.cpp` now adds one to the catalogue before it publishes |
| WindowServer, which opens the event services | `log show --predicate 'process == "WindowServer" AND subsystem == "com.apple.iohid"'`: `Loaded 0 HID plugins` and `_IOHIDServiceCreate failed to load service plugin ret: 0xe00002c7` | `/System/Library/HIDPlugins` and `/System/Library/Extensions/IOHIDFamily.kext` with `IOHIDLib.plugin`. `l1.env` now takes both |

A cursor on the screen says only that a pointing device exists, not that its events arrive.

**With both, in QEMU, 2026-12-31:** WindowServer loads 9 general, 7 session and 12 service plug-ins. A tap sent with `kern.tb_input="t 1 X Y"` moves the cursor to the place that was tapped; on the wallpaper it starts "show desktop", on a Dock icon the icon's name appears. `kern.tb_input` starts at our HID device, so the touch controller itself was not part of this; that part was seen on the tablet.

`audiomxd` at 63 % of a CPU, with launchd and configd busy too, on an idle desktop: it connects to `com.apple.BluetoothServices` sixty times a second, because `audioaccessoryd` (in `com.apple.cloudpaird.plist`) was not there. `l1.env` now takes it when the overlay has it. `PerfPowerServices` stays out: it only collects power statistics and took half a CPU all the time in QEMU. To find such a loop: `log show --last 20s --info --debug`, count the lines for each process, then the messages of the first with the numbers taken out.

## 1024 vnodes for the whole system

The first program started with a tap (Terminal, 2026-12-31) bounced in the Dock for minutes. launchd's log said why: `linkd`, `symptomsd`, `BiomeAgent`, `containermanagerd` and more had all ended in the same second with `OS_REASON_JETSAM`, code 3. That is not memory (70 % were free) but `JETSAM_REASON_VNODE`.

| `sysctl` | Value |
|---|---|
| `kern.maxvnodes`, `kern.num_vnodes` | 1024, 1024 |
| `kern.num_recycledvnodes` | 57198 |

A vnode is needed for every open or cached file. The kernel is built with the settings for small devices (`CONFIG_VNODES=1024`). A real device gets its number from the property `kern.maxvnodes` in the device tree's `/defaults`, and our tree had none. So files were thrown out and looked up again all the time, and when none could be thrown out, processes were killed. `route_a_tb371fc_boot.py` now writes the kernel's own formula for a Mac: memory / 64 KiB + 1024, at most 263168.

With `sysctl -w kern.maxvnodes=74752` in the running guest, Terminal's menu bar appeared within a minute.

**With the property in the tree, in QEMU, 2026-12-31:** 13571 vnodes in use on the finished desktop, 349 recycled, no process killed for vnodes in the first ten minutes. The menu bar came after 249 s (before: 298 to 338 s).

**To remember:** look at `kern.num_recycledvnodes` when everything is slow, and at launchd's log (`/var/log/com.apple.xpc.launchd/launchd.log`, `exited with exit reason`) when services come and go. The other kernel limits of small devices are in `config/MASTER` under `<xsmall>`.

## Programs on the desktop (QEMU, 2026-12-31)

| Program | Seen |
|---|---|
| Terminal | A window with zsh as the user `test`. `uname -a; sw_vers`, typed through `kern.tb_input="k MODIFIER USAGE"`, ran and printed "macOS 27.3" |
| System Settings | The window with its sidebar and the page "General"; most icons were still missing after three minutes. A tap on "Displays" opened that page; meanwhile the page "General" ended and the window said "Extension process exited" |
| Calculator | Draws and shrinks to its small form (with the earlier root) |

What Terminal needed, and how each part showed itself:

| Missing | Sign |
|---|---|
| `login` without the set-user-ID bit, `/etc/pam.d`, `/usr/lib/pam` | not tried without them; `ps` now shows `login -pf test` and `-zsh` |
| `/usr/share/zsh` | `add-zsh-hook: function definition file not found` in the window |
| `/usr/lib/i18n/libiconv_std.dylib` in the dyld cache | `dlopen(...): only dylibs can be dlopen()ed from dyld cache` in the window |
| `DesignLibrary.framework`'s resources | no close, minimise and zoom buttons; `No image named 'WindowControls/Close'` in the log |

Why most icons stayed away, found with the log of `iconservicesagent`. The run with them (QEMU, 2026-12-31): the whole desktop after 318 s instead of 738 s, `metal_check` passes with the desktop open, `iconservicesagent` draws and stores its icons, and System Settings shows them, still grey (below). On the tablet not tried:

| Cause | Sign | Correction |
|---|---|---|
| The GPU driver had four connection slots, and WindowServer, Dock, Finder and Terminal held them | `No Metal renderer available` and then `failed to produce foreground layer` in the log; `/usr/local/bin/metal_check` said `FAIL open e00002d5` (busy) | 52 slots. The A650 addresses 16 GiB (Linux uses `SZ_16G`): the first four slots keep their windows below 4 GiB, the others have 256 MiB each above. A program may hold 16 connections at a time; the limit counted opens for the whole boot before |
| Eight job slots for all clients: a submission got "busy" back when they were taken | expected with more clients, not seen | the submission waits for the GPU outside the lock, as Linux' ring does |
| `MTLCompiler.framework` was not in the dyld cache, `GPUCompiler.framework` only in part | `MTLCompiler stitch (req 14) failed ... codegen service unavailable`: CoreImage joins its shader functions with Apple's compiler | both in the cache, `libGPUCompilerImplLazy.dylib` and the runtime libraries in the root |
| `/Library/Caches` belonged to root alone | `iconservicesd`: `Error creating cache folder at path` | mode 1777, as on macOS |

The same run, read with `log show --last 6m --predicate 'messageType == error or messageType == fault'`.

| Sign | Cause |
|---|---|
| Icons without colour; `IFColor`: `Failed to get color. Error: (null)` | `DesignLibrary-macOS.bundle` inside CoreUI had only its property lists. The system colours are its `Resources/macOSRepositories/*.car`. A bundle inside a framework's resources is easily extracted in part |
| `iconservicesagent`: `nm_v2_wait_fence failed`, and later icons take minutes | only WindowServer waited 120 s for QEMU's GPU; the other programs that draw have NativeMetal's 30 s. They get the same value now |
| `BiomeAgent`: `bm_opendirat() failed: [62: Too many levels of symbolic links]`; the sandbox refuses `/private/var/Users/...` | `/Users` was a link. It is a memory volume of its own now, like `/Library` |
| The lock screen shows `ENTER_PASSWORD`, and the date without its names | no `AppleLanguages` and `AppleLocale`: an installed Mac has them in `.GlobalPreferences.plist`, for the machine and for the user |
| The lock screen's clock shows four question marks | its font `.SFAdaptiveSoftNumeric` is `ADTNumeric.ttc` |
| `Failed to load plugin: .../ModuleACM.bundle` | the plug-ins of `LocalAuthentication.framework/Support` |
| `Unable to obtain persona info for pid N: [78: Function not implemented]` | macOS 27 asks by audit token (`persona()` operation 10); the kernel's source knows operations 1 to 9. Open: it belongs into the next base kernel |

**macOS switches the display off by itself after about five minutes and locks the session.** The framebuffer gets `request_power_change ... powerstate 0`; a tap brought the lock screen. Until now the driver only noted the new state, so a real panel would have gone on showing the last picture. It switches the backlight off now. For tests: `caffeinate -d -i -t 7200 &` in the root shell keeps it on.

What System Settings showed next. The parts named here are in `l1.env` now:

| Missing | Sign |
|---|---|
| `colorsyncd`, `colorsync.useragent` | the page "Displays" finds no colour profile: `ColorSyncXPC: invalid connection` |
| `AppIntentSchemas.sqlite` in its framework | `linkd` ends with a trap about every six minutes, and every program connects anew |
| `ViewBridgeAuxiliary`, `CursorUIViewService`, `SetStoreUpdateService`, `QuickLookUIService` | XPC services inside frameworks; no launchd plist names them |
| `imklaunchagent`, its plist | A page of System Settings (`GeneralSettings`, `DisplaysExt`) ended itself: `assertion failed … -[NSViewServiceMarshal hostWindowModalSessionStatus:]`. The page has no semaphore for the modal session, as its host said that "input method … does not use XPC". InputMethodKit in the host says so when `InputMethodKit.framework/Resources/imklaunchagent` or `/System/Library/LaunchAgents/com.apple.imklaunchagent.plist` is missing: it looks only whether both files exist. Read in the programs; seen in the run below |

**The run with both sets of corrections (QEMU, 2026-12-31, evening):**

- The Dock has coloured icons after 268 s, and the whole desktop is there after 348 s.
- The page "General" of System Settings has its title, texts and list, and the sidebar's icons come one after another in colour. Its shaders are compiled in the guest, one at a time. Calculator, TextEdit and System Settings were open together, later Terminal and Activity Monitor too.
- Calculator, tapped through `kern.tb_input`: 7 × 8 = 56.
- No program crashed except `WallpaperAerials` (once). The lock screen's texts and clock have not been looked at again.

What was still wrong in that run:

| Sign | Cause |
|---|---|
| Parts of the Dock or the menu bar missing for a while, black boxes | QEMU's GPU model stopped on draws without a colour output (`RB_PS_OUTPUT_MASK` 0) and on two texture samples. The driver restarted the GPU each time, but the two jobs in flight were lost. The tablet's GPU knows such draws; the model is corrected in qemu-tb371fc |
| `ControlCenter`: 133 command buffers failed with `InflightLimitExceeded` | NativeMetal refuses the 257th buffer in flight. Metal makes the caller wait in `commandBuffer` once `maxCommandBufferCount` are out. Seen only at QEMU's speed |
| Grey, slow icons in each new session | `iconservicesagent` compiled about 160 shaders. The caches of all programs were taken out of the guest and are in the shader pack of the next root |
| `colorsyncd`: `verify_device_registery_path failed` 220 times | `/Library/Caches/ColorSync` did not exist. `ufs_volumes.sh` makes it now |
| "Macintosh HD" has the icon of a document | three parts were missing: the icons of `IOStorageFamily.kext`, the directory `/System/Volumes/Data`, and `kernelmanagerd`, which IconServices asks where that kext is (see below) |

**The next run (QEMU, 2026-12-31, night; GPU model with the correction, shader pack of 256 shaders):**

- Dock after 253 s, menu bar after 268 s, whole desktop after 328 s. No stop of the GPU (0 `CP fault`), no crashed program, no message of `colorsyncd`. All Dock icons have colour.
- Backlight: both KTZ8866 were off (`was off` in the log: the pin of their supply was low, as the boot loader leaves it in the model) and are lit by the driver. The power key switches the light off and on.
- The disk's icon was still that of a document. For `/`, `+[ISIconFactory _iconForURL:options:iconConfiguration:]` does not take `/` but the fixed path `/System/Volumes/Data/`, and makes a custom icon with a bookmark of it. Without that directory the bookmark is empty (Cocoa errors 260, then 259). A volume is mounted there now. A link to `/` in its place makes Finder abort.
- macOS did not switch the display off: `powerd: WindowServer has not checked in … Refusing to change display state`. The first WindowServer had ended with `exit(0)`: it does that when no client comes within five seconds, and `loginwindow` waited twelve seconds for the first answer of `tccd`. `powerd` does not recover from the second one's check-in. The job has the argument `-debug` now, with which WindowServer does not count. It also saves the 40 s of the second start.
- `powerd` holds the display on for five minutes after a wake (`com.apple.powermanagement.delayDisplayOff`), whatever `displaysleep` says.

**A writable Data volume (QEMU, 2026-12-31; not run on the tablet):**

macOS has a read-only system volume and a writable Data volume, and *firmlinks* lead from `/private`, `/Library`, `/Users`, `/Applications` and others to the second one. Until now these were separate memory volumes (tmpfs). `opendirectoryd` does not work on tmpfs, so accounts could not be changed. Now it is as on a Mac:

- `data_seed.py` makes an APFS image with the first contents and packs its used blocks (3.5 MB) into `/usr/libexec/route-a/data.seed`, in the signed root.
- `data_disk.cpp` is a disk in memory (`IOBlockStorageDevice`, 1 GiB, `--data-mib`). It starts from the seed, takes memory for a block when the block is written, and gives it back when APFS frees it. **What is written is gone after a restart.** Nothing is written to the SD card.
- `ram_root.c` mounts the disk's APFS volume before `launchd` starts and sets the firmlinks. If any step fails, the memory volumes are used as before.

Seen in the guest: `/dev/disk3s1 on /System/Volumes/Data (apfs, local, journaled, nobrowse)`, no crashed program, the desktop complete after about 340 s. A file made in `~/Desktop` appears on the desktop at once, `dscl . -create /Users/test RealName …` and `defaults write` keep their values. There is only one WindowServer (argument `-debug`).

| What went wrong on the way | Cause |
| --- | --- |
| panic `trying to kalloc(Z_NOFAIL) with a large size` | the seed is several megabytes; `Z_NOFAIL` is for small sizes only |
| `IOBlockStorageDriver::handleStart; err 'unsupported function' from reportRemovability` | a subclass of `IOBlockStorageDevice` compiled without `TARGET_OS_OSX=1`: its table of methods is shifted. `data_disk.cpp` refuses to compile like that now |
| the mount ends with error 14 | `kernel_mount()` takes a device from kernel code only with `CONFIG_BASESYSTEMROOT`, which this kernel does not have. `vfs_syscalls.c` is compiled again with it |
| `check_rootmount_qualification() returned false`, error 16 | APFS takes a mount without arguments for the mount of the root. The arguments follow the device's name now, with mount mode 1 |

**Display off, on, lock screen (QEMU, 2026-12-31):** with one WindowServer, `powerd` lets the display sleep. The request came as far as the kernel (`request_power_change … powerstate 0`) and the light stayed on: byte 0x8c of `IOMobileFramebufferLegacy` was 0. The family's `start` clears it and the platform's driver has to set it; without it `IOMobileFramebufferUserClient::request_power_change` answers "unsupported". The driver sets it now. It was tried first by setting the byte in the memory of the running guest:

- idle: `TB BACKLIGHT: off (4)`; power key or touch: `on (0)`;
- macOS then shows its lock screen, with time, battery and network. The test account's password, typed on the simulated keyboard, unlocks it.
- On the lock screen the display goes off again after about 30 s. That is macOS's own rule, but short for the slow QEMU: `caffeinate -d -u -t 7200` keeps it on.
- The date on the lock screen lacked its words: ", 31" in place of "Thu Dec 31". Cause below.

Later the same day, with the kernel built from this source: one minute idle → `off (4)`, power key → `on (0)`. `kernelmanagerd` and `trustd` run, and "Macintosh HD" has its icon.

**The whole round (QEMU, 2026-12-31, 23:46 to 23:56 UTC):** one minute idle → light off; power key; lock screen with "Thu Dec 31" and the time; password; the desktop with menu bar, disk and Dock as before. It took eight minutes, because of QEMU's GPU model: `TB GPU: LIVE … t75187` says that one submission of the lock screen ran 75 seconds, with the model's two drawing threads busy all the time. Two messages come from that and are not driver faults:

- `IOMobileFramebufferSwapWait took N seconds` in WindowServer's log: the swap waits for the fence of a frame that is still being drawn. The first reading, that the driver's timer had stopped with a swap in the queue, was wrong: when the fence opens, `io_fence_notify_gated` → `swap_signal_gated` calls `swap_begin_gated`, which arms the timer. A change for it was tried, made no difference and was dropped.
- `nm_v2_wait_fence failed` (-10): NativeMetal gave up waiting for the same frame. WindowServer draws it again.

Look at the `t` value first when the screen stands still, before looking for a lost notification.

**Volume keys (QEMU, same run):** pressed through the PMIC model, they reach ControlCenter as hot keys `volumeUp`/`volumeDown`, with repeat while held. ControlCenter sets the volume of our sound device (0.5 → 0.5625 → 0.625 …) and presents its volume banner; the log says so, the banner itself was not caught in a picture. The device was the test one (`tb371fc-dsp=8`, no DSP), so nothing was heard.

**A document's icon without its sheet:** the sheet has a shadow, a Gaussian blur of radius 8 that CoreImage computes on the GPU, and QEMU's GPU model stopped there: it refused floating point on the scalar ALU, and a store into a compressed image whose block flags nobody had initialized. The job was lost and the picture stayed empty. Corrected in qemu-tb371fc (pull request 344); blurs of radius 1 to 16 and the icon are right now. The tablet's GPU was never asked. `CIMorphologyMaximum` with radius 1 to 4 is right too (coverage 93, 97, 101 and 105, a pixel wider on each side per step).

**Texts that macOS did not find:** the date's format comes from a template and a list of characters to leave out, `DATE_FORMAT_CHARACTERS_TO_OMIT`, a text of LoginUIKit. The text was not found, so its *name* was the list, and that has E and M. LoginUIKit names "English" as its development region, and CoreFoundation learns the other languages from the names of the `*.lproj` directories. In macOS these are there but empty, since the texts moved to `*.loctable`; our extraction made only the parents of files. `make_launchd_root.py --language-directories` makes them now ([extraction](ROUTE_A_EXTRACTION.md#directories)). A copy of the bundle with an empty `en.lproj` found the text in the guest. 340 bundles of the overlay were in the same position; many showed no sign, because their texts' names are the English texts.

**Pages of System Settings stay open (QEMU, 2027-01-01):** with `imklaunchagent` in the root, the page "Displays" was drawn whole and its brightness slider followed a dragged touch; before, the same touch ended the page. "General" stayed too, with its list. A framework's `Resources` link has to be in the overlay by hand, as the extraction by pattern does not take it: InputMethodKit looks for the path without `Versions`. In the same root `sysmond` fills Activity Monitor with processes. TextEdit, Calculator, Terminal, Activity Monitor and System Settings were open together and TextEdit took typed text. Preview crashed once, at its first start, and ran at the second.

`apsd` ends at once and is started again without end, so it is not in `l1.env`.

**Brightness comes with the frame.** The slider moved, and the log went as far as `Display 1 swap brightness: 321.097`, but `Backlight.cpp` heard nothing. This macOS (`CBDisplayModuleSKL`) gives the brightness to WindowServer, which puts it into the swap: in `IOMFBSwapRec` a byte at 0x3b4 says that it is set, and a double at 0x3be holds the nits. On Apple silicon the display coprocessor takes it from there. `IOMobileFramebufferLegacy::swap_submit` does not read these fields, so `MobileFramebuffer.cpp` does and hands the value to the backlight driver, which writes the chips on a thread of its own. Seen in QEMU with the kernel built from this source: after login the level goes from the 400 nits of the start to macOS's own 150, and dragging the slider ends at 318.7 (`ioreg -r -c Tb371fcBacklight`). Not tried on the tablet; the nits are nominal there.

**A root larger than 4 GiB.** The words of Pinyin (`/System/Library/LinguisticData`, zh-Hans, 120 MB) and Apple Color Emoji (192 MB) made the root grow to 4608 MiB, and the Chinese fonts to 5120 MiB. In QEMU a root of 5120 MiB starts and reaches the desktop. On the card it stays one file: the partition is exFAT, which has no limit at 4 GiB (an earlier text here said FAT). `scripts/route_a_tb371fc_hw_loader/card_root.py` lays it there without gaps.

**Pinyin in TextEdit (QEMU, 2027-01-01).** What was missing, in the order in which it showed:

| Missing | What one sees |
|---|---|
| `Assets.car` of `KeyboardLayouts.framework` (and of about 70 other frameworks of the shared cache) | `TextInputMenuAgent` ends with `NSImageCacheException … Cannot lock focus on image Size={0,0}`, again and again; no input menu in the menu bar |
| RG16UI surfaces with UBWC in the QEMU model of the GPU, as 2D copies and as color targets | The desktop stands still from the first candidate window on: every frame ends in a CP fault (`0x8c17 = 0x1346`, then `0x8822 = 0x346`). Solved in the model; nothing had to change in the driver |
| `PingFangUI.ttc`, Heiti, Hiragino Sans GB | The candidates are there, each an empty box |
| `TextInputSwitcher.app` and its job | Control-Space does nothing |
| `com.apple.fontd.sb` beside `fontd` (`ATS.framework/Resources`), once the font registry is a job | `fontd` ends with 255 (`SERIOUS PROBLEM - Sandbox FAILED`) and is started again without end. Who asks it for a font waits: no menu bar, no icons, no windows. Without the job the programs do without it |

With all of these, typing "nihao" shows 你好, 你好吗, 你号 … under the text, the space bar puts 你好 into the document (in PingFang), and Control-Space changes between ABC and Pinyin.

The input sources of the account are in `com.apple.HIToolbox.plist` of its Preferences: ABC and `com.apple.inputmethod.SCIM.ITABC`. At the first use TextEdit waits for the input method to start; in QEMU this takes longer than its limit of about ten seconds, and the letters of this window then go in as they are. A new window works. In tests a key goes down and up in one command, `sysctl -w kern.tb_input='k 0 17' kern.tb_input='k 0 0'`, one command per line of the console; as two commands the key repeats, and a long line is cut.

A program of one's own runs in the guest without a new root: build it with the SDK and `ld64.lld -adhoc_codesign`, and fetch it with `cat < /dev/tcp/10.0.2.2/PORT > /tmp/x`. Asking IconServices from such a program found the fixed path in a few minutes.

The first root with these parts (2026-12-31) stayed black. Two causes, both found with `launchd.log` and the busiest processes in the `PROFILE` lines:

- `launchd.log`: `Missing executable detected … backgroundtaskmanagementd`. The program was there, but not executable and not lowered: `resources.py` had listed it among its framework's resources, and the copy replaced the lowered program. `loginwindow` waits for that service without a limit. `resources.py` now leaves programs out, and the root builder keeps the lowered one. The same had hit `uninstalld` before.
- `coreauthd` asks for `com.apple.biometrickitd` again as soon as it fails, about 70 times a second. It stays out until that service can run.

Three more, seen once the session ran:

- `loginwindow` ends in `-[NSURL initFileURLWithPath:]` when the resources of `AvatarKitContent.framework` (71 MB) are missing, and the session ends with it. They stay in the root.
- `AirPlayXPCHelper`, `fskitd`, `dasd` and `knowledge-agent` end and come back without end, or take a CPU. They are not in `l1.env` until what they need exists.
- TextEdit stopped at its first window: AppKit's own `Base.lproj/*.nib` were missing. A framework's `lproj` directories belong to its resources.

`launchctl bootout system/LABEL` of the unusable services let the same run go on to the session.

`scripts/route_a_guest_lab/lost_services.py` lists all services that programs asked launchd for in vain, with the plist and program that offers each.

A tap on a Dock icon opened its menu once instead of the program: QEMU was so slow that the lift arrived late and counted as a long press. `launchctl asuser 501 open -a NAME` starts a program from the root shell. `sample NAME 1 -file /tmp/s.txt` shows where a program waits (without symbols of the cache; `ns.py` names the addresses).

## A dyld cache for more programs

The guest's cache holds only the libraries its programs need. A new program can stop the root build with "is not in the image" although its library is in Apple's cache: the library was cut. Extend `progs2.txt` and `images.txt` in `scripts/route_a_guest_lab/dsc` and cut again. **The cut writes zeros into the extracted cache.** Try a plan once per extraction; a second cut with other programs works on a damaged cache, and the translation ends with "unsupported __unwind_info version".

**More of Apple's programs (QEMU, 2027-01-01):** `l1.env` adds eleven programs whose libraries are all in the cut cache, when the overlay has them. All were opened in one run, which is slow in QEMU (ten minutes until the last window). Font Book, Dictionary (only "Wikipedia" as a source: its dictionaries are downloads) and ColorSync Utility drew their windows. Stickies, Reminders, Grapher and Digital Color Meter were still running without a window when the run ended; QuickTime Player showed only its Dock icon. Screenshot's helper `screencapture` stopped itself with a trap (`brk`), so that program does not work yet. Apps and Mission Control gave no visible result.
