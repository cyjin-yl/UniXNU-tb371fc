# What the first full macOS root lacks, and what went wrong in making it

State: 2027-01-01. The root of macOS 27.3 (26C5035r) built that day is on a card. It starts and runs its services, but not its
login window yet: [ROUTE_A_FULL_ROOT_FIRST_STARTS.md](ROUTE_A_FULL_ROOT_FIRST_STARTS.md). How it is built:
[ROUTE_A_TB371FC_HW_LOADER.md](ROUTE_A_TB371FC_HW_LOADER.md), "The whole system volume".

## What is lost

Counted afterwards by comparing every path and size of Apple's images with the finished root.

| Part | Files | Lost | Cause |
|---|---|---|---|
| System volume | all | none, apart from 5 boot tasks taken out on purpose | |
| OS cryptex | 3467 | 2875 missing, **592 empty** | LZBITMAP compression (decmpfs type 14), which `apfs-tool` does not read |
| App cryptex (Safari), ExclaveOS and Rosetta cryptexes | whole | not in the root at all | never added; Safari's files use the same compression |
| Programs Sosetta refuses | 40 of 5298 | there, but not converted and not in the trust cache: expect them not to run | see below |

84 more files with that compression are the shared cache. `ipsw extract --dyld` reads it, and the converted one is in the root.

Most of the 3467 belong to Safari, WebKit, WebInspector, AuthenticationServices and PasswordManagerUI: texts, web pages, scripts, nibs, images and
code signature lists. **Some are programs**: `CredentialProviderExtensionHelper`, `SafariConfigurationSubscriber`, `MarketplaceKit`, `jsc`,
`NodesUI`, `PlugInKitDaemon`, the `libobjcMsgSend*` variants, and the DriverKit shared cache, without which no driver extension starts.
Expect web views without texts or controls, and faults in password filling and passkeys.

Of the 40 refused programs, 25 end with "section leaves file" (`wc`, `ping`, `zip`, `nc`), 8 with "defined symbol leaves its section" (`smbd`,
`rpcsvchost`), 5 are a file type Sosetta does not take (kernel code in `/System/KernelKit`, not needed), one has a bad export trie and one has
12 words that look like pointer authentication but are not proven to be code.

## What was wrong with the way of working

1. **A loss did not stop the build.** The unpacker named 2959 files on its error output. That went to a log. Neither the root's report nor its
   exit status said so.
2. **An odd number was seen and waved through.** A check printed 592 empty files. They were taken for empty at Apple's and not looked at. No file
   of that cryptex is empty. They are the further names of hard links whose first name could not be read: `apfs-tool extractall` reports the
   first and leaves the others empty without a word.
3. **The first description was wrong.** The owner was told "2959 files, resources and not program code". The list had been sorted by file ending,
   and its programs were not looked for.
4. **The checks looked at what was there, not at what should be.** `apfs-tool verify`, the samples read back and the hash of the whole card all
   passed, and all of them pass for a root with holes. They show that the card holds what was built. They do not show that it is complete.
5. **The reason of a refused conversion was lost.** The record kept the command line and cut off Sosetta's message.
6. **The disk.** The first attempt ran unpacking, conversion and copies at the same time on a hard disk that also held the running system. That
   system lost its disk, and the owner had to restart the machine.

## What is fixed

| Fault | Now |
|---|---|
| 1, 2, 4 | `make_full_root.py image` compares path and size of every file in Apple's images with the root, writes `lost.json`, and stops unless the numbers equal `--expect-lost` and `--expect-refused` (both 0 unless given). The cryptex needs `--cryptex-image` for it. Run on the listings of this root it finds the 3467 files and none in the system volume |
| 3 | `lost.json` has the whole list. Describe a loss from it, programs first |
| 5 | the note of each refused program has Sosetta's own message |
| 6 | build on a solid-state disk, one heavy step at a time, with memory limits |

The root on the card was made before this check existed. The new `image` step has not built a root yet; its comparison ran on the saved listings.

## What is still open

1. **The LZBITMAP files: read.** The owner decided on 2027-01-01 to use their fork [cyjin-yl/libdmg-apfs](https://github.com/cyjin-yl/libdmg-apfs). As
   published it refused all 3551 files as corrupt: Apple leaves bytes after the chunk that ends a stream, and the fork's check did not allow any. With that
   check corrected (`patches/libdmg-apfs-0002-*.patch`), all 6687 files of the cryptex unpack without an error, each with the size that the image names.
   60 more programs convert; one more is refused (`libMainThreadChecker.dylib`, a debugging aid). A root with these files is being made.
2. **`apfs-tool extractall`: fixed** in `patches/libdmg-apfs-0001-*.patch`. It removes a file that it could not read, tries and reports each name of a hard
   link, and ends with an error. Both patches belong in the fork; they are kept here because this work may not push there yet.
3. **Sosetta**: one case per message above, starting with "section leaves file", which alone accounts for 25 programs.
4. **The App cryptex** after item 1. ExclaveOS has no use here, and Rosetta's has not been looked at.
5. **The login window** and the other crashes of the first starts, see the file named at the top. Whether lost files cause any of them is not known.
