# Source and license notice

New Route A helper code is marked SPDX-License-Identifier: MIT. The build
does not replace or remove any upstream copyright or license file.

| Component | Fixed source | License |
| --- | --- | --- |
| blacktop/ipsw | `26b65938cf4c9479cb5627d2d479492a1dcdd13e` (`v3.1.750`) | MIT; copyright 2018–2026 blacktop. |
| blacktop/go-apfs | `19d39e62ed62f3fefd6c00811c9358eadab30dfc` (`v1.0.32`) | Apache-2.0. The reader patches modify this dependency and retain its original license. |
| NSSpiral/libdmg-apfs | `66c4edaf50d24a5a94ed3a04bd5b421b8b4da330` | GPL-3.0-only. The separate tar-root patch and modified writer remain subject to that project's license. |
| Go | `go1.27.4`, Linux amd64 archive | Go's upstream BSD-style license and third-party notices remain in the extracted toolchain. |

Archive URLs and complete hashes are in `sources.json`. Dependency archives
are external inputs, not vendored copies in this repository. The existing
zlib-resource reader patch is preserved explicitly rather than being hidden
inside a purported pristine upstream baseline. Apple media and extracted
Apple files remain separate user-supplied inputs and are not redistributed
with these helpers.
