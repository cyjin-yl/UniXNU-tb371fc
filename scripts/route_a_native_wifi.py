#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The tablet's QCA6390 Wi-Fi card for macOS: OpenBSD's driver qwx(4) and its 802.11 stack, unchanged, over package/QcaWifi.

  route_a_native_wifi.py fetch DIRECTORY      gets the pinned commit's files that the build needs (sparse, about 25 MB)

route_a_native_input.py compiles them with the other new units when it gets that directory. OpenBSD's sources are compiled against
OpenBSD's own headers; only Host.c sees xnu's. All external names of the former get the prefix obsd_, because xnu has many of them too.
The firmware is the user's and lies on the root volume, see package/QcaWifi/README.md.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY, COMMIT = "https://github.com/openbsd/src.git", "fd49ec4106ad63f333ba236eaa0a5ed03fa92025"
PATTERNS = ["/sys/" + p for p in (
    "sys/*.h", "net/*.h", "netinet/*.h", "netinet6/*.h", "arch/arm64/include/*.h", "uvm/*.h", "ddb/*.h", "dev/*.h", "dev/ofw/*.h",
    "lib/libkern/*.h", "net80211/", "crypto/*.[ch]", "dev/ic/qwx*", "dev/pci/if_qwx_pci.c", "dev/pci/pci*.h", "kern/uipc_mbuf*.c",
    "kern/subr_tree.c", "net/if_media.c")]
PACKAGE = "package/QcaWifi"
PCIE = "scripts/route_a_tb371fc_pcie0_wifi/source"
KERNEL_UNITS = {PACKAGE + "/Host.c": (PCIE,), PCIE + "/tb371fc_pcie0_wifi.c": ()}
HEADERS = (PACKAGE + "/Host.h", PACKAGE + "/include/tb_prefix.h", PACKAGE + "/symbols.txt", PCIE + "/tb371fc_pcie0_wifi.h")
SOURCES = ["dev/ic/qwx.c", "dev/pci/if_qwx_pci.c", "kern/uipc_mbuf.c", "kern/uipc_mbuf2.c", "kern/subr_tree.c", "net/if_media.c",
           *(f"net80211/ieee80211{name}.c" for name in (
               "", "_amrr", "_crypto", "_crypto_bip", "_crypto_ccmp", "_crypto_tkip", "_crypto_wep", "_input", "_ioctl", "_node", "_output",
               "_pae_input", "_pae_output", "_proto", "_ra", "_ra_vht", "_regdomain", "_rssadapt", "_sae")),
           *(f"crypto/{name}.c" for name in (
               "aes", "arc4", "cmac", "hmac", "key_wrap", "md5", "michael", "sha1", "sha2", "ec_p256_m31", "i31_add", "i31_bit_length",
               "i31_decode", "i31_decode_cmp", "i31_encode", "i31_iszero", "i31_muladd_small", "i31_reduce", "i31_sub", "i31_zero"))]
# config(8) would write these.
CONFIGURED = {"bpfilter.h": "NBPFILTER", "vlan.h": "NVLAN", "bridge.h": "NBRIDGE", "pf.h": "NPF"}
# The checkout stays as it is; a copy of the file gets these. ath11k's mac.c: "for QCA6390 bss peer must be created before
# vdev_start" (hw_params.vdev_start_delay). OpenBSD's table has the flag too, but nothing there reads it: the firmware
# answers the start with status -1 and sends no frame.
CHANGES = {"dev/ic/qwx.c": [("""
	/* Start vdev. */
	ret = qwx_mac_vdev_start(sc, arvif, pdev->pdev_id);
""", """
	if (sc->hw_params.vdev_start_delay) {
		ret = qwx_mac_station_add(sc, arvif, pdev->pdev_id, ni);
		if (ret)
			return ret;
	}

	/* Start vdev. */
	ret = qwx_mac_vdev_start(sc, arvif, pdev->pdev_id);
"""), ("""
	qwx_recalculate_mgmt_rate(sc, ni, arvif->vdev_id, pdev->pdev_id);

	return qwx_mac_station_add(sc, arvif, pdev->pdev_id, ni);
""", """
	qwx_recalculate_mgmt_rate(sc, ni, arvif->vdev_id, pdev->pdev_id);

	if (sc->hw_params.vdev_start_delay)
		return 0;
	return qwx_mac_station_add(sc, arvif, pdev->pdev_id, ni);
"""), ("""
		link_desc_va = link_desc_banks[desc_bank].vaddr +
		    (paddr - link_desc_banks[desc_bank].paddr);
		qwx_hal_rx_msdu_link_info_get(link_desc_va, &num_msdus,
		    msdu_cookies, &rbm);
		if (rbm""", """
		link_desc_va = link_desc_banks[desc_bank].vaddr +
		    (paddr - link_desc_banks[desc_bank].paddr);
		qwx_hal_rx_msdu_link_info_get(link_desc_va, &num_msdus,
		    msdu_cookies, &rbm);
		DPRINTF("%s: reordering refused mpdu %u, %u msdus, error %lu\\n", sc->sc_dev.dv_xname,
		    (reo_desc->rx_mpdu_info.info0 >> 8) & 0xfff, num_msdus,
		    (unsigned long)FIELD_GET(HAL_REO_DEST_RING_INFO0_ERROR_CODE, reo_desc->info0));
		if (rbm"""), ("""
	if (drop) {
		m_freem(msdu->m);
		msdu->m = NULL;
		ifp->if_ierrors++;
		return;
	}

	qwx_dp_rx_deliver_msdu(sc, msdu);
	msdu->m = NULL;
}
""", """
	if (drop) {
		DPRINTF("%s: dropped msdu, source %d, error %d\\n", sc->sc_dev.dv_xname, msdu->err_rel_src, msdu->err_code);
		m_freem(msdu->m);
		msdu->m = NULL;
		ifp->if_ierrors++;
		return;
	}

	qwx_dp_rx_deliver_msdu(sc, msdu);
	msdu->m = NULL;
}
""")],
    # The card has put the frames in order and has thrown duplicates away; ath11k says so to mac80211 (RX_FLAG_DUP_VALIDATED).
    "net80211/ieee80211_input.c": [("""
			if (nrxseq != *orxseq) {
""", """
			if (nrxseq != *orxseq && (ifp->if_flags & IFF_DEBUG))
				printf("%s: a-msdu part, sequence %u after %u, tid %u\\n", ifp->if_xname, nrxseq, *orxseq, tid);
			if (nrxseq != *orxseq && !(rxi->rxi_flags & IEEE80211_RXI_AMPDU_DONE)) {
""")]}
# Of the recorded kernel command, what makes the code and not what finds headers.
FLAGS = ["-nostdlibinc", "-fno-builtin", "-fno-common", "-ftrivial-auto-var-init=zero", "-momit-leaf-frame-pointer", "-fno-strict-aliasing",
         "-mkernel", "-O2", "-g", "-w"]


def git(directory, *command):
    return subprocess.run(["git", "-C", str(directory), *command], check=True, capture_output=True, text=True).stdout.strip()


def fetch(directory):
    directory.mkdir(parents=True)
    git(directory, "init", "-q")
    git(directory, "remote", "add", "origin", REPOSITORY)
    git(directory, "sparse-checkout", "set", "--no-cone", *PATTERNS)
    git(directory, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", COMMIT)
    git(directory, "checkout", "-q", COMMIT)


def checked(directory):
    """The files of the pinned commit, as they are in it."""
    if git(directory, "rev-parse", "HEAD") != COMMIT or git(directory, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError(f"{directory} is not a clean checkout of OpenBSD {COMMIT}")
    return directory / "sys"


def names():
    return (ROOT / PACKAGE / "symbols.txt").read_text().split()


def headers(out):
    """config(8)'s headers, <machine/...> and the prefix."""
    out.mkdir()
    for name, macro in CONFIGURED.items():
        (out / name).write_text(f"#define {macro} 0\n")
    (out / "Symbols.generated.h").write_text("".join(f"#define {name} obsd_{name}\n" for name in names()))
    return out


def changed(source, sys_directory, generated):
    """The file itself, or a copy with our CHANGES."""
    source = Path(source)
    changes = source.is_relative_to(sys_directory) and CHANGES.get(source.relative_to(sys_directory).as_posix())
    if not changes:
        return source
    text = source.read_text()
    for old, new in changes:
        if text.count(old) != 1:
            raise ValueError(f"{source}: the place to change is there {text.count(old)} times")
        text = text.replace(old, new)
    copy = generated / source.name
    if not copy.exists():
        copy.write_text(text)
    return copy


def command(compiler, source, output, sys_directory, generated):
    return [str(compiler), "--no-default-config", "--target=arm64-apple-ios27.0", "-mcpu=generic", "-ffreestanding", *FLAGS,
            "-D_KERNEL", "-D__OpenBSD__", *("-I" + str(path) for path in (
                generated, ROOT / PACKAGE, ROOT / PACKAGE / "include", sys_directory, sys_directory / "lib/libkern")),
            # The messages, chosen at boot with tb371fc-wifi-debug=. Not in if_qwx_pci.c: there it is a dump of the firmware's memory into /root.
            *(["-DQWX_DEBUG"] if str(source).endswith("/dev/ic/qwx.c") else []),
            "-include", "tb_prefix.h", "-c", str(changed(source, sys_directory, generated)), "-o", str(output)]


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "fetch":
        sys.exit(__doc__)
    fetch(Path(sys.argv[2]).resolve())
