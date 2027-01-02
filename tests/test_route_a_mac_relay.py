# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the shipped Wi-Fi loop against local, synthetic five-second snapshots."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


RELAY = Path(__file__).resolve().parents[1] / "package/MacRelay/tablet-relay.sh"
V83 = """Hardware Port: Ethernet Adapter (en1)
Device: en1
Ethernet Address: 02:54:42:37:31:02

Hardware Port: Wi-Fi
Device: en2
Ethernet Address: 02:00:00:00:00:42
"""
RUN = "running, state RUN, link up, memory 1 of 2 KiB\n"
SCAN = "running, state SCAN, link down, memory 1 of 2 KiB\n"
PROFILE = "test [room] *\nfixture-only\n"


def interface(name, status="active", address="192.0.2.12", mac="02:00:00:00:00:42"):
    text = f"{name}: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tether {mac}\n"
    if status:
        text += f"\tstatus: {status}\n"
    if address:
        text += f"\tinet {address} netmask 0xffffff00\n"
    return text


def snapshot(**changes):
    return {
        "ports": V83, "power": "Wi-Fi Power (en2): On", "wifi": PROFILE,
        "en1": interface("en1", mac="02:54:42:37:31:02"),
        "en2": interface("en2") + "\ttype: Wi-Fi\n",
        "radio": "", "current": "", **changes,
    }


# Only the Wi-Fi functions are loaded. All probes and actions resolve to
# functions here, never to a host network tool, launchd or the relay client.
STUBS = r'''
networksetup() {
    case "$1" in
        -listallhardwareports) cat ports ;;
        -getairportpower) [ -f power ] && cat power && [ ! -f power_error ] ;;
        -getairportnetwork) cat current ;;
        *) echo "unexpected networksetup" >&2; return 1 ;;
    esac
}
ioreg() {
    case "$3" in
        Tb371fcEthernet) [ -f builtin ] && cat builtin ;;
        IONetworkInterface) [ -f registered ] && cat registered ;;
        *) echo "unexpected ioreg" >&2; return 1 ;;
    esac
}
sysctl() {
    [ "$*" = "-n debug.tb371fc_wifi" ] || return 1
    [ -s radio ] || return 1
    cat radio
    echo
    echo "private scan result"
}
ifconfig() {
    if [ "$1" = -av ]; then
        cat en[0-9]*
    elif [ "$1" = -v ]; then
        cat "$2"
    else
        echo "$tick ifconfig $*"
    fi
}
ipconfig() { echo "$tick ipconfig $*"; }
tablet_wifi_join() {
    [ "$#" = 0 ] && cmp -s - wifi || exit 91
    echo "$tick join"
    [ ! -f refuse ]
}
sleep() {
    [ "$1" = 5 ] || exit 92
    tick=$((tick + 1))
    [ -d "../$tick" ] || exit 0
    cd "../$tick" || exit 93
    SECONDS=$((tick * 5))
}
tick=0
SECONDS=0
join
'''


class TestMacRelay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = RELAY.read_text()
        functions = text[text.index("wifi_device() {"):text.index("\njoin &")]
        for path in ("/usr/sbin/networksetup", "/usr/sbin/sysctl", "/usr/sbin/ioreg", "/sbin/ifconfig",
                     "/usr/sbin/ipconfig", "/usr/local/libexec/tablet-wifi-join"):
            functions = functions.replace(path, Path(path).name.replace("-", "_"))
        cls.script = functions + "\n" + STUBS

    def actions(self, *frames):
        with tempfile.TemporaryDirectory() as tmp:
            for i, files in enumerate(frames):
                directory = Path(tmp) / str(i)
                directory.mkdir()
                for name, data in files.items():
                    if data is not None:
                        (directory / name).write_text(data)
            result = subprocess.run(
                [shutil.which("bash"), "--noprofile", "--norc", "-c", self.script],
                cwd=Path(tmp) / "0", capture_output=True, text=True, timeout=10,
                env={"PATH": "/usr/bin:/bin", "BASH_COMPAT": "3.2"},
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return result.stdout.splitlines()

    def test_v83_adopt_live_link_and_ignore_profile_rewrite(self):
        self.assertEqual(self.actions(
            snapshot(wifi=None), snapshot(), snapshot(wifi=PROFILE.replace("only", "changed")),
            *[snapshot()] * 12,
        ), [])

    def test_repair_lease_without_rejoining(self):
        missing = snapshot(en2=interface("en2", address=None) + "\tinet6 fe80::1\n")
        local = snapshot(en2=interface("en2", "associated", "169.254.1.1"))
        self.assertEqual(self.actions(missing, *[local] * 6, snapshot(), missing), [
            "0 ipconfig set en2 DHCP", "6 ipconfig set en2 DHCP", "8 ipconfig set en2 DHCP",
        ])

    def test_driver_or_current_network_can_confirm_association(self):
        stale = interface("en2", "inactive", None)
        for evidence in [{"radio": RUN}, {"current": "Current Wi-Fi Network: <redacted>"},
                         {"current": "当前 Wi-Fi 网络：<redacted>"}]:
            with self.subTest(evidence=evidence):
                self.assertEqual(self.actions(snapshot(en2=stale, **evidence)),
                                 ["0 ipconfig set en2 DHCP"])

    def test_disconnected_retry_then_wait_for_link_before_dhcp(self):
        down = snapshot(en2=interface("en2", "inactive", None), radio=SCAN)
        self.assertEqual(self.actions(
            dict(down, refuse="1"), *[down] * 6,
            snapshot(en2=interface("en2", address="0.0.0.0"), radio=RUN), snapshot(),
        ), [
            "0 ifconfig en2 up", "0 join", "tablet-relay: Wi-Fi join refused",
            "6 ifconfig en2 up", "6 join", "7 ipconfig set en2 DHCP",
        ])

    def test_power_off_and_pending_association(self):
        down = interface("en2", "inactive", None)
        for power in ("Wi-Fi Power (en2): Off", "Wi-Fi 电源（en2）：关闭", "unknown"):
            with self.subTest(power=power):
                self.assertEqual(self.actions(snapshot(power=power, en2=down, radio=SCAN)), [])
                self.assertEqual(self.actions(snapshot(power=power, power_error="1", en2=down, radio=SCAN)), [])
        for radio in ("not started, error 0", "no card", "stopped, state INIT, link down,",
                      "running, state ASSOC, link down, memory 1 of 2 KiB"):
            with self.subTest(radio=radio):
                self.assertEqual(self.actions(snapshot(radio=radio, en2=down)), [])

    def test_manual_power_cycle_while_missing_lease(self):
        missing = snapshot(en2=interface("en2", address=None), radio=RUN)
        off = dict(missing, power="Wi-Fi Power (en2): Off")
        self.assertEqual(self.actions(snapshot(), *[off] * 8, missing), ["9 ipconfig set en2 DHCP"])

    def test_localized_port_labels_and_renumbering(self):
        ports = "硬件端口：以太网适配器 (en1)\n设备：en1\n\n硬件端口：Wi-Fi\n设备：en12\n"
        renamed = snapshot(ports=ports, power="Wi-Fi 电源 (en12)：开启", en2=None,
                           en12=interface("en12", address=None))
        self.assertEqual(self.actions(snapshot(), snapshot(en2=None), renamed),
                         ["2 ipconfig set en12 DHCP"])

    def test_legacy_en0_and_subfamily_fallback(self):
        old = snapshot(ports=None, power=None, en1=None, en2=None, radio=RUN,
                       en0=interface("en0", address=None), builtin="", registered="")
        self.assertEqual(self.actions(old), ["0 ipconfig set en0 DHCP"])
        self.assertEqual(self.actions(dict(old, en0=interface("en0", "inactive", None), radio=SCAN)),
                         ["0 ifconfig en0 up", "0 join"])
        wifi = interface("en2", address=None) + "\ttype: Wi-Fi\n"
        self.assertEqual(self.actions(snapshot(ports=None, en2=wifi)), ["0 ipconfig set en2 DHCP"])
        airport = dict(old, ports="Hardware Port: AirPort\nDevice: en0",
                       power="AirPort Power (en0): On", radio="")
        self.assertEqual(self.actions(airport), ["0 ipconfig set en0 DHCP"])

    def test_legacy_ethernet_requires_the_tablets_driver(self):
        old = snapshot(ports="Hardware Port: Ethernet\nDevice: en0", en1=None, en2=None,
                       en0=interface("en0", address=None) + "\ttype: Ethernet\n",
                       power="en0 is not a Wi-Fi interface.", power_error="1", radio=RUN,
                       builtin='"BSD Name" = "en0"\n"IOBuiltin" = Yes\n')
        self.assertEqual(self.actions(old), ["0 ipconfig set en0 DHCP"])
        self.assertEqual(self.actions(dict(old, power="Wi-Fi Power (en0): Off")), [])
        self.assertEqual(self.actions(dict(old, builtin='"BSD Name" = "en0"\n"IOBuiltin" = No')), [])
        direct = dict(old, ports=None, builtin="", registered="")
        self.assertEqual(self.actions(direct), ["0 ipconfig set en0 DHCP"])
        self.assertEqual(self.actions(dict(direct, registered='"BSD Name" = "en0"\n')), [])

    def test_decline_usb_ethernet_and_ambiguous_or_missing_devices(self):
        cable = interface("en0", address=None, mac="02:54:42:37:31:02")
        wired = interface("en0", address=None)
        for frame in [
            snapshot(ports=None, en1=None, en2=None, en0=cable, radio=RUN, builtin="", registered=""),
            snapshot(ports="Hardware Port: Wi-Fi\nDevice: en0", en0=cable, radio=RUN),
            snapshot(en2=interface("en2", address=None) + "\ttype: USB Ethernet\n", radio=RUN),
            snapshot(en2=interface("en2", address=None) + "\tmedia: autoselect (1000baseT)\n"),
            snapshot(ports=None, en1=None, en2=None, en0=wired + "\ttype: Ethernet\n", radio=RUN),
            snapshot(ports="Hardware Port: Ethernet\nDevice: en0", en0=wired, en1=None, en2=None, radio=RUN),
            snapshot(ports=None, en0=wired, en1=None, en2=None),
            snapshot(ports=None, radio=RUN),
            snapshot(ports=V83 + "\nHardware Port: AirPort\nDevice: en0", radio=RUN),
            snapshot(ports="Hardware Port: Wi-Fi\nDevice: en2 extra"),
            snapshot(en2=None),
            snapshot(en2=interface("en1", address=None)),
        ]:
            with self.subTest(frame=frame):
                self.assertEqual(self.actions(frame), [])

    def test_explicit_new_name_once_unless_already_associated(self):
        changed = snapshot(wifi="other\nfixture-only\n")
        self.assertEqual(self.actions(snapshot(), *[changed] * 8), ["1 join"])
        self.assertEqual(self.actions(snapshot(), dict(changed, current="当前 Wi-Fi 网络：other")), [])

    def test_refused_switch_leaves_live_link_alone_until_disconnect(self):
        changed = snapshot(wifi="other\nfixture-only\n", refuse="1")
        disconnected = dict(changed, en2=interface("en2", "no carrier", None), refuse=None)
        self.assertEqual(self.actions(snapshot(), *[changed] * 8, disconnected), [
            "1 join", "tablet-relay: Wi-Fi join refused", "9 ifconfig en2 up", "9 join",
        ])


if __name__ == "__main__":
    unittest.main()
