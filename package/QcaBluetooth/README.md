# Bluetooth of the QCA6390 for macOS

Boot-arg `tb371fc-bluetooth=1`. [Tablet and QEMU results](../../docs/ROUTE_A_MACOS_PERIPHERALS_PLAN.md).

macOS's `bluetoothd` is the Bluetooth stack here, unchanged. It normally looks for Apple's own chips, but it can also use a controller on a serial line. The environment variable `BT_HCI_TRANSPORT` of its launchd job says so:

    H4:POSIX:/dev/cu.BLTH,3000000

These are the packet format (others that it knows: `H5`, `H4BC`, `H4DS`, `USB`, `PCIE`), the driver (`POSIX` is a device file; without this part `bluetoothd` says "HCI Driver could not be matched"), and the driver's arguments: device and speed. `bluetoothd` opens the device for up to 15 seconds, makes it raw with the usual terminal requests and then reads, writes and selects. It only takes speeds from a fixed list, without the chip's 3.2 Mbaud; the device ignores the number.

Before it opens the device, `bluetoothd` starts the chip. Which way depends on where it takes the chip to be:

- In a virtual machine (`kern.hv_vmm_present`, the device tree's `/defaults/vmm-present`) it does not start any.
- With an I/O Registry service named `BLTH`, the name that Apple's own serial driver gives the line, the chip is on a UART. `BluetoothPort.cpp` makes that entry.
- With neither, the chip is a PCIe one: `bluetoothd` asks for Apple's firmware image, fails after ten seconds ("Unable to get firmware image file buffer") and begins again, for ever. The boot-arg `bt-transport-override=3` is another way to say UART.

A chip on a UART is started by Apple's `/usr/sbin/BlueTool` (job `com.apple.BlueTool`), which runs a list of its own commands. A model can bring its own list as `/etc/bluetool/MODEL.boot.script`; ours is `boot.script`, which has nothing to do, as the driver has started the chip before it offers the device.

The kernel side of the stack is Apple's as well: `bluetoothd` does not start before it finds an `IOBluetoothHCIController`, so the kernel collection needs the roots `com.apple.iokit.IOBluetoothFamily` and, for keyboards and mice, `com.apple.driver.IOBluetoothHIDDriver`. `IOUSBHostFamily` comes along.

To see what it does: `log show --last 5m --info --debug --style compact --predicate 'process == "bluetoothd"'`.

| File | |
|---|---|
| `Controller.c` | The bring-up after Linux's `hci_qca.c` and `btqca.c`: 3.2 Mbaud, version, patch, configuration, log off, reset, address. Runs on the host as well: `tests/test_route_a_qca_bluetooth.py` |
| `BluetoothHost.c` | Supplies, clock, pins and serial engine 6, and the device `/dev/cu.BLTH` |
| `BluetoothPort.cpp` | The I/O Registry service `BLTH` |
| `boot.script` | BlueTool's list for this chip |

Files on the root volume, below `/usr/local/share/firmware`: `qca/htbtfw20.tlv` and `qca/htnv20.bin` from linux-firmware, and `lenovo/tb371fc/bt-address.txt` with the tablet's own address (`12:34:56:78:9a:bc`). The address is the user's: it stays out of the repository and out of the log. Without it the chip has the address of the configuration file, the same as every other chip.

For QEMU, `scripts/route_a_first_light/bluetooth_model.py` is the chip at the other end of the serial engine: `-global qcom-sm8250-geni-hs.enabled-reference=on` and a second `-serial unix:PATH,server=on,wait=off`.

Not there yet: the engine's interrupt (a thread looks every millisecond while something is said, every 5 ms otherwise, every 100 ms with the device closed; the line's flow control keeps what waits), and the chip's sleep between packets, which needs wake-up bytes that `bluetoothd` does not send. The bring-up switches that sleep off.

`bluetoothd` stops without a message if the root lacks `/usr/libexec/security-checksystem`: the first keychain search of any program waits until
`systemkeychain` has run that script, for ever if it cannot. `security dump-keychain` stops at the same place, which tells this from a fault here.

## Tablet LE scan startup

On 2027-01-02 the `owner-smc-01` kernel and the full macOS 27.3 Wi-Fi
root loaded the QCA6390 patch for chip `0x400a0200`, ROM `0x200`. The
serial device existed, `security-checksystem` was executable and launchd
reported the H4 POSIX transport above. `system_profiler` sampled UART
in the off state, with firmware `v0 c0`. Its chipset label was `BCM_4350C2`.
Use the controller's own version response for chip identification.

The launchd run count rose from 95 to 143 with last exit code 1.
The daemon moved the LE scan from idle to starting, reported status 718
at location 3 with inner status 65535 and restarted with reason 718.
An unsupported `BT_VSC_OLYMPIC_SET_RETAIN_LE_SCAN_DUPLICATES_ON_START`
was also logged. Determining which command or local validation caused
the restart requires an HCI command and completion trace. Avoid collecting
device addresses, advertising contents or pairing material.
