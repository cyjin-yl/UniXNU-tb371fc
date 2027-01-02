# QCA6390 passive LE scan startup

Use the normal `tb371fc-bluetooth=1` configuration. This path applies to chip `0x400a0200`, ROM `0x0200`. The controller requires an initialized random address even for a passive legacy scan with `Own_Address_Type=0x01`. See Bluetooth Core Vol 4 Part E §§4.1, 7.8.4, 7.8.10–11 and Vol 6 Part B §1.3.2.2. The [peripherals plan](ROUTE_A_MACOS_PERIPHERALS_PLAN.md) records the hardware observations.

After a successful host Reset the driver follows the serialized startup sequence. It checks the LE Set Random Address support bit in Read Local Supported Commands and compares a fresh non-resolvable private address (NRPA) with the existing Read BD_ADDR response as each byte passes. The candidate uses XNU `read_random`, clears the high two bits and excludes all-zero and all-one random fields. A collision, missing prerequisite, host address setup, overlapping commands or another LE role leaves the host in control.

After successful passive `200b` with random address and filter policy zero, the next valid `200c` enable can trigger one driver `2005`. The driver waits for credit, sends the address, consumes its own completion and waits for renewed credit before forwarding the original enable. The host receives the controller's actual response to its request even if `2005` was rejected. A transport failure or two-second timeout fails the write and requests controller setup on the next open. The driver clears its temporary address bytes after use. A new successful host Reset starts a fresh opportunity.

## Read-only check

Read immediately after the first scan attempt. The history contains 256 entries across opens. Each timestamp is in milliseconds since boot.

```sh
sysctl -B 65536 -n kern.tb_bt_hci | grep -E \
'^total=| (open|close|silence|tx_error|wake_error|address_timeout)( |$)| op=(0000|0c03|2005|200b|200c) | event=10 | credit=0( |$)'
```

Check the order `200b` completion, `2005` submission and completion marked `driver=1`, then `200c` submission and completion. For each completion inspect the raw `status` and `credit`. An unmarked `2005` belongs to the host. The trace omits both addresses. Successful scan enable, actual report delivery and continued daemon uptime are separate observations. The `reports` and `ext_reports` counters accumulate across opens.

## Offline regression

Run `python3 -m unittest discover -s tests -p test_route_a_qca_bluetooth.py` on the CPU test job. The callback harness uses synthetic payloads in the observed startup opcode order. It exercises split writes, a concurrent writer and receiver, unrelated events, address conflicts, zero credit, rejection, transport errors and reopening. It uses neither firmware nor device identifiers from the tablet.
