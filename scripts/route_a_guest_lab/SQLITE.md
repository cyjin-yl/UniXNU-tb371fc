# SQLite process benchmark on the TB371FC console

Use a dedicated cloud build of qemu-tb371fc and its model_only.py. The runner starts
a fresh 8-vCPU, 8 GiB TCG model, CPU A650 backend, no host devices. It stops its own
QEMU process after collecting the results. Booting from a state snapshot and logging
in to a desktop are outside this test. Keep images, jobs and output directories private.

The macOS input is a local 26C5035r packed Image at 0x1c0000000 with GENI serial,
the r16 root and its shell prompt. It needs bash, uname, sw_vers and /usr/bin/sqlite3.
The restore disk alone lacks the CLI. The lab's r11.sh includes it from the installed
system overlay. Use the matching dyld cache. Never boot this packed layout on hardware.

For an existing lab image, run from this script directory with an unused output path.

```sh
python3 sqlite_bench.py --order ABBA run --guard "$LAB/qemu/tb371fc/scripts/model_only.py" \
  --qemu "$LAB/qbuild/qemu-system-aarch64" --image "$PACKED" --output "$PRIVATE/interactive"
```

To measure interactive startup with a fast console, add `--line-input` to the run
command. It writes one generated line per shell prompt. The transport still passes
through QEMU's emulated GENI FIFO. Use it on consoles that can accept a whole line.
The Linux control was exercised on the board model. Darwin still needs a guest run.
Byte pacing remains the default. If a command stalls, retry on a fresh boot without
the flag. The runner never resends SQL or switches transport during a measurement.
Preinstalled `--job` inputs cannot be combined with `--line-input`.

For cold starts, avoid typing the SQL over the UART. Generate a job per plan, pass it
to make_launchd_root.py as its single --script argument instead of the empty lab job,
and repack with the same build settings. Keep the script for verification at launch.

```sh
python3 sqlite_bench.py --order B job > "$PRIVATE/b.sh"
# After building the corresponding packed image
python3 sqlite_bench.py --order B run --guard "$LAB/qemu/tb371fc/scripts/model_only.py" \
  --qemu "$LAB/qbuild/qemu-system-aarch64" --job "$PRIVATE/b.sh" \
  --image "$PACKED_B" --output "$PRIVATE/b1"
```

Repeat for A. Alternate A/B and B/A boots. Compare the first result of each independent boot.
For a Linux control, use `job --linux` with the same order, run that script from init under
Bash, and give `run` the Linux Image plus `--initrd FILE`. The Linux console must have
/usr/bin/uname and /usr/bin/sqlite3. An interactive Linux control needs the same
`route-a# ` prompt. The two OS modes reject each other's identity lines.

A runs correlated sums. B groups the ledger once and left joins its balances to all
accounts. Each command starts a new CLI, creates 256 accounts and 16,384 rows in memory,
and must return exactly one checked row with status zero. An independent version query
runs after the timed commands. Changes here measure a query plan on this workload.

- `command_ns` spans receipt of the start line to receipt of the checked result after
  the CLI has exited. It includes shell and serial overhead.
- `from_launch_ns` starts immediately before starting the guard. This includes boot
  and, in interactive mode, prompt waits and command delivery.
- `first_prompt_ns` measures launch to first prompt on interactive boots. Subtract
  this from the first `from_launch_ns` to include the shell setup and first query
  without kernel startup. Keep `interactive` (20 ms pacing), `interactive-line`
  and `job` results separate. Faster input alone changes no SQLite execution plan.
- Both use host monotonic time. The guest clock is instruction-1ns on macOS and
  host-virtual on Linux. Keep results separate. No score is emitted for a failed run.
