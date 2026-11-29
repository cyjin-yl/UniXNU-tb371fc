#!/usr/bin/env python3
"""Apply the precise fileset protection patch and test its actual extracted C.

The input tree is read-only. The output contains one source overlay, a generated
host fixture, compiler logs and a receipt; no kernel is linked or executed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("osfmk/arm64/arm_vm_init.c")
ASSERT_HEADER = Path("osfmk/kern/assert.h")
PINS = {
    "source": "c8b7760743aea9a8f72897a2053fb96658fd3a2effc328eaaa0a086714f3702e",
    "assert_header": "a3f21d07d49c9e0671377c0ddb13dc590b16b5303b95a820d3baaa6b53b84705",
    "patch": "b196893e99516cab060be99eb8342daccfc282fc38bf1d17c948fd00e371ecb7",
    "patched_source": "a0fb84ffc1cc81bea4c248c699de1d4b9cc6979728a9d183f52308eb4114a6f5",
}
PATCH = ROOT / "patches/xnu-fileset-prelink-finalize.patch"
FIXTURE = ROOT / "tests/route_a_fileset_vm/test_finalize_ranges.c"
MODES = ((0, "compile_time_disabled"), (1, "runtime_disabled"), (2, "enabled"))


class VMTestError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise VMTestError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected):
    require(path.is_file(), "required source input is not a regular file: " + str(path))
    data = path.read_bytes()
    require(digest(data) == expected, "source identity differs: " + str(path))
    return data


def definitions(source, name):
    """Return complete logical #define lines, including their real continuations."""
    lines = source.splitlines(keepends=True)
    result = []
    index = 0
    pattern = re.compile(r"^#define[ \t]+" + re.escape(name) + r"\(")
    while index < len(lines):
        if not pattern.match(lines[index]):
            index += 1
            continue
        block = [lines[index]]
        while block[-1].rstrip("\r\n").endswith("\\"):
            index += 1
            require(index < len(lines), "unterminated source macro: " + name)
            block.append(lines[index])
        result.append("".join(block))
        index += 1
    return result


def extract_function(source):
    marker = "static void\narm_vm_prot_finalize_prelink_text(void)\n{"
    require(source.count(marker) == 1, "patched production helper is absent or ambiguous")
    first = source.index(marker)
    last = source.find("\n}\n", first)
    require(last >= 0, "production helper has no complete end")
    return source[first:last + 3]


def assertion_scaffold(source):
    release = definitions(source, "release_assert")
    ordinary = definitions(source, "assert")
    enabled = definitions(source, "mach_assert_enabled_expr")
    require(len(release) == 1 and len(ordinary) == 2 and len(enabled) == 2,
            "pinned assertion header structure differs")
    # Only the trap and runtime policy are host adapters. All three conditional
    # macros below come from the actual pinned kernel header, without rewriting.
    scaffold = (
        "#define mach_assert_abort(ex) helper_assert(ex)\n"
        "#define mach_assert_enabled() (TEST_ASSERT_MODE == 2)\n"
        + release[0]
        + "\n#if TEST_ASSERT_MODE == 0\n"
        + ordinary[1]
        + "#else\n"
        + enabled[0]
        + ordinary[0]
        + "#endif\n"
    )
    return scaffold, dict(release_assert=digest(release[0].encode()),
                          assert_enabled=digest(ordinary[0].encode()),
                          assert_disabled=digest(ordinary[1].encode()),
                          mach_assert_enabled_expr=digest(enabled[0].encode()))


def run(prepared_root, output, cc="cc", sanitize=False):
    prepared_root = Path(prepared_root).resolve()
    output = Path(output).resolve()
    require(not output.is_relative_to(prepared_root), "output must not modify the prepared input tree")
    require(not output.is_relative_to(ROOT), "output must be outside the source repository")
    require(not output.exists(), "output directory already exists")
    original = pinned(prepared_root / SOURCE, PINS["source"])
    assertion_header = pinned(prepared_root / ASSERT_HEADER, PINS["assert_header"])
    patch = pinned(PATCH, PINS["patch"])
    require(shutil.which("patch") is not None, "a patch executable is required")
    compiler = shutil.which(cc)
    require(compiler is not None, "selected host C compiler is unavailable")
    output.mkdir(parents=True)
    report = dict(schema="fileset-prelink-host-v1", status="running",
                  original_source_sha256=digest(original),
                  assert_header_sha256=digest(assertion_header),
                  patch_sha256=digest(patch),
                  native_compiled=False, native_executed=False,
                  ordinary_assertion_modes=[])

    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")

    def command(argv, label, env=None):
        started = time.monotonic()
        result = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=45)
        (output / (label + ".stdout")).write_text(result.stdout)
        (output / (label + ".stderr")).write_text(result.stderr)
        record = dict(argv=argv, returncode=result.returncode,
                      elapsed_seconds=time.monotonic() - started)
        require(result.returncode == 0, label + " failed; retained stdout/stderr contain the actual result")
        return result, record

    save()
    try:
        overlay_root = output / "overlay"
        overlay = overlay_root / SOURCE
        overlay.parent.mkdir(parents=True)
        overlay.write_bytes(original)
        _, report["patch_command"] = command(
            ["patch", "--batch", "--fuzz=0", "-p1", "-d", str(overlay_root), "-i", str(PATCH)], "patch")
        patched = pinned(overlay, PINS["patched_source"])
        helper = extract_function(patched.decode())
        scaffold, macro_pins = assertion_scaffold(assertion_header.decode())
        fixture = FIXTURE.read_text()
        for marker in ("/* ROUTE_A_PRODUCTION_HELPER */", "/* ROUTE_A_ASSERT_MACROS */"):
            require(fixture.count(marker) == 1, "fixture must have one production-source insertion point")
        require("arm_vm_prot_finalize_prelink_text(void)" not in fixture,
                "fixture must not contain a second implementation")
        generated = fixture.replace("/* ROUTE_A_PRODUCTION_HELPER */", helper)
        generated = generated.replace("/* ROUTE_A_ASSERT_MACROS */", scaffold)
        source = output / "test-finalize-ranges.c"
        source.write_text(generated)
        report.update(patched_source_sha256=digest(patched),
                      production_function_sha256=digest(helper.encode()),
                      production_assertion_macro_sha256=macro_pins,
                      fixture_sha256=digest(FIXTURE.read_bytes()),
                      generated_host_source_sha256=digest(generated.encode()),
                      actual_production_helper_extracted=True,
                      actual_assertion_macros_extracted=True,
                      sanitizers=["address", "undefined"] if sanitize else [],
                      leak_sanitizer="disabled for the host fixture" if sanitize else "not selected")
        save()
        for mode, name in MODES:
            executable = output / ("test-finalize-ranges-" + str(mode))
            argv = [compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror"]
            if sanitize:
                argv += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            argv += ["-DTEST_ASSERT_MODE=" + str(mode), str(source), "-o", str(executable)]
            _, compile_record = command(argv, "compile-" + str(mode))
            env = os.environ.copy()
            if sanitize:
                env["ASAN_OPTIONS"] = "detect_leaks=0"
            result, execute_record = command([str(executable)], "test-" + str(mode), env)
            checks = json.loads(result.stdout)
            require(checks["passed"] and checks["named_case_count"] == 19
                    and checks["page_set_scenarios"] == 73656,
                    "host fixture did not complete its declared coverage")
            report["ordinary_assertion_modes"].append(
                dict(mode=name, compile=compile_record, execute=execute_record, checks=checks))
            save()
        report.update(status="passed", passed=True,
                      named_cases_per_mode=19, bounded_page_set_scenarios_per_mode=73656)
    except BaseException as error:
        report.update(status="failed", passed=False, error=type(error).__name__ + ": " + str(error))
        raise
    finally:
        report["protected_inputs_unchanged"] = (
            (prepared_root / SOURCE).read_bytes() == original
            and (prepared_root / ASSERT_HEADER).read_bytes() == assertion_header)
        if not report["protected_inputs_unchanged"]:
            report.update(status="failed", passed=False, error="protected source input changed")
        save()
    require(report["protected_inputs_unchanged"], "protected source input changed")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared-source-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args(argv)
    report = run(args.prepared_source_root, args.output, args.cc, args.sanitize)
    print(json.dumps({key: report[key] for key in
                      ("status", "passed", "patched_source_sha256", "protected_inputs_unchanged",
                       "native_compiled", "native_executed")}, indent=2))


if __name__ == "__main__":
    main()
