"""Verify the single-object macOS VM contiguous-hint increment in a chained build.

The original Apple source, patch and generated C, Clang-24 object, actual
compile/link receipts, and preexisting OSKext/stack objects are independently
identified. No C or guest execution is implied by this verifier.
"""
from pathlib import Path
import difflib
import json

SOURCE_SHA = "eb7e453b45e89639ba23828b15b3f020ce83e538d8d7d12a90c9d6d24d8b160f"
PATCH_SHA = "85f54cc617a6002b265935951eb91b73a016247e51ce0ce9e3a2c74607506c14"
DERIVED_SHA = "830c6b2a381686ea0e4f99f9a2884caa0fc0019dee9fd6fbb0f30cf749f3e54a"
RECIPE_SHA = "865750a1185efbfee2eec8d482cc3aaea9ad037bbcbd70d5bbd7c3818858efe7"
OBJECT_SHA = "f5f78dbd388deb64d96a04ca7dba9fc1810894e1e84f4ae845dadd7ff8affbb6"
QEMU_SNAPSHOT_SHA = "9664b043964066a591201fab89c049e282ef7f34c2be144d33ff5290ebf86521"
EXPECTED_PATCH_NAME = "patches/route-a-macos-vm-no-hint-before-activation.patch"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def replay_patch(original: bytes, patch: bytes) -> bytes:
    """Apply a single exact-source unified hunk, with no fuzzy matching."""
    import hashlib
    require(hashlib.sha256(patch).hexdigest()==PATCH_SHA,
            "VM hint patch SHA-256 differs from pinned source change")
    source = original.decode("utf-8").splitlines(keepends=True)
    lines = patch.decode("utf-8").splitlines(keepends=True)
    require(len(lines) >= 4 and lines[:2] == [
        "--- a/osfmk/arm64/arm_vm_init.c\n",
        "+++ b/osfmk/arm64/arm_vm_init.c\n"], "unexpected VM source path")
    import re
    head = re.fullmatch(r"@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n", lines[2])
    require(head is not None and lines[2].startswith("@@ -1764,"),
            "VM hint patch is not the reviewed source hunk")
    left_start, left_count, right_start, right_count = map(int, head.groups())
    require(left_start == right_start, "VM hint hunk shifted")
    before, after = [], []
    for line in lines[3:]:
        require(line[:1] in (" ","+","-") and line.endswith("\n"),
                "invalid VM hint patch line")
        if line[0] in (" ","-"):
            before.append(line[1:])
        if line[0] in (" ","+"):
            after.append(line[1:])
    require((len(before),len(after))==(left_count,right_count),
            "VM hint patch line counts differ")
    at = left_start-1
    require(source[at:at+left_count]==before,
            "VM hint patch source/context bytes differ")
    updated = source[:at]+after+source[at+left_count:]
    result = "".join(updated).encode("utf-8")
    expected = "".join(difflib.unified_diff(source,updated,
        fromfile="a/osfmk/arm64/arm_vm_init.c",
        tofile="b/osfmk/arm64/arm_vm_init.c",n=3)).encode("utf-8")
    require(expected==patch,"VM hint patch differs from unique computed change")
    return result


def hint_policy(start:int, end:int, native_start:int, native_end:int,
                page:int, *, group:int=65536) -> bool:
    """Pure expected hint coverage; only whole groups inside native overlap."""
    require(0 <= start < end and 0 <= native_start < native_end and
            group == 65536 and page % 4096 == 0, "invalid VM range")
    lo=max(start,native_start)
    hi=min(end,native_end)
    return lo <= page < hi and page//group*group >= lo and (page//group+1)*group <= hi


def early_hint_policy(start:int, end:int, native_start:int, native_end:int,
                      page:int) -> bool:
    """The new initial native mapping suppresses hints if ranges overlap."""
    overlap=(start<native_end and native_start<end)
    return (not overlap) and hint_policy(start,end,native_start,native_end,page)


def validate_snapshot(snapshot):
    require(snapshot.get("page_count")==3512 and
            snapshot.get("hinted_pages")==400 and
            snapshot.get("hinted_groups")==25 and
            snapshot.get("hintless_pages")==3112 and
            snapshot.get("matches") is True and
            snapshot.get("report",{}).get("sha256")==QEMU_SNAPSHOT_SHA,
            "real VM snapshot 3512-page hint distribution differs")
    # Includes 4 KiB head and 64 KiB groups in the old native __TEXT.
    pre_start,pre_end=[int(x,16) for x in snapshot["prelink_range"]]
    nat_start,nat_end=[int(x,16) for x in snapshot["native_text_range"]]
    observed=[hint_policy(pre_start,pre_end,nat_start,nat_end,page)
              for page in range(pre_start,pre_end,4096)]
    require(len(observed)==3512 and sum(observed)==400 and
            sum(not x for x in observed)==3112,
            "original VM hint policy diverges from QEMU failure witness")
    future=[early_hint_policy(pre_start,pre_end,nat_start,nat_end,page)
            for page in range(pre_start,pre_end,4096)]
    require(sum(future)==0,
            "initial mapping would retain a hinted group in overlapping fileset")


def _identity(record, checked):
    require(isinstance(record,dict) and set(("path","size","sha256"))<=set(record),
            "invalid VM input identity")
    return checked(record)


def verify_vm_hint_increment(source, checked):
    """Consumer-side admission from an actual chained link, never from labels."""
    from build_route_a_macos_startup import macos, crypto
    vm=source.get("vm_hint_increment")
    require(isinstance(vm,dict) and
            source.get("build_kind")=="retained-startup-stack-and-vm-hint-increment" and
            source.get("compiled_translation_units")==3,
            "VM hint increment absent or chain has wrong translation unit count")
    require(source.get("amfi_stack") is not None and
            source.get("retained_startup") is not None,
            "VM hint increment did not retain OSKext and AMFI stack")
    for key in ("original_source","patch","derived_source","recipe","compiler",
                "object","original_object","source_report","compile_report",
                "link_report","qemu_snapshot_report"):
        require(key in vm,"VM hint receipt missing required input: "+key)
        _identity(vm[key],checked)
    import hashlib
    digest=lambda b:hashlib.sha256(b).hexdigest()
    original=Path(vm["original_source"]["path"]).read_bytes()
    patch=Path(vm["patch"]["path"]).read_bytes()
    derived=Path(vm["derived_source"]["path"]).read_bytes()
    require(digest(original)==SOURCE_SHA and
            digest(patch)==PATCH_SHA and
            digest(derived)==DERIVED_SHA and
            replay_patch(original,patch)==derived,
            "VM hint patch, original and derived source don't reproduce")
    require(Path(vm["patch"]["path"]).name==Path(EXPECTED_PATCH_NAME).name,
            "VM hint patch path differs")
    require(vm["recipe"]["sha256"]==RECIPE_SHA and
            vm["object"]["sha256"]==OBJECT_SHA and
            vm["compiler"]["sha256"]==crypto.PINS["compiler"],
            "original VM recipe, Clang or real object identity changed")
    validate_snapshot(vm["snapshot_validation"])

    compile_report=json.loads(Path(vm["compile_report"]["path"]).read_text())
    require(compile_report.get("status")=="object_compiled" and
            compile_report.get("real_compiler_executed") is True and
            compile_report.get("input_recheck",{}).get("unchanged") and
            compile_report.get("predeclared_dependencies")==374 and
            compile_report.get("dependencies",{}).get("input_count")==374 and
            compile_report.get("object")==vm["object"],
            "VM Clang24 compiler/dependency receipt differs")
    actual_commands=compile_report["commands"]
    require(len(actual_commands)==2 and
            all(c.get("exit")==0 and c.get("reaped") is True and
                c.get("group_absent_after_wait") is True for c in actual_commands),
            "VM compiler did not exit cleanly")
    argv=actual_commands[-1]["argv"]
    recipe=json.loads(Path(vm["recipe"]["path"]).read_text().strip().rstrip(","))
    require(recipe["file"]==vm["original_source"]["path"] and
            recipe["output"]=="arm_vm_init.o" and
            recipe["directory"]==actual_commands[-1]["cwd"] and
            vm["derived_source"]["path"] in argv and
            argv.count(vm["derived_source"]["path"])==1 and
            argv.count("-o")==1 and
            argv[argv.index("-o")+1]==vm["object"]["path"] and
            "-mcpu=generic" in argv and
            "--no-default-config" in argv,
            "VM compiler did not execute the exact modified macOS recipe")
    link_report=json.loads(Path(vm["link_report"]["path"]).read_text())
    require(link_report.get("status")=="linked_sealed" and
            link_report.get("build_verified") is True and
            link_report.get("input_recheck",{}).get("unchanged") and
            link_report["arm_vm_init"]["original"]==vm["original_object"] and
            link_report["arm_vm_init"]["replacement"]==vm["object"] and
            link_report["link"]==source["link"] and
            link_report["kernel"]==source["kernel"],
            "VM single-object real link receipt is not current kernel")
    require(len(link_report["commands"])==2 and
            all(c.get("exit")==0 and c.get("reaped") is True and
                c.get("group_absent_after_wait") is True for c in link_report["commands"]),
            "VM kernel link or undefined-symbol command did not finish cleanly")
    pre=json.loads(Path(vm["source_report"]["path"]).read_text())
    require(pre.get("build_verified") is True and pre.get("input_recheck",{}).get("unchanged") and
            pre.get("build_kind")=="retained-startup-and-amfi-stack-increment",
            "prior genuine macOS OSKext/stack build receipt differs")
    old_rows=Path(pre["link"]["filelist"]["path"]).read_text().splitlines()
    require([path for path in old_rows if Path(path).name=="arm_vm_init.o"]==
            [vm["original_object"]["path"]],"original VM object not unique")
    new_rows=Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    expected=macos.replace_object(old_rows,"arm_vm_init.o",
        vm["object"]["path"],expected=vm["original_object"]["path"])
    require(new_rows==expected and
            source["link"]["argv"]==link_report["link"]["argv"] and
            source["link"]["unsealed_kernel"]==link_report["link"]["unsealed_kernel"] and
            source["undefined_symbol_count"]==0,
            "VM final filelist/link/undefined symbol admission diverges")
    # The linker writes full-width VA integers; the composed JSON manifest
    # serializes 64-bit VAs as hexadecimal strings to avoid lossy JavaScript
    # number round-trips. Compare only the canonical, lossless representation.
    same=lambda name: crypto.safe_json(source.get(name)) == crypto.safe_json(link_report.get(name))
    require(all(same(name) for name in ("pacga_runtime",
                    "retained_startup_kernel","amfi_stack_kernel")),
            "VM link lost PACGA, OSKext startup or AMFI stack")
    require(vm.get("scope")=="real single-object VM hint C compile and relink, not guest execution",
            "VM increment overclaims runtime")
    return {"verified":True,"provider_objects_reused":source.get("provider_objects_reused"),
            "vm_object":vm["object"],"snapshot_count":3512,"hinted_pages":400,
            "guest_execution_qualified":False}
