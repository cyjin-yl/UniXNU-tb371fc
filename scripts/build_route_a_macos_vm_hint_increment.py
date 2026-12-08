#!/usr/bin/env python3
"""Compose a strict cumulative macOS VM-hint build from three immutable receipts.

This is a receipt adapter, not a compilation or proof replay. Actual compiler
and linker exit 0/reaping are independently required and all object/blob inputs
must retain identities when the downstream native linker consumes the result.
"""
import argparse
import copy
import json
from pathlib import Path

from build_route_a_macos_startup import crypto, macos
from verify_route_a_macos_vm_hint import (
    SOURCE_SHA, PATCH_SHA, DERIVED_SHA, RECIPE_SHA, OBJECT_SHA,
    QEMU_SNAPSHOT_SHA, replay_patch, validate_snapshot
)

def create(startup_path, compiler_path, link_path, output):
    startup_path=startup_path.resolve()
    compiler_path=compiler_path.resolve()
    link_path=link_path.resolve()
    s=json.loads(startup_path.read_text())
    c=json.loads(compiler_path.read_text())
    l=json.loads(link_path.read_text())
    crypto.require(s["schema"]=="route-a-macos-corecrypto-build-v1" and
        s["build_kind"]=="retained-startup-and-amfi-stack-increment" and
        s["build_verified"] is True and s["compiled_translation_units"]==2 and
        s["input_recheck"]["unchanged"], "prior macOS OSKext/stack build not admitted")
    crypto.require(c["status"]=="object_compiled" and
        c["input_recheck"]["unchanged"] and c["real_compiler_executed"] is True and
        c["predeclared_dependencies"]==374 and
        c["dependencies"]["input_count"]==374, "VM compile not qualified")
    crypto.require(l["status"]=="linked_sealed" and
        l["build_verified"] is True and l["input_recheck"]["unchanged"] and
        len(l["commands"])==2 and
        all(x["exit"]==0 and x["reaped"] and x["group_absent_after_wait"]
            for x in l["commands"]), "VM relink not qualified")
    assert l["arm_vm_init"]["replacement"]==c["object"]
    assert l["arm_vm_init"]["source"]==c["source"]
    assert l["arm_vm_init"]["patch"]==c["patch"]
    assert l["arm_vm_init"]["derived"]==c["derived"]
    assert l["arm_vm_init"]["recipe"]==c["recipe"]
    assert l["arm_vm_init"]["dependency_count"]==374
    assert l["baseline_report"]==crypto.loader.identity(startup_path)
    assert l["compile_report"]==crypto.loader.identity(compiler_path)
    assert c["source"]["sha256"]==SOURCE_SHA and c["patch"]["sha256"]==PATCH_SHA
    assert c["derived"]["sha256"]==DERIVED_SHA and c["recipe"]["sha256"]==RECIPE_SHA
    assert c["compiler"]["sha256"]==crypto.PINS["compiler"]
    assert c["object"]["sha256"]==OBJECT_SHA
    validate_snapshot(c["qemu_snapshot_validation"])
    crypto.require(replay_patch(Path(c["source"]["path"]).read_bytes(),
        Path(c["patch"]["path"]).read_bytes())==Path(c["derived"]["path"]).read_bytes(),
        "actual source does not replay unique VM hint hunk")

    out=crypto.fresh(output)
    journal=crypto.Journal(out)
    report=copy.deepcopy(s)
    inputs={x["path"]:x for x in s["inputs"]}
    def add(record, *, tool=False):
        current=journal.protect(record["path"],tool=tool)
        crypto.require(all(current[k]==record[k] for k in ("size","sha256")),
                       "input already changed: "+record["path"])
        before=inputs.setdefault(current["path"],current)
        crypto.require(before==current,"conflicting input record: "+current["path"])
        return current
    try:
        for file in (startup_path,compiler_path,link_path):
            add(crypto.loader.identity(file))
        for x in (c["source"],c["patch"],c["derived"],c["recipe"],
                  c["object"],c["preflight_dependency_probe"],c["macros"],
                  l["arm_vm_init"]["original"],l["link"]["filelist"],
                  l["link"]["unsealed_kernel"],l["kernel"]):
            add(x)
        add(c["compiler"],tool=True)
        add(l["link_tool"],tool=True)
        # Original compiler depfile was retained, but no undeclared file is
        # admitted after compilers run; the frozen dependency names are bound now.
        depfile=Path(c["dependencies"]["dependency_file"]["path"])
        add(crypto.loader.identity(depfile))
        old_filelist=Path(s["link"]["filelist"]["path"]).read_text().splitlines()
        new_filelist=Path(l["link"]["filelist"]["path"]).read_text().splitlines()
        crypto.require(new_filelist==macos.replace_object(
            old_filelist,"arm_vm_init.o",c["object"]["path"],
            expected=l["arm_vm_init"]["original"]["path"]),
            "VM-only filelist differs from prior unique object list")
        for path in new_filelist:
            current=journal.protect(path)
            record=inputs.setdefault(current["path"],current)
            crypto.require(record==current,"link member bytes changed: "+path)

        snapshot_path=Path(c["qemu_snapshot_validation"]["report"]["path"])
        snapshot=add(crypto.loader.identity(snapshot_path))
        snapshot=crypto.loader.identity(snapshot_path)
        assert snapshot["sha256"]==QEMU_SNAPSHOT_SHA
        nmcommands=[x["argv"] for x in l["commands"] if len(x["argv"])>2 and x["argv"][1]=="-u"]
        assert len(nmcommands)==1
        add(crypto.loader.platform_link.tool_identity(Path(nmcommands[0][0])),tool=True)
        report.update(build_kind="retained-startup-stack-and-vm-hint-increment",
            compiled_translation_units=3,
            status="provider_built_linked_loaded",
            build_verified=True, link=l["link"], kernel=l["kernel"], seal=l["seal"],
            retained_startup_kernel=l["retained_startup_kernel"],
            amfi_stack_kernel=l["amfi_stack_kernel"],
            pacga_runtime=l["pacga_runtime"], loaded_image=None, loader_report=None,
            undefined_symbol_count=0, os_boot_verified=False,
            apple_userspace_verified=False, physical_device_boot_verified=False,
            kernel_boot_verified=False,
            qualification_scope="cumulative 3 real C/C++ translation units: prior OSKext/stack + this VM hint; no guest execution")
        report["vm_hint_increment"]={
            "scope":"real single-object VM hint C compile and relink, not guest execution",
            "original_source":c["source"],"patch":c["patch"],
            "derived_source":c["derived"],"recipe":c["recipe"],"compiler":c["compiler"],
            "object":c["object"],"original_object":l["arm_vm_init"]["original"],
            "source_report":crypto.loader.identity(startup_path),
            "compile_report":crypto.loader.identity(compiler_path),
            "link_report":crypto.loader.identity(link_path),
            "qemu_snapshot_report":snapshot,
            "snapshot_validation":c["qemu_snapshot_validation"],
            "original_filelist":s["link"]["filelist"],
            "link_filelist":l["link"]["filelist"],
            "prior_compiled_units":2,
            "new_compiled_units":1,
        }
        report["commands"]=[*s["commands"],*c["commands"],*l["commands"]]
        report["inputs"]=list(inputs.values())
        report["input_recheck"]=dict(
            unchanged=bool(s["input_recheck"]["unchanged"] and
                           c["input_recheck"]["unchanged"] and
                           l["input_recheck"]["unchanged"] and
                           journal.recheck()["unchanged"]),
            sources=[crypto.loader.identity(startup_path),
                     crypto.loader.identity(compiler_path),
                     crypto.loader.identity(link_path)],
            checked_file_count=len(inputs))
        assert report["input_recheck"]["unchanged"]
        from verify_route_a_macos_vm_hint import verify_vm_hint_increment
        def checked(record):
            actual=journal.protect(record["path"],tool=record.get("kind")=="tool")
            assert actual==record
            return actual
        verification=verify_vm_hint_increment(report,checked)
        report["vm_hint_increment"]["verification"]=verification
        report["vm_hint_increment"]["output_report_scope"]="composed receipts; the next fileset linker independently validates all original identities"
        crypto.save(out/"report.json",report)
        return out/"report.json"
    except BaseException as exc:
        # Evidence may be partial; never overwrite prior historical receipt.
        import traceback
        crypto.save(out/"failed-composition.json",dict(error=f"{type(exc).__name__}: {exc}",
            traceback=traceback.format_exc(),
            source_reports=[str(startup_path),str(compiler_path),str(link_path)],
            actually_compiled=False,actually_linked=False))
        raise

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--startup-report",type=Path,required=True)
    ap.add_argument("--compile-report",type=Path,required=True)
    ap.add_argument("--link-report",type=Path,required=True)
    ap.add_argument("--output",type=Path,required=True)
    a=ap.parse_args()
    print(json.dumps({"composed_report":str(create(
        a.startup_report,a.compile_report,a.link_report,a.output))}))
if __name__=="__main__":
    main()
