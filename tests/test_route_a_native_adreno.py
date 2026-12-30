"""The A650 driver increment: compile commands and link order only; nothing is built or run."""
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import route_a_native_adreno as N


class NativeAdreno(unittest.TestCase):
    def test_unit_uses_the_recorded_command_and_only_adds_headers(self):
        record = dict(file="/board.cpp", arguments=["/clang", "-DXNU_TARGET_OS_OSX", "-c", "/board.cpp", "-o", "board.o"])
        argv = N.unit_command(record, "/driver.cpp", "/out/driver.o", ["/headers"])
        self.assertEqual(argv, ["/clang", "-DXNU_TARGET_OS_OSX", "-c", "/driver.cpp", "-o", "/out/driver.o", "-w", "-I/headers"])
        record["arguments"] += ["-o", "second.o"]
        with self.assertRaises(N.crypto.BuildError):
            N.unit_command(record, "/driver.cpp", "/out/driver.o", [])

    def test_every_driver_unit_is_present_once(self):
        names = [path.name for path in N.sources(ROOT)]
        self.assertEqual(len(names), len(set(names)))
        for name in ("NativeAdrenoSubmit.cpp", "ArmSmmu4KContext.c", "GpuProbe.cpp", "GpuN2Test.cpp", "RouteAGlue.c"):
            self.assertIn(name, names)

    def test_relink_rejects_a_missing_or_extra_driver_object(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, kernel = Path(directory) / "rows", Path(directory) / "kernel"
            kernel.write_bytes(b"")
            objects = [dict(path=f"/x/{name}.adreno.o") for name in ("unit", "sqe", "encoder")]
            source = dict(native_adreno=dict(units={"unit.c": dict(object=objects[0])}, sqe=dict(object=objects[1]),
                                             encoder=dict(object=objects[2])),
                          native_adreno_kernel={}, link=dict(filelist=dict(path=str(rows))), kernel=dict(path=str(kernel)))
            paths = ["/x/other.o", *(item["path"] for item in objects)]
            with unittest.mock.patch.object(N, "kernel_contract", return_value={}):
                rows.write_text("\n".join(paths) + "\n")
                N.verify(source, lambda record: None)
                # A kernel for the tablet has one object more, and losing it is caught too.
                board = dict(source, native_adreno=dict(source["native_adreno"], board=dict(object=dict(path="/x/board.adreno.o"))))
                with self.assertRaises(N.crypto.BuildError):
                    N.verify(board, lambda record: None)
                rows.write_text("\n".join([*paths, "/x/board.adreno.o"]) + "\n")
                N.verify(board, lambda record: None)
                for changed in (paths[:-1], [*paths, "/x/foreign.adreno.o"]):
                    rows.write_text("\n".join(changed) + "\n")
                    with self.assertRaises(N.crypto.BuildError):
                        N.verify(source, lambda record: None)


if __name__ == "__main__":
    unittest.main()
