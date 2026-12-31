"""The lists that the guest lab makes for the root builder: services not found, and resources, from authored inputs."""
from collections import Counter
import importlib.util
from pathlib import Path
import plistlib
import tempfile
import unittest



def load(name):
    path = Path(__file__).resolve().parents[1] / f"scripts/route_a_guest_lab/{name}.py"
    spec = importlib.util.spec_from_file_location(f"guest_lab_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tool, lister = load("lost_services"), load("resources")

LOG = """\
2026-01-01 00:00:00.000 Df Dock[20:1a] [com.apple.xpc:connection] [0x10] activating connection: mach=true listener=false peer=false name=org.example.a
2026-01-01 00:00:00.001 Df Dock[20:1b] [com.apple.xpc:connection] [0x20] activating connection: mach=true listener=false peer=false name=org.example.b
2026-01-01 00:00:00.002 Df Finder[21:1c] [com.apple.xpc:connection] [0x10] activating connection: mach=true listener=false peer=false name=org.example.c
2026-01-01 00:00:00.003 Df Dock[20:1a] [com.apple.xpc:connection] [0x10] failed to do a bootstrap look-up: xpc_error=[3: No such process]
2026-01-01 00:00:00.004 Df Finder[21:1c] [com.apple.xpc:connection] [0x10] failed to do a bootstrap look-up: xpc_error=[3: No such process]
""".splitlines()


class LostServices(unittest.TestCase):
    def test_a_failure_gets_the_name_from_the_same_connection_of_the_same_process(self):
        self.assertEqual(tool.lost_services(LOG), {"org.example.a": Counter(Dock=1), "org.example.c": Counter(Finder=1)})

    def test_the_offering_plist_is_found_and_a_broken_one_is_passed_over(self):
        with tempfile.TemporaryDirectory() as directory:
            jobs = Path(directory) / "LaunchDaemons"
            jobs.mkdir()
            (jobs / "a.plist").write_bytes(plistlib.dumps({"ProgramArguments": ["/usr/libexec/a", "-x"], "MachServices": {"org.example.a": True}}))
            (jobs / "broken.plist").write_text("<?xml broken")
            self.assertEqual(tool.offers(Path(directory)), {"org.example.a": ("LaunchDaemons/a.plist", "/usr/libexec/a")})

    def test_programs_among_the_resources_are_left_to_the_root_builder(self):
        with tempfile.TemporaryDirectory() as overlay:
            base = "/System/Library/PrivateFrameworks/A.framework/Versions/A"
            resources = Path(overlay + base) / "Resources"
            resources.mkdir(parents=True)
            for name, data in {"Info.plist": b"<plist/>", "helperd": b"\xca\xfe\xba\xbe\0\0\0\2", "thin": b"\xcf\xfa\xed\xfe"}.items():
                (resources / name).write_bytes(data)
            self.assertEqual(lister.resources(overlay, [base + "/A"], 1), ([base + "/Resources/Info.plist"], []))


if __name__ == "__main__":
    unittest.main()
