"""The list of services that programs did not find, from authored log lines and plists."""
from collections import Counter
import importlib.util
from pathlib import Path
import plistlib
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "scripts/route_a_guest_lab/lost_services.py"
SPEC = importlib.util.spec_from_file_location("guest_lab_lost_services", TOOL)
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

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


if __name__ == "__main__":
    unittest.main()
