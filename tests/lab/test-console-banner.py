import importlib.machinery
import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
loader = importlib.machinery.SourceFileLoader("aegis_firstboot", str(ROOT / "clients/installer/aegis-firstboot"))
spec = importlib.util.spec_from_loader(loader.name, loader)
console = importlib.util.module_from_spec(spec)
loader.exec_module(console)

class ConsoleTests(unittest.TestCase):
    def test_runtime_issue_is_atomic_and_public_readable(self):
        with tempfile.TemporaryDirectory() as root:
            directory = pathlib.Path(root) / "issue.d"
            console.write_runtime_issue("first", directory)
            console.write_runtime_issue("updated", directory)
            file = directory / "90-aegis.issue"
            self.assertEqual(file.read_text(), "updated\n")
            self.assertEqual(file.stat().st_mode & 0o777, 0o644)
            self.assertEqual(list(directory.iterdir()), [file])

    def test_banner_uses_lan_not_wan(self):
        install = {"lan_interface": "ens18", "lan_cidr": "192.168.42.1/24"}
        interfaces = [
            {"ifname": "ens18", "addr_info": [{"family": "inet", "local": "192.168.42.1"}]},
            {"ifname": "ens19", "addr_info": [{"family": "inet", "local": "192.0.2.7"}]},
        ]
        output = console.banner(install, {}, interfaces, "1.0", "qa")
        self.assertIn("https://192.168.42.1/", output)
        self.assertNotIn("192.0.2.7", output)

if __name__ == "__main__":
    unittest.main()
