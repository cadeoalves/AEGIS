#!/usr/bin/env python3
"""Exercise the release tool with synthetic ELF fixtures and an ephemeral test key."""
import importlib.util
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/release-prepare.py"
spec = importlib.util.spec_from_file_location("release_prepare", SCRIPT)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "web").mkdir()
        (self.root / "src").mkdir()
        (self.root / "web/package.json").write_text('{"version":"9.1.0-rc.2"}')
        (self.root / "src/lib.rs").write_text('pub const BUILD_VERSION: &str = match option_env!("AEGIS_BUILD_VERSION") { None => "9.1.0-rc.2", Some(v) => v };')
        (self.root / "src/agp.rs").write_text('pub const AGP_VERSION: &str = "1.2";')
        self.notes = self.root / "notes.md"
        self.notes.write_text("Test-only synthetic release")
        self.bins = self.root / "bin"
        self.bins.mkdir()
        for name in release.BINARIES:
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            header[18:20] = b"\x3e\x00"
            path = self.bins / name
            path.write_bytes(header + name.encode())
            path.chmod(0o755)
        self.stage = self.root / "stage"
        self.out = self.root / "out"
        self.now = 1800000000

    def prepare(self, channel="rc"):
        return release.prepare(self.root, self.bins, self.stage, self.notes, channel,
                               "fixture-only", "0.6.0", "abcdef1", now=self.now)

    def signed_fixture(self):
        self.prepare()
        private = self.root / "ephemeral-test.key"
        public = self.root / "ephemeral-test.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(private)], check=True)
        subprocess.run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)], check=True)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(private),
                        "-in", str(self.stage / "manifest.json"), "-out", str(self.stage / "manifest.sig")], check=True)
        private.unlink()
        return public

    def test_prepare_detects_version_and_only_allowlisted_binaries(self):
        (self.bins / "unexpected.txt").write_text("not to be packaged")
        manifest = self.prepare()
        self.assertEqual(manifest["version"], "9.1.0-rc.2")
        self.assertEqual(len(manifest["artifacts"]), 15)
        self.assertFalse((self.stage / "artifacts/unexpected.txt").exists())
        self.assertFalse((self.stage / "manifest.sig").exists())
        with self.assertRaises(ValueError):
            self.prepare()

    def test_rejects_rc_on_stable_and_mismatched_version(self):
        with self.assertRaises(ValueError):
            self.prepare("stable")
        (self.root / "web/package.json").write_text('{"version":"9.1.0-rc.3"}')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.stage.exists())

    def test_rejects_missing_or_wrong_architecture_input(self):
        (self.bins / "aegis").unlink()
        with self.assertRaises(ValueError):
            self.prepare()
        (self.bins / "aegis").write_bytes(b"not an executable")
        with self.assertRaises(ValueError):
            self.prepare()

    def test_signature_required_and_verified_bundle(self):
        pub = self.signed_fixture()
        archive = release.seal(self.stage, pub, self.out, now=self.now)
        with tarfile.open(archive, "r:gz") as tar:
            self.assertEqual(len(tar.getmembers()), 17)
            self.assertEqual(json.load(tar.extractfile("manifest.json"))["version"], "9.1.0-rc.2")
            self.assertTrue(all(m.isfile() for m in tar.getmembers()))
        self.assertFalse(Path(str(archive) + ".sig").exists())
        self.assertTrue((self.out / "SHA256SUMS").is_file())
        with self.assertRaises(ValueError):
            release.seal(self.stage, pub, self.out, now=self.now)

    def test_rejects_tampered_payload_and_expired_manifest(self):
        pub = self.signed_fixture()
        with self.assertRaises(ValueError):
            release.seal(self.stage, pub, self.out, now=self.now + 31 * 86400)
        with (self.stage / "artifacts/aegis").open("ab") as f:
            f.write(b"tamper")
        with self.assertRaises(ValueError):
            release.seal(self.stage, pub, self.out, now=self.now)
        self.assertFalse(self.out.exists())

    def test_rejects_missing_or_invalid_manifest_signature(self):
        pub = self.signed_fixture()
        sig = self.stage / "manifest.sig"
        sig.unlink()
        with self.assertRaises(ValueError):
            release.seal(self.stage, pub, self.out, now=self.now)
        sig.write_bytes(b"invalid signature")
        with self.assertRaises(subprocess.CalledProcessError):
            release.seal(self.stage, pub, self.out, now=self.now)
        self.assertFalse(self.out.exists())

if __name__ == "__main__":
    unittest.main()
