import json
from pathlib import Path
import tempfile
import unittest

import verify_necko_test_kit as kit


class KitTests(unittest.TestCase):
    def fixture(self, root):
        for name in kit.FILES | {"README.txt"}:
            (root / name).write_bytes(b"fixture")
        aar = kit.sha256(root / "geckoview-android-arm64.aar")
        cfg = kit.sha256(root / "necko-mozconfig")
        def put(name, value):
            (root / name).write_text(json.dumps(value))
        put("comparison.json", {"candidate_profile": "compact",
            "runtime_qualified": False, "compact": {"aar_sha256": aar}})
        put("integration-compile.json", {"runtime_qualified": False,
            "integration_compile": True, "consumer_compile": True,
            "candidate_run": "1", "tun_run": "2"})
        put("necko-provenance.json", {"build_profile": "compact",
            "proxy_runtime_qualified": False, "status": "archive-checked-not-runtime-tested",
            "aar": {"sha256": aar}, "mozconfig_sha256": cfg,
            "source_revision": "a", "embedded_module": {"sha256": "b"}})
        put("manifest.json", {"schema": 1, "profile": "compact",
            "purpose": "experimental-consumer-testing-only",
            "runtime_qualified": False, "release_eligible": False,
            "candidate_run": "1", "tun_run": "2", "source_revision": "a",
            "module_sha256": "b", "files": {
                name: {"bytes": (root / name).stat().st_size,
                       "sha256": kit.sha256(root / name)} for name in kit.FILES}})
        self.checksums(root)

    def checksums(self, root):
        (root / "SHA256SUMS").write_text("".join(
            kit.sha256(path) + "  " + path.name + "\n"
            for path in sorted(root.iterdir()) if path.name != "SHA256SUMS"))

    def test_valid_and_tampered(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.fixture(root)
            self.assertEqual(kit.verify(root), "compact")
            (root / "candidate-integration.jar").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                kit.verify(root)
            self.checksums(root)
            with self.assertRaisesRegex(ValueError, "manifest mismatch"):
                kit.verify(root)

    def test_rejects_release_claim(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.fixture(root)
            path = root / "manifest.json"
            record = json.loads(path.read_text())
            record["release_eligible"] = True
            path.write_text(json.dumps(record))
            self.checksums(root)
            with self.assertRaisesRegex(ValueError, "experimental kit manifest"):
                kit.verify(root)

    def test_rejects_extra_path(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.fixture(root)
            (root / "extra").write_text("unexpected")
            with self.assertRaisesRegex(ValueError, "unexpected kit"):
                kit.verify(root)
