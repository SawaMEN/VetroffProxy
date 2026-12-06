import json
from pathlib import Path
import tempfile
import unittest

import stage_necko_xpcom_adapter as adapter


class XPCOMAdapterTests(unittest.TestCase):
    def fixture(self, root):
        (root / "mozconfig").write_text("fixture")
        (root / "provenance.json").write_text(json.dumps({
            "status": "source-prepared", "target_platform": "android-arm64",
            "mozconfig_sha256": adapter.build_necko.sha256(root / "mozconfig"),
            "standalone_runtime_built": False, "runtime_qualified": False,
        }))
        objects = root / "obj/xpcom/build"
        objects.mkdir(parents=True)
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        header[16:20] = b"\x01\x00\xb7\x00"
        for name in ("VetroffNeckoEntry", "VetroffNeckoXPCOM"):
            (objects / (name + ".o")).write_bytes(header)
        return objects

    def test_records_both_objects(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.fixture(root)
            adapter.verify_objects(root)
            result = json.loads((root / "provenance.json").read_text())
            self.assertEqual(len(result["objects"]), 2)
            self.assertFalse(result["standalone_runtime_built"])
            self.assertFalse(result["runtime_qualified"])

    def test_missing_object_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            objects = self.fixture(root)
            (objects / "VetroffNeckoXPCOM.o").unlink()
            with self.assertRaisesRegex(ValueError, "exactly one"):
                adapter.verify_objects(root)

    def test_wrong_architecture_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            objects = self.fixture(root)
            path = objects / "VetroffNeckoEntry.o"
            data = bytearray(path.read_bytes())
            data[18] = 62
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "AArch64"):
                adapter.verify_objects(root)

    def test_configuration_change_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.fixture(root)
            (root / "mozconfig").write_text("changed")
            with self.assertRaisesRegex(ValueError, "configuration"):
                adapter.verify_objects(root)
