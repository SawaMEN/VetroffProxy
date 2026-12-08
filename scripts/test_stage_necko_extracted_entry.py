import json
from pathlib import Path
import tempfile
import unittest

import stage_necko_extracted_entry as combined


class CombinedEvidenceTests(unittest.TestCase):
    def fixture(self, root):
        source, out = root / "source", root / "out"
        source.mkdir()
        out.mkdir()
        config = out / "mozconfig"
        config.write_text("fixture")
        names = {combined.base.BUILD, *(combined.base.SUBDIR + "/" + name
                 for name in (*combined.base.FILES.values(), *combined.EXTRA.values()))}
        digests = {}
        for name in names:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
            digests[name] = combined.build_necko.sha256(path)
        packaging_name = combined.base.build_necko_android.PACKAGING_FILE
        packaging = source / packaging_name
        packaging.parent.mkdir(parents=True, exist_ok=True)
        packaging.write_text("fixture packaging")
        record = {
            "experiment": combined.EXPERIMENT,
            "expected_objects": list(combined.STEMS),
            "status": "source-prepared", "target_platform": "android-arm64",
            "mozconfig_sha256": combined.build_necko.sha256(config),
            "staged_sources": digests,
            "packaging_adjustment": {
                "path": packaging_name,
                "sha256": combined.build_necko.sha256(packaging),
                "android_instrumentation_archive": False,
            },
        }
        (out / "provenance.json").write_text(json.dumps(record))
        objects = out / "obj/xpcom/build"
        objects.mkdir(parents=True)
        header = bytearray(80)
        header[:7] = b"\x7fELF\x02\x01\x01"
        header[16:24] = b"\x01\x00\xb7\x00\x01\x00\x00\x00"
        for stem in combined.STEMS:
            (objects / (stem + ".o")).write_bytes(header)
        return source, out, objects

    def test_mozilla_source_order(self):
        names = [name for name in combined.EXTRA.values() if name.endswith(".cpp")]
        ordered = sorted(names, key=str.lower)
        self.assertEqual(ordered[:2], [
            "android/native/VetroffNeckoExtractedBackend.cpp",
            "android/native/VetroffNeckoProcessBridge.cpp",
        ])

    def test_complete_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            self.assertEqual(len(combined.STEMS), 7)
            self.assertIn("VetroffNeckoProcessBridge", combined.STEMS)
            self.assertIn("VetroffNeckoExtractedBackend", combined.STEMS)
            combined.verify(source, out)
            record = json.loads((out / "provenance.json").read_text())
            self.assertEqual(set(record["objects"]), set(combined.STEMS))
            self.assertFalse(record["runtime_qualified"])
            self.assertFalse(record["standalone_runtime_built"])

    def test_missing_object(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, objects = self.fixture(Path(folder))
            (objects / "VetroffNeckoExtractedEntry.o").unlink()
            with self.assertRaisesRegex(ValueError, "exactly one"):
                combined.verify(source, out)

    def test_missing_bridge_object(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, objects = self.fixture(Path(folder))
            (objects / "VetroffNeckoProcessBridge.o").unlink()
            with self.assertRaisesRegex(ValueError, "exactly one"):
                combined.verify(source, out)

    def test_bridge_header_change(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            (source / combined.base.SUBDIR / "android/native/stop_handoff.h").write_text("changed")
            with self.assertRaisesRegex(ValueError, "changed staged source"):
                combined.verify(source, out)

    def test_wrong_architecture(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, objects = self.fixture(Path(folder))
            path = objects / "VetroffNeckoOmnijar.o"
            data = bytearray(path.read_bytes())
            data[18] = 62
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "AArch64"):
                combined.verify(source, out)

    def test_source_change(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            (source / combined.base.SUBDIR / "stop_loop.h").write_text("changed")
            with self.assertRaisesRegex(ValueError, "changed staged source"):
                combined.verify(source, out)

    def test_packaging_change(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            (source / combined.base.build_necko_android.PACKAGING_FILE).write_text("changed")
            with self.assertRaisesRegex(ValueError, "changed packaging"):
                combined.verify(source, out)


if __name__ == "__main__":
    unittest.main()
