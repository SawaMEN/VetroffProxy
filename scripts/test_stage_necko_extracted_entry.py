import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import stage_necko_extracted_entry as combined


class CombinedEvidenceTests(unittest.TestCase):
    def fixture(self, root):
        source, out = root / "source", root / "out"
        source.mkdir()
        out.mkdir()
        config = out / "mozconfig"
        config.write_text("fixture")
        names = {combined.base.BUILD, combined.SYMBOLS, *combined.XRE_REPORT_PATCHES, *(combined.base.SUBDIR + "/" + name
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
            "expected_jni_exports": list(combined.JNI_EXPORTS),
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
        library = out / "obj/dist/bin/libxul.so"
        library.parent.mkdir(parents=True)
        header[16] = 3  # ET_DYN
        library.write_bytes(header)
        return source, out, objects

    @staticmethod
    def symbol_output():
        return "\n".join(
            f"  {i}: 0000000000010000 32 FUNC GLOBAL DEFAULT 12 {name}"
            for i, name in enumerate(combined.JNI_EXPORTS, 1)
        )

    def test_xre_return_evidence_patches(self):
        for path, (old, new) in combined.XRE_REPORT_PATCHES.items():
            self.assertEqual(combined.add_xre_report(path, "before\n" + old), "before\n" + new)
            with self.assertRaisesRegex(ValueError, "unexpected XRE report"):
                combined.add_xre_report(path, new)

    def test_extracted_xre_hook(self):
        original = combined.XRE_HOOK_ANCHOR
        result = combined.add_xre_hook(original)
        self.assertIn("--vetroff-extracted-probe", result)
        self.assertIn('argc == 6 && !strcmp(argv[5], "hold")', result)
        self.assertIn('strcmp(argv[6], "3") && strcmp(argv[6], "4")', result)
        self.assertIn("argv[4], port, count)", result)
        self.assertLess(result.index("VetroffRunExtractedProbe"), result.index(original))
        with self.assertRaisesRegex(ValueError, "unexpected extracted"):
            combined.add_xre_hook(result)

    def test_changed_xre_report_source(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            path = next(iter(combined.XRE_REPORT_PATCHES))
            (source / path).write_text("changed")
            with self.assertRaisesRegex(ValueError, "changed staged source"):
                combined.verify(source, out)

    def test_exports_are_android_only(self):
        original = "XRE_GetBootstrap\n#ifdef ANDROID\n*ffi*\nFT*\n#endif\n"
        staged = combined.add_jni_exports(original)
        self.assertIn("#ifdef ANDROID\n" + "\n".join(combined.JNI_EXPORTS) + "\n", staged)
        with self.assertRaisesRegex(ValueError, "unexpected libxul"):
            combined.add_jni_exports(staged)

    def test_missing_dynamic_export(self):
        with self.assertRaisesRegex(ValueError, "missing defined JNI export"):
            combined.verify_dynamic_symbols(self.symbol_output().splitlines()[0])

    def test_undefined_dynamic_export(self):
        with self.assertRaisesRegex(ValueError, "missing defined JNI export"):
            combined.verify_dynamic_symbols(self.symbol_output().replace("DEFAULT 12", "DEFAULT UND"))

    def test_hidden_dynamic_export(self):
        with self.assertRaisesRegex(ValueError, "missing defined JNI export"):
            combined.verify_dynamic_symbols(self.symbol_output().replace("GLOBAL DEFAULT", "GLOBAL HIDDEN"))

    def test_missing_linked_library(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            (out / "obj/dist/bin/libxul.so").unlink()
            with self.assertRaisesRegex(ValueError, "linked libxul.so is missing"):
                combined.verify(source, out)

    def test_wrong_linked_library_type(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            library = out / "obj/dist/bin/libxul.so"
            data = bytearray(library.read_bytes())
            data[16] = 1  # ET_REL
            library.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "AArch64 ET_DYN"):
                combined.verify(source, out)

    def test_export_source_change(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            (source / combined.SYMBOLS).write_text("changed")
            with self.assertRaisesRegex(ValueError, "changed staged source"):
                combined.verify(source, out)

    def test_mozilla_source_order(self):
        names = [name for name in combined.EXTRA.values() if name.endswith(".cpp")]
        ordered = sorted(names, key=str.lower)
        self.assertEqual(ordered[:4], [
            "android/native/VetroffNeckoExtractedBackend.cpp",
            "android/native/VetroffNeckoExtractedProbe.cpp",
            "android/native/VetroffNeckoJniProbeFixture.cpp",
            "android/native/VetroffNeckoProcessBridge.cpp",
        ])

    def test_complete_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            source, out, _ = self.fixture(Path(folder))
            self.assertEqual(len(combined.STEMS), 9)
            self.assertIn("VetroffNeckoExtractedProbe", combined.STEMS)
            self.assertEqual(len(combined.JNI_EXPORTS), 4)
            self.assertIn("VetroffNeckoJniProbeFixture", combined.STEMS)
            self.assertIn("VetroffNeckoProcessBridge", combined.STEMS)
            self.assertIn("VetroffNeckoExtractedBackend", combined.STEMS)
            with patch.object(combined.subprocess, "check_output", return_value=self.symbol_output()):
                combined.verify(source, out)
            record = json.loads((out / "provenance.json").read_text())
            self.assertEqual(set(record["objects"]), set(combined.STEMS))
            self.assertEqual(record["linked_library"]["jni_exports"], sorted(combined.JNI_EXPORTS))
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
