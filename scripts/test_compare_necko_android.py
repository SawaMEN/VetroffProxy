import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import compare_necko_android as compare


class NeckoArchiveComparisonTests(unittest.TestCase):
    def test_comparison_and_provenance_mismatch(self):
        baseline = {
            "source_revision": "a" * 40,
            "source_lock_sha256": "b" * 64,
            "module_sha256": "c" * 64,
            "size": {"aar_bytes": 1000},
            "native_libraries": {"libxul": {}, "old": {}},
        }
        compact = {
            **baseline,
            "size": {"aar_bytes": 800},
            "native_libraries": {"libxul": {}, "new": {}},
        }
        with patch.object(compare, "inspect", side_effect=[baseline, compact]):
            report = compare.compare(None, None, None, None)
        self.assertEqual(report["aar_bytes_saved"], 200)
        self.assertEqual(report["aar_percent_saved"], 20)
        self.assertEqual(report["native_entries_removed"], ["old"])
        self.assertEqual(report["native_entries_added"], ["new"])
        self.assertFalse(report["runtime_qualified"])
        compact["module_sha256"] = "d" * 64
        with patch.object(compare, "inspect", side_effect=[baseline, compact]):
            with self.assertRaisesRegex(ValueError, "module_sha256"):
                compare.compare(None, None, None, None)

    def test_lite_comparison_requires_matching_packaging(self):
        adjustment = {
            "path": compare.android.PACKAGING_FILE,
            "sha256": "d" * 64,
            "android_instrumentation_archive": False,
        }
        compact = {
            "source_revision": "a" * 40,
            "source_lock_sha256": "b" * 64,
            "module_sha256": "c" * 64,
            "packaging_adjustment": adjustment,
            "size": {"aar_bytes": 800},
            "native_libraries": {"libxul": {"needed": ["liba", "libb"]}},
        }
        lite = {
            **compact,
            "size": {"aar_bytes": 600},
            "native_libraries": {"libxul": {"needed": ["libb", "libc"]}},
        }
        with patch.object(compare, "inspect", side_effect=[compact, lite]) as inspect:
            report = compare.compare_profiles(None, None, None, None, "compact", "lite")
        self.assertEqual(inspect.call_args_list[0].args[2], "compact")
        self.assertEqual(inspect.call_args_list[1].args[2], "lite")
        self.assertEqual(report["aar_percent_saved"], 25)
        self.assertEqual(report["native_dependency_changes"]["libxul"],
                         {"removed": ["liba"], "added": ["libc"]})
        self.assertEqual(report["reference_profile"], "compact")
        self.assertEqual(report["candidate_profile"], "lite")
        for invalid in (None, {**adjustment, "sha256": "e" * 64}):
            lite["packaging_adjustment"] = invalid
            with patch.object(compare, "inspect", side_effect=[compact, lite]):
                with self.assertRaisesRegex(ValueError, "packaging adjustment"):
                    compare.compare_profiles(None, None, None, None, "compact", "lite")
        with self.assertRaisesRegex(ValueError, "profile pair"):
            compare.compare_profiles(None, None, None, None, "lite", "compact")

    def test_resource_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            aar = Path(folder) / "fixture.aar"
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as archive:
                archive.writestr("modules/", b"")
                archive.writestr("modules/VetroffRuntime.sys.mjs", b"fixture")
                archive.writestr("modules/Other.sys.mjs", b"other")
                archive.writestr("chrome/content/test.js", b"123")
            with zipfile.ZipFile(aar, "w") as archive:
                archive.writestr("assets/omni.ja", inner.getvalue())
            report = compare.inspect_resources(aar)
            self.assertEqual(report["entry_count"], 4)
            self.assertEqual(report["file_count"], 3)
            self.assertEqual(report["groups"]["modules"],
                             {"files": 2, "bytes": 12, "compressed_bytes": 12})
            self.assertEqual(report["largest_entries"][0]["name"],
                             "modules/VetroffRuntime.sys.mjs")
            with patch.object(compare, "MAX_OMNI_BYTES", 1):
                with self.assertRaisesRegex(ValueError, "inspection limit"):
                    compare.inspect_resources(aar)
            with patch.object(compare, "MAX_OMNI_ENTRIES", 1):
                with self.assertRaisesRegex(ValueError, "too many"):
                    compare.inspect_resources(aar)

    def test_resource_group_changes(self):
        reference = {
            "source_revision": "a" * 40, "source_lock_sha256": "b" * 64,
            "module_sha256": "c" * 64, "size": {"aar_bytes": 1000},
            "native_libraries": {},
            "resources": {"groups": {"chrome": {"files": 2, "compressed_bytes": 40},
                                     "modules": {"files": 1, "compressed_bytes": 10}}},
        }
        candidate = {
            **reference, "size": {"aar_bytes": 900},
            "resources": {"groups": {"modules": {"files": 1, "compressed_bytes": 10},
                                     "new": {"files": 1, "compressed_bytes": 5}}},
        }
        with patch.object(compare, "inspect", side_effect=[reference, candidate]):
            report = compare.compare(None, None, None, None)
        self.assertEqual(report["resource_group_changes"], {
            "chrome": {"files_saved": 2, "compressed_bytes_saved": 40},
            "new": {"files_saved": -1, "compressed_bytes_saved": -5},
        })

    def test_dependency_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            aar = Path(folder) / "fixture.aar"
            name = "jni/arm64-v8a/libxul.so"
            with zipfile.ZipFile(aar, "w") as archive:
                archive.writestr(name, b"fixture")
            output = ("Dynamic section at offset 0x100 contains 2 entries:\n"
                      " 0x1 (NEEDED) Shared library: [libc.so]\n"
                      " 0x1 (NEEDED) Shared library: [libm.so]\n")
            sections = (
                "  [ 0]                   NULL            00000000 000000 000000 00 0 0 0\n"
                "  [ 1] .text PROGBITS 0000000000001000 001000 000100 00 AX 0 0 16\n"
                "  [ 2] .bss NOBITS 0000000000002000 002000 000040 00 WA 0 0 8\n"
            )
            with patch.object(compare.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, output, ""),
                subprocess.CompletedProcess([], 0, sections, ""),
            ]) as run:
                result = compare.inspect_dependencies(aar, [name])
            self.assertEqual(result[name]["needed"], ["libc.so", "libm.so"])
            self.assertEqual(result[name]["bytes"], 7)
            self.assertEqual(run.call_args_list[0].args[0][:2], ["readelf", "-dW"])
            self.assertEqual(run.call_args_list[1].args[0][:2], ["readelf", "-SW"])
            self.assertEqual(result[name]["sections"][".text"]["file_bytes"], 256)
            self.assertEqual(result[name]["sections"][".bss"]["file_bytes"], 0)
            self.assertEqual(result[name]["sections"][".bss"]["bytes"], 64)
            with patch.object(compare, "MAX_LIBRARY_BYTES", 1):
                with self.assertRaisesRegex(ValueError, "inspection limit"):
                    compare.inspect_dependencies(aar, [name])

    def test_native_section_deltas(self):
        old = {
            "source_revision": "a" * 40, "source_lock_sha256": "b" * 64,
            "module_sha256": "c" * 64, "size": {"aar_bytes": 1000},
            "native_libraries": {"libxul": {"sections": {
                ".text": {"file_bytes": 400}, ".rodata": {"file_bytes": 100},
                ".bss": {"file_bytes": 0}}}},
        }
        new = {
            **old, "size": {"aar_bytes": 850},
            "native_libraries": {"libxul": {"sections": {
                ".text": {"file_bytes": 300}, ".rodata": {"file_bytes": 100},
                ".data": {"file_bytes": 20}}}},
        }
        with patch.object(compare, "inspect", side_effect=[old, new]):
            report = compare.compare(None, None, None, None)
        self.assertEqual(report["native_section_changes"]["libxul"],
                         {".text": 100, ".data": -20})

    def test_rejects_unqualified_provenance(self):
        with tempfile.TemporaryDirectory() as folder:
            record = Path(folder) / "record.json"
            record.write_text(json.dumps({"schema": 1, "build_profile": "compact"}))
            with self.assertRaisesRegex(ValueError, "baseline"):
                compare.inspect(Path(folder) / "absent.aar", record, "baseline")


if __name__ == "__main__":
    unittest.main()
