import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile

import build_necko_android as android


def elf(machine=183, kind=3):
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, kind, machine, 1)
    return bytes(header)


class AndroidNeckoBuildTests(unittest.TestCase):
    def test_config_uses_native_android_project(self):
        config = android.mozconfig(Path("/tmp/gecko-android"), 4)
        self.assertIn("--enable-project=mobile/android", config)
        self.assertIn("--target=aarch64-linux-android", config)
        self.assertNotIn("artifact", config)
        self.assertNotIn("enable-application=browser", config)
        for path, jobs in [(Path("/tmp/$(id)"), 2), (Path("/tmp/obj"), 0)]:
            with self.assertRaises(ValueError):
                android.mozconfig(path, jobs)

    def test_prepare_only_does_not_invoke_native_build(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            out = Path(folder) / "out"
            with patch.object(android.build_necko, "load_lock",
                              return_value={"revision": "a" * 40}), \
                 patch.object(android.build_necko, "prepare") as prepare, \
                 patch.object(android.build_necko, "run") as run:
                android.build(source, out, 2, True)
                prepare.assert_called_once()
                run.assert_not_called()
            import json
            report = json.loads((out / "provenance.json").read_text())
            self.assertEqual(report["status"], "source-prepared")
            self.assertFalse(report["proxy_runtime_qualified"])

    def test_native_build_rejects_stale_object_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            out = Path(folder) / "out"
            (out / "obj").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "fresh Android object"):
                android.build(source, out, 2, False)

    def test_package_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "gecko.aar"
            for bad, expected in [(None, None), ("arch", "AArch64"),
                                  ("type", "AArch64"), ("missing", "missing"),
                                  ("mixed", "only Android"), ("short", "AArch64")]:
                with self.subTest(bad=bad):
                    with zipfile.ZipFile(path, "w") as archive:
                        archive.writestr("classes.jar", b"fixture")
                        archive.writestr("jni/arm64-v8a/libxul.so",
                                         b"short" if bad == "short" else
                                         elf(62 if bad == "arch" else 183,
                                             2 if bad == "type" else 3))
                        if bad != "missing":
                            archive.writestr("jni/arm64-v8a/libmozglue.so", elf())
                        if bad == "mixed":
                            archive.writestr("jni/x86_64/libxul.so", elf(62))
                    if expected:
                        with self.assertRaisesRegex(ValueError, expected):
                            android.inspect_aar(path)
                    else:
                        self.assertEqual(len(android.inspect_aar(path)), 2)


if __name__ == "__main__":
    unittest.main()
