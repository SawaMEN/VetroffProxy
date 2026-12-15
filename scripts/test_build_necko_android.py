import struct
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile

import build_necko_android as android
import stage_necko_android_module as module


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

    def test_compact_profile_is_explicit(self):
        path = Path("/tmp/gecko-android")
        baseline = android.mozconfig(path, 4)
        compact = android.mozconfig(path, 4, "compact")
        self.assertNotIn("--disable-webrtc", baseline)
        self.assertNotIn("--enable-optimize=-Os", baseline)
        self.assertEqual(compact, baseline +
                         "ac_add_options --enable-optimize=-Os\n"
                         "ac_add_options --disable-webrtc\n")
        with self.assertRaisesRegex(ValueError, "unknown"):
            android.mozconfig(path, 4, "invalid")

    def test_lite_profile_is_one_additional_option(self):
        path = Path("/tmp/gecko-android")
        compact = android.mozconfig(path, 4, "compact")
        lite = android.mozconfig(path, 4, "lite")
        self.assertEqual(lite, compact +
                         "ac_add_options --enable-geckoview-lite\n")
        self.assertNotIn("--enable-geckoview-lite",
                         android.mozconfig(path, 4, "baseline"))

    def test_experimental_packaging_omits_only_instrumentation_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)
            path = source / android.PACKAGING_FILE
            path.parent.mkdir(parents=True)
            original = (
                android.ARCHIVE_FUNCTION + "\n    tasks = [\n"
                + '        "geckoview:assembleDebug",\n'
                + android.ANDROID_TEST_TASK
                + '        "geckoview:publishDebugPublicationToMavenRepository",\n'
                + "    ]\n    return tasks"
                + android.ARCHIVE_END
                + " gradle_android_archive_geckoview_tasks\n)\n"
                + "def example_tasks():\n    return [\n"
                + android.ANDROID_TEST_TASK + "    ]\n"
            )
            path.write_text(original, encoding="utf-8")
            with patch.object(android.build_necko, "git",
                              return_value=original.rstrip()):
                selected, expected = android.planned_packaging(source)
                self.assertEqual(selected, path)
                self.assertEqual(expected, original.replace(android.ANDROID_TEST_TASK, "", 1))
                self.assertIn("geckoview:assembleDebug", expected)
                self.assertIn("publishDebugPublication", expected)
                self.assertEqual(expected.count(android.ANDROID_TEST_TASK), 1)
                path.write_text(expected, encoding="utf-8")
                self.assertEqual(android.planned_packaging(source), (path, expected))
                path.write_text(expected + "# unrelated change\n", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "modification"):
                    android.planned_packaging(source)

    def test_experimental_prepare_records_packaging_adjustment(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            out = Path(folder) / "out"
            path = source / android.PACKAGING_FILE
            path.parent.mkdir(parents=True)
            path.write_text("original")
            with patch.object(android.build_necko, "load_lock",
                              return_value={"revision": "a" * 40}), \
                 patch.object(android.build_necko, "git", return_value="a" * 40), \
                 patch.object(android, "planned_packaging",
                              return_value=(path, "adjusted")), \
                 patch.object(android.necko_android_dependencies, "verify_source", return_value={"fixture": True}), \
                 patch.object(android.build_necko, "prepare") as prepare, \
                 patch.object(android.build_necko, "run") as run:
                android.build(source, out, 2, True, profile="compact")
                prepare.assert_called_once_with(
                    source, {"revision": "a" * 40},
                    additional_allowed=(android.PACKAGING_FILE,))
                run.assert_not_called()
            import json
            report = json.loads((out / "provenance.json").read_text())
            self.assertEqual(path.read_text(), "adjusted")
            self.assertEqual(report["packaging_adjustment"]["sha256"],
                             android.build_necko.sha256(path))
            self.assertFalse(report["packaging_adjustment"]["android_instrumentation_archive"])
            self.assertFalse(report["proxy_runtime_qualified"])

    def test_archive_size_report(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "gecko.aar"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("classes.jar", b"api")
                archive.writestr("jni/arm64-v8a/libxul.so", b"x" * 64)
                archive.writestr("assets/omni.ja", b"resource")
            report = android.archive_size_report(path)
            self.assertEqual(report["aar_bytes"], path.stat().st_size)
            self.assertEqual(report["uncompressed_entry_bytes"], 75)
            self.assertEqual(report["compressed_entry_bytes"], 75)
            self.assertEqual(report["largest_entries"][0]["name"],
                             "jni/arm64-v8a/libxul.so")

    def test_prepare_only_does_not_invoke_native_build(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            out = Path(folder) / "out"
            with patch.object(android.build_necko, "load_lock",
                              return_value={"revision": "a" * 40}), \
                 patch.object(android.necko_android_dependencies, "verify_source", return_value={"fixture": True}), \
                 patch.object(android.build_necko, "prepare") as prepare, \
                 patch.object(android.build_necko, "run") as run:
                android.build(source, out, 2, True)
                prepare.assert_called_once()
                run.assert_not_called()
            import json
            report = json.loads((out / "provenance.json").read_text())
            self.assertEqual(report["status"], "source-prepared")
            self.assertEqual(report["build_profile"], "baseline")
            self.assertFalse(report["proxy_runtime_qualified"])

    def test_native_build_rejects_stale_object_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            out = Path(folder) / "out"
            (out / "obj").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "fresh Android object"):
                android.build(source, out, 2, False)

    def test_stage_shared_module_is_idempotent_and_rejects_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)
            manifest = source / module.BUILD_FILE
            manifest.parent.mkdir(parents=True)
            original = 'EXTRA_JS_MODULES += ["AndroidLog.sys.mjs"]\n'
            manifest.write_text(original)
            startup = source / module.STARTUP_FILE
            startup.parent.mkdir(parents=True)
            startup_original = module.STARTUP_ANCHOR + "\n"
            startup.write_text(startup_original)
            client = source / "client.js"
            client.write_text(
                "function startNativeRuntime() {}\n"
                "// VETROFF_STANDALONE_ENTRY\n"
                "spinEventLoopUntil();\n"
            )
            def original_file(_source, *args):
                return (startup_original if args[-1].endswith(module.STARTUP_FILE)
                        else original).rstrip()

            with patch.object(module.build_necko, "git", side_effect=original_file):
                first = module.stage(source, client)
                self.assertEqual(first, module.stage(source, client))
                self.assertFalse(first["autostart"])
                self.assertIn(module.MODULE_NAME, manifest.read_text())
                self.assertIn("Vetroff:ModuleInfo", startup.read_text())
                generated = source / module.MODULE_FILE
                self.assertNotIn("spinEventLoopUntil", generated.read_text())
                generated.write_text("changed")
                with self.assertRaisesRegex(ValueError, "generated Android runtime"):
                    module.stage(source, client)
                generated.unlink()
                manifest.write_text("unexpected")
                with self.assertRaisesRegex(ValueError, "manifest modification"):
                    module.stage(source, client)

    def test_verify_packaged_module_digest(self):
        payload = b"export const fixture = 1;"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as folder:
            aar_path = Path(folder) / "gecko.aar"
            for name, content, error in [
                ("modules/" + module.MODULE_NAME, payload, None),
                ("modules/" + module.MODULE_NAME, b"wrong", "digest mismatch"),
                ("modules/Other.sys.mjs", payload, "missing or oversized"),
            ]:
                inner = io.BytesIO()
                with zipfile.ZipFile(inner, "w") as archive:
                    archive.writestr(name, content)
                with zipfile.ZipFile(aar_path, "w") as archive:
                    archive.writestr("assets/omni.ja", inner.getvalue())
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        module.verify_packaged_module(aar_path, digest)
                else:
                    module.verify_packaged_module(aar_path, digest)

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
