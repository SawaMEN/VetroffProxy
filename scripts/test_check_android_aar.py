"""Offline tests for Android arm64 release archive verification."""
import io
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

import check_android_aar


def make_aar(path, machine=183, include_class=True, extra_abi=False,
             include_module=True, truncated_elf=False, kind="sdk", abi="arm64-v8a"):
    elf = bytearray(64)
    elf[:4] = bytes([127, 69, 76, 70])
    elf[4:6] = bytes([2, 1])
    struct.pack_into("<H", elf, 18, machine)
    package, module = check_android_aar.MODULE_BINDINGS[kind]
    prefix = "com/vetroff/" + package + "/"
    java = io.BytesIO()
    with zipfile.ZipFile(java, "w") as jar:
        if include_module:
            jar.writestr(prefix + module + ".class", b"dummy")
        if include_class:
            jar.writestr(prefix + "Session.class", b"dummy")
    with zipfile.ZipFile(path, "w") as aar:
        aar.writestr("classes.jar", java.getvalue())
        aar.writestr(f"jni/{abi}/libgojni.so", bytes(elf[:5] if truncated_elf else elf))
        if extra_abi:
            aar.writestr("jni/armeabi-v7a/libgojni.so", bytes(elf))


class AndroidAARTests(unittest.TestCase):
    def test_valid_arm64(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "valid.aar"
            make_aar(path)
            check_android_aar.check(path)

    def test_size_report_and_tun_binding(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "tun.aar"
            make_aar(path, kind="tun")
            report = check_android_aar.check(path, "tun")
            self.assertEqual(report["component"], "tun")
            self.assertEqual(report["aar_bytes"], path.stat().st_size)
            self.assertEqual(report["native_bytes"], 64)
            self.assertEqual(report["native_compressed_bytes"], 64)
            self.assertEqual(report["java_class_count"], 2)
            self.assertGreater(report["classes_jar_bytes"], 0)
            with self.assertRaisesRegex(ValueError, "Session"):
                check_android_aar.check(path)

    def test_emulator_abi_must_be_explicit_and_match_elf(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "emulator.aar"
            make_aar(path, machine=62, abi="x86_64")
            self.assertEqual(check_android_aar.check(path, abi="x86_64")["abi"], "x86_64")
            with self.assertRaisesRegex(ValueError, "only arm64"):
                check_android_aar.check(path)
            make_aar(path, machine=183, abi="x86_64")
            with self.assertRaisesRegex(ValueError, "x86-64"):
                check_android_aar.check(path, abi="x86_64")

    def test_rejects_wrong_elf_architecture(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "wrong.aar"
            make_aar(path, machine=62)
            with self.assertRaisesRegex(ValueError, "AArch64"):
                check_android_aar.check(path)

    def test_rejects_multiple_native_abis(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "multi.aar"
            make_aar(path, extra_abi=True)
            with self.assertRaisesRegex(ValueError, "only arm64"):
                check_android_aar.check(path)

    def test_rejects_missing_java_binding(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "noapi.aar"
            make_aar(path, include_class=False)
            with self.assertRaisesRegex(ValueError, "Session"):
                check_android_aar.check(path)

    def test_rejects_missing_module_binding(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "nomodule.aar"
            make_aar(path, include_module=False)
            with self.assertRaisesRegex(ValueError, "Androidsdk"):
                check_android_aar.check(path)

    def test_rejects_truncated_elf(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "truncated.aar"
            make_aar(path, truncated_elf=True)
            with self.assertRaisesRegex(ValueError, "ELF64"):
                check_android_aar.check(path)


if __name__ == "__main__":
    unittest.main()
