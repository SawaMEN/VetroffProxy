import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import tun_release_assets as assets
import merge_necko_nss as merge
import unified_archive
from test_unified_archive import prepare, VERSION, COMMIT


class TunAssets(unittest.TestCase):
    def test_platform_packages_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for (os, arch), name in assets.BINARIES.items():
                dest = root / os / name
                dest.parent.mkdir(exist_ok=True)
                if os == "windows":
                    data = bytearray(80)
                    data[:2] = b"MZ"
                    struct.pack_into("<I", data, 60, 64)
                    data[64:68] = b"PE\0\0"
                    struct.pack_into("<H", data, 68, 0x8664 if arch == "amd64" else 0xaa64)
                elif os == "macos":
                    data = bytearray(32)
                    data[:4] = b"\xcf\xfa\xed\xfe"
                    struct.pack_into("<I", data, 4, 0x1000007 if arch == "amd64" else 0x100000c)
                else:
                    elf = bytearray(64)
                    elf[:7] = b"\x7fELF\x02\x01\x01"
                    struct.pack_into("<H", elf, 18, 183)
                    buffer = io.BytesIO()
                    with zipfile.ZipFile(buffer, "w") as aar:
                        aar.writestr("classes.jar", b"fixture")
                        aar.writestr("jni/arm64-v8a/libgojni.so", elf)
                    data = buffer.getvalue()
                dest.write_bytes(data)
            license_file = root / "license"
            license_file.write_text("test license")
            out = root / "out"
            assets.pack(root, out, VERSION, COMMIT, license_file, license_file, license_file)
            assets.verify(out, VERSION, COMMIT)
            with self.assertRaises(ValueError):
                assets.verify(out, VERSION, "b" * 40)
            next(out.glob("*.zip")).unlink()
            with self.assertRaises(ValueError):
                assets.verify(out, VERSION, COMMIT)

    def test_linux_tun_in_manifest_and_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = prepare(root)
            bundle = root / "bundle"
            bundle.mkdir()
            unified_archive.unpack(archive, bundle, VERSION, COMMIT)
            license_file = root / "license"
            license_file.write_text("test license")
            merge.add_tun(bundle, bundle / "vetroff", license_file, VERSION, COMMIT, "amd64")
            archive.unlink()
            merge.make_archive(bundle, archive)
            installed = root / "installed"
            installed.mkdir()
            unified_archive.unpack(archive, installed, VERSION, COMMIT)
            self.assertTrue((installed / "vetroff-tun").is_file())
            self.assertTrue((installed / "vetroff-tun").stat().st_mode & 0o111)
