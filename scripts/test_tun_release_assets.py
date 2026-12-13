import io
import json
import shutil
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import tun_release_assets as assets
import merge_necko_nss as merge
import unified_archive
from test_unified_archive import prepare, VERSION, COMMIT


# Legacy archive fixture helper: new releases keep TUN host adapters separate.
def add_legacy_tun_fixture(bundle, binary, license_file, version, commit, arch):
    merge.verify_elf(binary, 'linux-' + arch)
    additions = {
        'vetroff-tun': binary,
        'licenses/gVisor-LICENSE': license_file,
        'TUN.md': merge.ROOT / 'host/tun/README.md',
    }
    manifest_path = bundle / 'manifest.json'
    manifest = json.loads(manifest_path.read_text())
    for name, source in additions.items():
        dest = bundle / name
        if dest.exists() or not source.is_file() or source.is_symlink():
            raise ValueError('invalid or colliding TUN component: ' + name)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
        dest.chmod(0o755 if name == 'vetroff-tun' else 0o644)
        manifest['files'][name] = merge.sha(dest)
    metadata = bundle / 'tun-build.json'
    if metadata.exists():
        raise ValueError('TUN metadata collision')
    metadata.write_text(json.dumps(dict(schema=1, version=version, commit=commit,
                                        goos='linux', goarch=arch,
                                        sha256=merge.sha(bundle / 'vetroff-tun')),
                                   sort_keys=True, indent=2) + '\n')
    manifest['files']['tun-build.json'] = merge.sha(metadata)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')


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

    def test_legacy_linux_tun_archive_remains_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = prepare(root)
            bundle = root / "bundle"
            bundle.mkdir()
            unified_archive.unpack(archive, bundle, VERSION, COMMIT)
            license_file = root / "license"
            license_file.write_text("test license")
            add_legacy_tun_fixture(bundle, bundle / "vetroff", license_file, VERSION, COMMIT, "amd64")
            archive.unlink()
            merge.make_archive(bundle, archive)
            installed = root / "installed"
            installed.mkdir()
            unified_archive.unpack(archive, installed, VERSION, COMMIT)
            self.assertTrue((installed / "vetroff-tun").is_file())
            self.assertTrue((installed / "vetroff-tun").stat().st_mode & 0o111)
