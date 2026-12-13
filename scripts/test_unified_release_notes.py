import pathlib
import shutil
import tempfile
import unittest
from unittest.mock import patch

from test_unified_archive import prepare, VERSION, COMMIT
from test_release import ReleaseContract
import unified_release_notes as notes


class UnifiedNotesTests(unittest.TestCase):
    def make_release(self, root):
        out = root / 'published'
        out.mkdir()
        for arch in ('amd64', 'arm64'):
            work = root / arch
            work.mkdir()
            archive = prepare(work, arch)
            shutil.copyfile(archive, out / archive.name)
        fixture = ReleaseContract()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        for arch in ('amd64', 'arm64'):
            archive, _ = fixture.pack_go(arch, VERSION)
            shutil.copyfile(archive, out / archive.name)
        return out

    def test_go_core_and_native_archives_verified_before_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.make_release(pathlib.Path(tmp))
            result = notes.render(out, VERSION, COMMIT)
            self.assertIn('Go-only AMD64/ARM64: compact CGO-disabled process adapter', result)
            self.assertIn('Full AMD64/ARM64: optional NSS-enabled process adapter', result)
            self.assertIn('linux_arm64_go.tar.gz', result)
            self.assertIn('linux_arm64.tar.gz', result)
            with self.assertRaises(ValueError):
                notes.render(out, VERSION, 'b' * 40)
            arm = out / 'vetroff_0.0.0-ci_linux_arm64.tar.gz'
            arm.rename(out / 'vetroff_0.0.0-ci_linux_arm64_nss.tar.gz')
            with self.assertRaises(ValueError):
                notes.render(out, VERSION, COMMIT)

    def test_tun_assets_are_separate_optional_host_packages(self):
        import tun_release_assets
        with tempfile.TemporaryDirectory() as tmp:
            out = self.make_release(pathlib.Path(tmp))
            extra = tun_release_assets.names(VERSION)
            for name in extra:
                (out / name).write_bytes(b'verified TUN fixture')
            with patch.object(tun_release_assets, 'verify') as verify_tun:
                result = notes.render(out, VERSION, COMMIT, with_tun=True)
            verify_tun.assert_called_once_with(out, VERSION, COMMIT)
            self.assertIn('TUN host adapters are separate optional platform archives', result)
            self.assertIn('vetroff_0.0.0-ci_tun_android_arm64.zip', result)


if __name__ == '__main__':
    unittest.main()
