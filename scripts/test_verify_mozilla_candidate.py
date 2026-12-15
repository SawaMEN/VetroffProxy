"""Offline archive extraction checks; no executable is run by these tests."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import verify_mozilla_candidate as verifier


class CandidateArchiveTests(unittest.TestCase):
    def make(self, root, entries):
        archive = root / "fixture.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for name, mode in entries:
                member = tarfile.TarInfo(name)
                member.mode = mode
                member.size = 1
                tar.addfile(member, io.BytesIO(b"x"))
        return archive

    def test_packaged_versions_are_exact_and_use_extracted_libs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {"PATH": "/usr/bin"}
            with patch.object(verifier.subprocess, "check_output",
                              return_value='{"libnspr4.so":"4.41","libnss3.so":"3.135"}') as run:
                self.assertEqual(verifier.packaged_versions(root, env),
                                 {"libnspr4.so": "4.41", "libnss3.so": "3.135"})
                self.assertEqual(run.call_args.kwargs["env"]["LD_LIBRARY_PATH"], str(root / "lib"))
                self.assertNotIn("LD_LIBRARY_PATH", env)
            with patch.object(verifier.subprocess, "check_output",
                              return_value='{"libnspr4.so":"4.40","libnss3.so":"3.135"}'):
                with self.assertRaisesRegex(ValueError, "packaged NSS/NSPR versions"):
                    verifier.packaged_versions(root, env)

    def test_transport_smoke_requires_explicit_trusted_execution(self):
        with patch.object(verifier.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "trusted local build"):
                verifier.verify(Path("archive"), Path("checksum"), "a" * 40,
                                transport_report=Path("smoke.json"))
            run.assert_not_called()

    def test_extract_regular_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.make(root, [("vetroff", 0o755), ("LICENSE", 0o644)])
            dest = root / "out"
            dest.mkdir()
            self.assertEqual(verifier.unpack(archive, dest), {"vetroff", "LICENSE"})
            self.assertEqual((dest / "LICENSE").read_bytes(), b"x")

    def test_reject_unsafe_members(self):
        for entries in (
                [("../escape", 0o644)],
                [("LICENSE", 0o644), ("license", 0o644)],
                [("vetroff", 0o644)],
                [("LICENSE", 0o755)],
                [("vetroff", 0o4755)]):
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = self.make(root, entries)
                dest = root / "out"
                dest.mkdir()
                with self.assertRaises(ValueError):
                    verifier.unpack(archive, dest)

    def test_reject_invalid_archive_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.make(root, [("vetroff", 0o755)])
            checksum = root / "SHA256SUMS"
            checksum.write_text("0" * 64 + "  " + archive.name + "\n")
            with patch.object(verifier.subprocess, "check_output") as run:
                with self.assertRaisesRegex(ValueError, "checksum differs"):
                    verifier.verify(archive, checksum, "a" * 40)
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
