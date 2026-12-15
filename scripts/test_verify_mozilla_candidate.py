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
