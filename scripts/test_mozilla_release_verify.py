"""Offline tamper checks for the standalone Mozilla release verifier."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import mozilla_release_verify as release

TAG = "v0.1.0-alpha.2"
COMMIT = "a" * 40


class MozillaReleaseVerifyContracts(unittest.TestCase):
    def test_trusted_native_pins_match_active_locks(self):
        native, runtime = release.trusted_native_pins()
        self.assertEqual(native["rust_toolchain"], "1.100.1")
        self.assertEqual(native["nss_version"], runtime["nss_version"])
        self.assertEqual(len(native["neqo_commit"]), 40)
        self.assertIn("libnss3.so", runtime["libraries"])

    def make(self, path, *, tamper=False, member_name="LICENSE"):
        filename = f"vetroff_{TAG[1:]}_linux_amd64_mozilla.tar.gz"
        archive = path / filename
        data = b"test-data"
        with tarfile.open(archive, "w:gz") as tar:
            member = tarfile.TarInfo(member_name)
            member.size = len(data)
            member.mode = 0o644
            tar.addfile(member, io.BytesIO(data))
        checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
        if tamper:
            checksum = "0" * 64
        metadata = path / (filename + ".metadata.json")
        metadata.write_text(json.dumps({
            "schema": 1, "version": TAG, "commit": COMMIT,
            "target": "linux/amd64/mozilla", "artifact": filename,
            "tests_run": False, "published": False,
            "size": archive.stat().st_size, "sha256": checksum
        }))
        return archive, metadata

    def make_complete(self, path, native, runtime, *, drift=None):
        """A non-executable fixture with consistent inner and outer checksums."""
        encode = lambda obj: json.dumps(obj, sort_keys=True).encode()
        digest = lambda data: hashlib.sha256(data).hexdigest()
        files = {
            "vetroff": b"offline fixture, not executable code",
            "LICENSE": b"fixture project license",
            "THIRD_PARTY_NOTICES.txt": b"fixture notices",
            "INTEGRATION.md": b"fixture integration documentation",
            "integration.json": (release.ROOT / "integration/contract.json").read_bytes(),
            "licenses/Mozilla-about-license.html": b"fixture native license",
            "licenses/Rust-0000.txt": b"fixture Rust license",
            "rust-license-index.json": encode({"schema": 1, "entries": {
                "licenses/Rust-0000.txt": "fixture-1/LICENSE"}}),
            "rust-dependencies.json": encode({"schema": 1, "packages": []}),
        }
        for name in runtime["libraries"]:
            files["lib/" + name] = name.encode()
        mozilla = {
            "schema": 1,
            "firefox_version": runtime["firefox_version"],
            "nss_version": runtime["nss_version"],
            "archive_url": runtime["base_url"] + runtime["archives"]["amd64"]["path"],
            "archive_sha256": runtime["archives"]["amd64"]["sha256"],
            "source_url": runtime["base_url"] + runtime["source"]["path"],
            "source_sha256": runtime["source"]["sha256"],
            "libraries": {name: digest(files["lib/" + name]) for name in runtime["libraries"]},
        }
        provenance = dict(native)
        if drift == "archive":
            mozilla["archive_sha256"] = "0" * 64
        if drift == "revision":
            provenance["neqo_commit"] = "0" * 40
        if drift == "license":
            files["licenses/Mozilla-about-license.html"] = b"changed license"
        files["mozilla-runtime.json"] = encode(mozilla)
        files["neqo-provenance.json"] = encode(provenance)
        build = {
            "schema": 1, "product": "protocol-core", "integration_schema": 1,
            "version": TAG, "commit": COMMIT, "target": "linux/amd64/mozilla",
            "engine": "mozilla", "build_flavor": "mozilla",
            "protocol_draft": "vetroff-draft-0", "experimental": True,
            "native_compiled": True, "tests_run": False, "binary_executed": False,
            "tls_backends": ["nss"], "quic_backends": ["neqo"],
            "nss_version": native["nss_version"], "neqo_version": native["neqo_version"],
            "neqo_revision": native["neqo_commit"], "rust_toolchain": native["rust_toolchain"],
            "runtime": {"kind": "bundled-mozilla", "mozilla": mozilla,
                        "neqo_provenance_sha256": digest(files["neqo-provenance.json"]),
                        "rust_dependencies_sha256": digest(files["rust-dependencies.json"])},
            "asset_sha256": {name: digest(data) for name, data in files.items()},
        }
        if drift == "extra_tls":
            build["tls_backends"].append("go")
        if drift == "extra_quic":
            build["quic_backends"].append("quic-go")
        if drift == "compiler":
            build["rust_toolchain"] = "1.99.1"
        files["build.json"] = encode(build)
        archive = path / f"vetroff_{TAG[1:]}_linux_amd64_mozilla.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for name, data in sorted(files.items()):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = 0o755 if name == "vetroff" else 0o644
                tar.addfile(member, io.BytesIO(data))
        metadata = path / (archive.name + ".metadata.json")
        metadata.write_bytes(encode({
            "schema": 1, "version": TAG, "commit": COMMIT,
            "target": "linux/amd64/mozilla", "artifact": archive.name,
            "tests_run": False, "published": False,
            "size": archive.stat().st_size, "sha256": digest(archive.read_bytes()),
        }))
        return archive, metadata

    def test_complete_locked_fixture_and_self_consistent_drift(self):
        native, runtime = release.trusted_native_pins()
        # The fixture has synthetic license bytes. Only this expected digest
        # is overridden; all version, source and library pins remain real.
        runtime = dict(runtime, license_sha256=hashlib.sha256(b"fixture native license").hexdigest())
        with patch.object(release, "trusted_native_pins", return_value=(native, runtime)):
            with tempfile.TemporaryDirectory() as tmp:
                a, m = self.make_complete(Path(tmp), native, runtime)
                result = release.validate_bundle(a, m, TAG, COMMIT)
                self.assertTrue(result["verified"])
            for drift, message in (
                    ("extra_tls", "NSS support"),
                    ("extra_quic", "Neqo support"),
                    ("compiler", "rust_toolchain"),
                    ("archive", "trusted lock: archive_sha256"),
                    ("revision", "Neqo provenance differs"),
                    ("license", "license digest differs")):
                with self.subTest(drift=drift), tempfile.TemporaryDirectory() as tmp:
                    a, m = self.make_complete(Path(tmp), native, runtime, drift=drift)
                    with self.assertRaisesRegex(ValueError, message):
                        release.validate_bundle(a, m, TAG, COMMIT)

    def test_rejects_external_checksum_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, m = self.make(Path(tmp), tamper=True)
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                release.validate_bundle(a, m, TAG, COMMIT)

    def test_rejects_traversal_before_extracting(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, m = self.make(Path(tmp), member_name="../leak.txt")
            with self.assertRaisesRegex(ValueError, "unsafe"):
                release.validate_bundle(a, m, TAG, COMMIT)

    def test_rejects_missing_required_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, m = self.make(Path(tmp))
            with self.assertRaisesRegex(ValueError, "missing essential"):
                release.validate_bundle(a, m, TAG, COMMIT)

    def test_rejects_untrusted_expected_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, m = self.make(Path(tmp))
            with self.assertRaisesRegex(ValueError, "trusted full"):
                release.validate_bundle(a, m, TAG, "unknown")

    def test_release_metadata_must_not_claim_tests_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, m = self.make(Path(tmp))
            data = json.loads(m.read_text())
            data["tests_run"] = True
            m.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "tests_run"):
                release.validate_bundle(a, m, TAG, COMMIT)


if __name__ == "__main__":
    unittest.main()
