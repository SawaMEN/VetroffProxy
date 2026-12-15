import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import check_necko_smoke_module as check


class SmokeModuleTests(unittest.TestCase):
    def test_digest_and_provenance(self):
        with tempfile.TemporaryDirectory() as folder:
            aar = Path(folder) / "fixture.aar"
            manifest = Path(folder) / "provenance.json"
            payload = b"export const fixture = 1;"
            omni = io.BytesIO()
            with zipfile.ZipFile(omni, "w") as archive:
                archive.writestr("modules/VetroffRuntime.sys.mjs", payload)
            with zipfile.ZipFile(aar, "w") as archive:
                archive.writestr("assets/omni.ja", omni.getvalue())
            record = {
                "target_platform": "android-arm64",
                "source_revision": check.build_necko.load_lock()["revision"],
                "gecko_native_dependencies": check.necko_android_dependencies.expected(check.build_necko.load_lock()["revision"]),
                "source_lock_sha256": check.build_necko.sha256(check.build_necko.LOCK),
                "status": "archive-checked-not-runtime-tested",
                "proxy_runtime_qualified": False,
                "aar": {"sha256": check.build_necko.sha256(aar)},
                "embedded_module": {
                    "bridge_schema": 1, "autostart": False,
                    "archive_verified": True,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                },
            }
            manifest.write_text(json.dumps(record))
            check.verify(aar, manifest)
            native = record.pop("gecko_native_dependencies")
            manifest.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, "dependency provenance"):
                check.verify(aar, manifest)
            record["gecko_native_dependencies"] = native
            record["build_profile"] = "compact"
            manifest.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, "provenance"):
                check.verify(aar, manifest)
            record["build_profile"] = "baseline"
            record["embedded_module"]["bridge_schema"] = 2
            manifest.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, "provenance"):
                check.verify(aar, manifest)
            record["embedded_module"]["bridge_schema"] = 1
            record["aar"]["sha256"] = "0" * 64
            manifest.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, "AAR digest"):
                check.verify(aar, manifest)


if __name__ == "__main__":
    unittest.main()
