import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import necko_android_dependencies as deps


class AndroidDependenciesTests(unittest.TestCase):
    def test_pinned_inventory_and_separation(self):
        lock = deps.expected(deps.build_necko.load_lock()["revision"])
        self.assertEqual(lock["components"], {
            "neqo": {"version": "0.33.0"},
            "nss": {"version": "3.132", "beta": True},
            "nspr": {"version": "4.40", "beta": False},
        })
        record = {"source_revision": lock["gecko_revision"],
                  "gecko_native_dependencies": copy.deepcopy(lock)}
        deps.verify_record(record)
        record["gecko_native_dependencies"]["components"]["nss"]["beta"] = False
        with self.assertRaisesRegex(ValueError, "provenance"):
            deps.verify_record(record)
        with self.assertRaisesRegex(ValueError, "revision"):
            deps.expected("a" * 40)

    def test_sources_and_version_mismatch(self):
        lock = deps.expected(deps.build_necko.load_lock()["revision"])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in lock["source_blobs"]:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if name.endswith("Cargo.toml"):
                    path.write_text('[package]\nversion = "0.33.0"\n')
                elif name.endswith("nss.h"):
                    path.write_text('#define NSS_VERSION "3.132"\n#define NSS_BETA PR_TRUE\n')
                else:
                    path.write_text('#define PR_VERSION "4.40"\n#define PR_BETA PR_FALSE\n')
            def blob(_source, *_args):
                return lock["source_blobs"][str(Path(_args[-1]).relative_to(root))]
            with patch.object(deps.build_necko, "git", side_effect=blob):
                self.assertEqual(deps.verify_source(root, lock["gecko_revision"]), lock)
                (root / "security/nss/lib/nss/nss.h").write_text(
                    '#define NSS_VERSION "3.135"\n#define NSS_BETA PR_FALSE\n')
                with self.assertRaisesRegex(ValueError, "version"):
                    deps.verify_source(root, lock["gecko_revision"])
            with patch.object(deps.build_necko, "git", return_value="0" * 40):
                with self.assertRaisesRegex(ValueError, "blob"):
                    deps.verify_source(root, lock["gecko_revision"])
