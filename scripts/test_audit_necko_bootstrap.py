from pathlib import Path
import unittest
from unittest.mock import patch

import audit_necko_bootstrap as audit


class BootstrapAuditTests(unittest.TestCase):
    def fixture(self):
        files = {}
        for _, path, anchors in audit.CONTRACT:
            files[path] = files.get(path, "") + "\n".join(anchors) + "\n"
        return files

    def test_contract_evidence(self):
        files = self.fixture()
        evidence = audit.inspect_contract(files.__getitem__)
        self.assertEqual(len(evidence), len(audit.CONTRACT))
        self.assertEqual(evidence[0]["anchors"][0]["line"], 1)
        self.assertEqual(len(evidence[0]["source_text_sha256"]), 64)

    def test_missing_anchor_rejected(self):
        files = self.fixture()
        name, path, anchors = audit.CONTRACT[0]
        files[path] = files[path].replace(anchors[0], "removed")
        with self.assertRaisesRegex(ValueError, name):
            audit.inspect_contract(files.__getitem__)

    def test_reordered_anchor_rejected(self):
        files = self.fixture()
        name, path, anchors = next(
            item for item in audit.CONTRACT if item[0] == "one-shot-bootstrap")
        self.assertGreater(len(anchors), 1)
        files[path] = "\n".join(reversed(anchors))
        with self.assertRaisesRegex(ValueError, name):
            audit.inspect_contract(files.__getitem__)

    def test_wrong_checkout_rejected(self):
        with patch.object(audit.build_necko, "load_lock",
                          return_value={"revision": "a" * 40}), \
             patch.object(audit.build_necko, "git", return_value="b" * 40):
            with self.assertRaisesRegex(ValueError, "revision"):
                audit.audit(Path("/unused"))


if __name__ == "__main__":
    unittest.main()
