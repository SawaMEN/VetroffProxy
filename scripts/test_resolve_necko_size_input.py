"""Exercise selection without real GitHub calls, using deterministic gh fixtures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/resolve_necko_size_input.sh"
HEAD = "a" * 40
REPO = "example/repository"


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "jq and bash required")
class ResolveSizeInputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        gh = self.root / "gh"
        gh.write_text("""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
data = json.loads(Path(os.environ["GH_FIXTURE"]).read_text())
for arg in sys.argv[1:]:
    if "/actions/workflows/" in arg:
        print(json.dumps({"workflow_runs": data["runs"]}))
        break
    if "/actions/runs/" in arg:
        suffix = arg.split("/actions/runs/")[1]
        run = int(suffix.split("/")[0])
        if "/artifacts" in suffix:
            print(json.dumps({"artifacts": data["artifacts"].get(str(run), [])}))
        else:
            print(json.dumps(next(r for r in data["runs"] if r["id"] == run)))
        break
else:
    raise SystemExit(2)
""")
        gh.chmod(0o755)
        self.workflow = "necko-android-experiment.yml"
        self.key = "BASELINE_RUN"

    def run_record(self, run_id, **changes):
        return dict(id=run_id, path=".github/workflows/" + self.workflow,
                    head_repository={"full_name": REPO}, head_branch="main",
                    head_sha=HEAD, status="completed", conclusion="success") | changes

    def artifacts(self, expired=False):
        return [dict(name=name, expired=expired, size_in_bytes=100)
                for name in ("android-necko-geckoview-module-unqualified",
                             "android-necko-build-provenance")]

    def run_selector(self, selected, runs, artifacts):
        fixture = self.root / "data.json"
        fixture.write_text(json.dumps({"runs": runs, "artifacts": artifacts}))
        output = self.root / "github-env"
        output.unlink(missing_ok=True)
        env = dict(os.environ, PATH=str(self.root) + ":" + os.environ["PATH"],
                   GITHUB_ENV=str(output), GITHUB_REPOSITORY=REPO, GH_FIXTURE=str(fixture))
        result = subprocess.run(["bash", str(SCRIPT), self.workflow, selected, self.key, HEAD],
                                text=True, capture_output=True, env=env)
        return result, output.read_text() if output.exists() else ""

    def test_auto_ignores_expired_and_wrong_revision(self):
        runs = [self.run_record(1), self.run_record(2), self.run_record(3, head_sha="b" * 40)]
        result, output = self.run_selector("auto", runs, {
            "1": self.artifacts(), "2": self.artifacts(expired=True), "3": self.artifacts()})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, "BASELINE_RUN=1\n")

    def test_explicit_foreign_or_expired_fails(self):
        for run, artifacts in [
            (self.run_record(1, head_repository={"full_name": "other/repo"}), self.artifacts()),
            (self.run_record(1), self.artifacts(expired=True)),
            (self.run_record(1), self.artifacts()[:1]),
        ]:
            with self.subTest(run=run, artifacts=artifacts):
                result, output = self.run_selector("1", [run], {"1": artifacts})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(output, "")
