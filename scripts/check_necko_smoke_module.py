"""Check provenance and module bytes before consuming the Android native module."""
import json
from pathlib import Path
import sys

import build_necko
import necko_android_dependencies
import stage_necko_android_module as module


def verify(aar, provenance):
    record = json.loads(provenance.read_text(encoding="utf-8"))
    embedded = record.get("embedded_module", {})
    if (record.get("target_platform") != "android-arm64"
            or record.get("build_profile", "baseline") != "baseline"
            or record.get("source_revision") != build_necko.load_lock()["revision"]
            or record.get("source_lock_sha256") != build_necko.sha256(build_necko.LOCK)
            or record.get("status") != "archive-checked-not-runtime-tested"
            or record.get("proxy_runtime_qualified") is not False
            or embedded.get("bridge_schema") != 1
            or embedded.get("autostart") is not False
            or embedded.get("archive_verified") is not True):
        raise ValueError("unqualified module build provenance")
    necko_android_dependencies.verify_record(record)
    if record.get("aar", {}).get("sha256") != build_necko.sha256(aar):
        raise ValueError("AAR digest mismatch")
    module.verify_packaged_module(aar, embedded.get("sha256"))
    print("Module artifact verified for Android integration")


if __name__ == "__main__":
    verify(Path(sys.argv[1]), Path(sys.argv[2]))
