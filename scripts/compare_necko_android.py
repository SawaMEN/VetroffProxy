#!/usr/bin/env python3
"""Compare pinned Android Necko archives without loading native code."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

import build_necko
import build_necko_android as android
import stage_necko_android_module as module


MAX_LIBRARY_BYTES = 512 * 1024 * 1024
NEEDED = re.compile(r"\(NEEDED\)\s+Shared library: \[([^\]\r\n]+)\]")


def inspect_dependencies(aar, libraries):
    result = {}
    with tempfile.TemporaryDirectory() as folder, zipfile.ZipFile(aar) as archive:
        for name in libraries:
            info = archive.getinfo(name)
            if info.file_size > MAX_LIBRARY_BYTES:
                raise ValueError("native library exceeds inspection limit: " + name)
            # Never extract archive-controlled paths or execute the ELF.
            path = Path(folder) / "library.so"
            with archive.open(info) as source, path.open("wb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
            output = subprocess.run(
                ["readelf", "-dW", str(path)], check=True,
                capture_output=True, text=True, timeout=30,
                env={**os.environ, "LC_ALL": "C"},
            ).stdout
            if "Dynamic section at offset" not in output:
                raise ValueError("missing ELF dynamic section: " + name)
            result[name] = {
                "bytes": info.file_size,
                "compressed_bytes": info.compress_size,
                "needed": sorted(set(NEEDED.findall(output))),
            }
    return result


def inspect(aar, provenance, profile):
    record = json.loads(provenance.read_text(encoding="utf-8"))
    embedded = record.get("embedded_module", {})
    if (record.get("schema") != 1
            or record.get("target_platform") != "android-arm64"
            or record.get("build_profile", "baseline") != profile
            or record.get("source_revision") != build_necko.load_lock()["revision"]
            or record.get("source_lock_sha256") != build_necko.sha256(build_necko.LOCK)
            or record.get("status") != "archive-checked-not-runtime-tested"
            or record.get("proxy_runtime_qualified") is not False
            or embedded.get("bridge_schema") != 1
            or embedded.get("autostart") is not False
            or embedded.get("archive_verified") is not True):
        raise ValueError("invalid " + profile + " comparison provenance")
    if record.get("aar", {}).get("sha256") != build_necko.sha256(aar):
        raise ValueError("AAR digest mismatch: " + profile)
    module.verify_packaged_module(aar, embedded.get("sha256"))
    libraries = android.inspect_aar(aar)
    return {
        "profile": profile,
        "source_revision": record["source_revision"],
        "source_lock_sha256": record["source_lock_sha256"],
        "module_sha256": embedded["sha256"],
        "aar_sha256": record["aar"]["sha256"],
        "size": android.archive_size_report(aar),
        "native_libraries": inspect_dependencies(aar, libraries),
    }


def compare(baseline_aar, baseline_provenance, compact_aar, compact_provenance):
    baseline = inspect(baseline_aar, baseline_provenance, "baseline")
    compact = inspect(compact_aar, compact_provenance, "compact")
    for field in ("source_revision", "source_lock_sha256", "module_sha256"):
        if baseline[field] != compact[field]:
            raise ValueError("incomparable archives: " + field)
    before = baseline["size"]["aar_bytes"]
    after = compact["size"]["aar_bytes"]
    return {
        "schema": 1,
        "runtime_qualified": False,
        "baseline": baseline,
        "compact": compact,
        "aar_bytes_saved": before - after,
        "aar_percent_saved": round(100 * (before - after) / before, 3),
        "native_entries_removed": sorted(set(baseline["native_libraries"]) -
                                         set(compact["native_libraries"])),
        "native_entries_added": sorted(set(compact["native_libraries"]) -
                                       set(baseline["native_libraries"])),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline-aar", "baseline-provenance",
                 "compact-aar", "compact-provenance", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    inputs = (args.baseline_aar, args.baseline_provenance,
              args.compact_aar, args.compact_provenance)
    if args.out.resolve() in {path.resolve() for path in inputs}:
        parser.error("output must not overwrite an input")
    report = compare(*inputs)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
