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
PROFILE_PAIRS = (("baseline", "compact"), ("baseline", "lite"), ("compact", "lite"))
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
        "packaging_adjustment": record.get("packaging_adjustment"),
        "mozconfig_sha256": record.get("mozconfig_sha256"),
        "size": android.archive_size_report(aar),
        "native_libraries": inspect_dependencies(aar, libraries),
    }


def compare_profiles(reference_aar, reference_provenance, candidate_aar,
                     candidate_provenance, reference_profile, candidate_profile):
    if (reference_profile, candidate_profile) not in PROFILE_PAIRS:
        raise ValueError("unsupported comparison profile pair")
    reference = inspect(reference_aar, reference_provenance, reference_profile)
    candidate = inspect(candidate_aar, candidate_provenance, candidate_profile)
    for field in ("source_revision", "source_lock_sha256", "module_sha256"):
        if reference[field] != candidate[field]:
            raise ValueError("incomparable archives: " + field)
    if reference_profile == "compact":
        # Isolate the Lite flag only when both builds used the same
        # recorded experimental packaging transformation.
        adjustment = reference.get("packaging_adjustment")
        if (not isinstance(adjustment, dict)
                or adjustment.get("path") != android.PACKAGING_FILE
                or adjustment.get("android_instrumentation_archive") is not False
                or not re.fullmatch(r"[a-f0-9]{64}", adjustment.get("sha256", ""))
                or adjustment != candidate.get("packaging_adjustment")):
            raise ValueError("incomparable archives: packaging adjustment")
    before = reference["size"]["aar_bytes"]
    after = candidate["size"]["aar_bytes"]
    old_libs, new_libs = reference["native_libraries"], candidate["native_libraries"]
    return {
        "schema": 1,
        "runtime_qualified": False,
        "reference_profile": reference_profile,
        "candidate_profile": candidate_profile,
        reference_profile: reference,
        candidate_profile: candidate,
        "aar_bytes_saved": before - after,
        "aar_percent_saved": round(100 * (before - after) / before, 3),
        "native_entries_removed": sorted(set(old_libs) - set(new_libs)),
        "native_entries_added": sorted(set(new_libs) - set(old_libs)),
        "native_dependency_changes": {
            name: {
                "removed": sorted(set(old_libs[name].get("needed", [])) -
                                  set(new_libs[name].get("needed", []))),
                "added": sorted(set(new_libs[name].get("needed", [])) -
                                set(old_libs[name].get("needed", []))),
            }
            for name in sorted(set(old_libs) & set(new_libs))
            if old_libs[name].get("needed", []) != new_libs[name].get("needed", [])
        },
    }


def compare(baseline_aar, baseline_provenance, compact_aar, compact_provenance):
    return compare_profiles(baseline_aar, baseline_provenance, compact_aar,
                            compact_provenance, "baseline", "compact")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-aar", "--baseline-aar", required=True, type=Path)
    parser.add_argument("--reference-provenance", "--baseline-provenance",
                        required=True, type=Path)
    parser.add_argument("--candidate-aar", "--compact-aar", required=True, type=Path)
    parser.add_argument("--candidate-provenance", "--compact-provenance",
                        required=True, type=Path)
    parser.add_argument("--reference-profile", choices=("baseline", "compact"),
                        default="baseline")
    parser.add_argument("--candidate-profile", choices=("compact", "lite"),
                        default="compact")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    inputs = (args.reference_aar, args.reference_provenance,
              args.candidate_aar, args.candidate_provenance)
    if args.out.resolve() in {path.resolve() for path in inputs}:
        parser.error("output must not overwrite an input")
    report = compare_profiles(*inputs, args.reference_profile, args.candidate_profile)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
