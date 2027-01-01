#!/usr/bin/env python3
"""Verify an unpacked, explicitly experimental Necko consumer kit."""
import argparse
import hashlib
import json
from pathlib import Path
import re

FILES = {
    "geckoview-android-arm64.aar", "vetroff-tun-android-arm64.aar",
    "candidate-integration.jar", "necko-provenance.json", "necko-mozconfig",
    "comparison.json", "integration-compile.json",
}
DIGEST = re.compile(r"[a-f0-9]{64}")


def sha256(path):
    with path.open("rb") as stream:
        if hasattr(hashlib, "file_digest"):
            return hashlib.file_digest(stream, "sha256").hexdigest()
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
        return h.hexdigest()


def verify(folder):
    expected = FILES | {"manifest.json", "README.txt", "SHA256SUMS"}
    entries = {path.name: path for path in folder.iterdir()}
    if set(entries) != expected or any(
        path.is_symlink() or not path.is_file() for path in entries.values()
    ):
        raise ValueError("unexpected kit files or nonregular entry")
    manifest = json.loads(entries["manifest.json"].read_text(encoding="utf-8"))
    profile = manifest.get("profile")
    if (manifest.get("schema") != 1 or profile not in ("compact", "lite")
            or manifest.get("purpose") != "experimental-consumer-testing-only"
            or manifest.get("runtime_qualified") is not False
            or manifest.get("release_eligible") is not False
            or set(manifest.get("files", {})) != FILES):
        raise ValueError("invalid experimental kit manifest")
    sums = {}
    for line in entries["SHA256SUMS"].read_text(encoding="utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if (not separator or not DIGEST.fullmatch(digest)
                or name not in expected - {"SHA256SUMS"} or name in sums):
            raise ValueError("invalid checksum entry")
        sums[name] = digest
    if set(sums) != expected - {"SHA256SUMS"}:
        raise ValueError("incomplete checksums")
    for name, digest in sums.items():
        path = entries[name]
        if sha256(path) != digest:
            raise ValueError("checksum mismatch: " + name)
        if name in FILES:
            if manifest["files"][name] != {
                "bytes": path.stat().st_size, "sha256": digest,
            }:
                raise ValueError("manifest mismatch: " + name)
    comparison = json.loads(entries["comparison.json"].read_text())
    compiled = json.loads(entries["integration-compile.json"].read_text())
    provenance = json.loads(entries["necko-provenance.json"].read_text())
    if (comparison.get("candidate_profile") != profile
            or comparison.get("runtime_qualified") is not False
            or compiled.get("runtime_qualified") is not False
            or compiled.get("integration_compile") is not True
            or compiled.get("consumer_compile") is not True
            or any(compiled.get(key) != manifest.get(key)
                   for key in ("candidate_run", "tun_run"))
            or provenance.get("build_profile") != profile
            or provenance.get("proxy_runtime_qualified") is not False
            or provenance.get("status") != "archive-checked-not-runtime-tested"
            or provenance.get("aar", {}).get("sha256") != sums["geckoview-android-arm64.aar"]
            or provenance.get("mozconfig_sha256") != sums["necko-mozconfig"]
            or comparison.get(profile, {}).get("aar_sha256") != sums["geckoview-android-arm64.aar"]
            or provenance.get("source_revision") != manifest.get("source_revision")
            or provenance.get("embedded_module", {}).get("sha256") != manifest.get("module_sha256")):
        raise ValueError("inconsistent kit evidence")
    return profile


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    print("Verified experimental kit:", verify(args.folder))
