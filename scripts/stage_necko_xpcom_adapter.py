#!/usr/bin/env python3
"""Stage the private Gecko-side entry adapter for an isolated compile experiment."""
import argparse
import json
from pathlib import Path

import build_necko
import build_necko_android

BUILD = "xpcom/build/moz.build"
SUBDIR = "xpcom/build/vetroff_necko_bootstrap"
FILES = {
    "entry.h": "entry.h",
    "entry.cpp": "VetroffNeckoEntry.cpp",
    "xpcom_adapter.h": "xpcom_adapter.h",
    "xpcom_adapter.cpp": "VetroffNeckoXPCOM.cpp",
}
SUFFIX = (
    '\n# Vetroff experimental compile-only entry (not called by GeckoView).\n'
    'SOURCES += [\n'
    '    "vetroff_necko_bootstrap/VetroffNeckoEntry.cpp",\n'
    '    "vetroff_necko_bootstrap/VetroffNeckoXPCOM.cpp",\n'
    ']\n'
)


def stage(source, out, jobs):
    source, out = source.resolve(), out.resolve()
    if out == source or out.is_relative_to(source) or out.exists():
        raise ValueError("use a fresh output directory outside the Mozilla checkout")
    lock = build_necko.load_lock()
    if build_necko.git(source, "rev-parse", "HEAD") != lock["revision"]:
        raise ValueError("wrong pinned Gecko revision")
    if build_necko.git(source, "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("use a clean Gecko checkout for this experiment")
    manifest = build_necko.checked_path(source, BUILD)
    original = manifest.read_text(encoding="utf-8")
    if original.count('FINAL_LIBRARY = "xul"') != 1 or SUFFIX in original:
        raise ValueError("unexpected XPCOM build manifest")
    dest = build_necko.checked_path(source, SUBDIR)
    if dest.exists():
        raise ValueError("experimental source directory already exists")
    inputs = build_necko.ROOT / "experiments/necko-bootstrap"
    payloads = {target: (inputs / name).read_bytes() for name, target in FILES.items()}
    config = build_necko_android.mozconfig(out / "obj", jobs, "compact")
    # Compact disables WebRTC; upstream instrumentation camera tests require it.
    # Reuse the pinned library-only packaging transform, as in Android builds.
    packaging_path, packaging_text = build_necko_android.planned_packaging(source)
    build_necko.prepare(source, lock)
    if build_necko_android.planned_packaging(source) != (packaging_path, packaging_text):
        raise ValueError("locked patches changed Android archive tasks")
    packaging_path.write_text(packaging_text, encoding="utf-8")
    if manifest.read_text(encoding="utf-8") != original:
        raise ValueError("locked patches changed the XPCOM build manifest")
    dest.mkdir()
    for name, data in payloads.items():
        (dest / name).write_bytes(data)
    manifest.write_text(original + SUFFIX, encoding="utf-8")
    out.mkdir(parents=True)
    (out / "mozconfig").write_text(config, encoding="utf-8")
    record = {
        "schema": 1,
        "status": "source-prepared",
        "target_platform": "android-arm64",
        "source_revision": lock["revision"],
        "source_lock_sha256": build_necko.sha256(build_necko.LOCK),
        "mozconfig_sha256": build_necko.sha256(out / "mozconfig"),
        "staged_sources": {str(path.relative_to(source)): build_necko.sha256(path)
                           for path in [manifest, *(dest / name for name in payloads)]},
        "packaging_adjustment": {
            "path": build_necko_android.PACKAGING_FILE,
            "sha256": build_necko.sha256(packaging_path),
            "android_instrumentation_archive": False,
        },
        "standalone_runtime_built": False,
        "runtime_qualified": False,
    }
    (out / "provenance.json").write_text(json.dumps(record, indent=2) + "\n")


def verify_objects(out):
    out = out.resolve()
    record_path = out / "provenance.json"
    record = json.loads(record_path.read_text())
    if record.get("status") != "source-prepared" or record.get("target_platform") != "android-arm64":
        raise ValueError("unexpected experiment provenance")
    if build_necko.sha256(out / "mozconfig") != record.get("mozconfig_sha256"):
        raise ValueError("changed build configuration")
    objects = {}
    for stem in ("VetroffNeckoEntry", "VetroffNeckoXPCOM"):
        matches = list((out / "obj/xpcom/build").rglob(stem + ".o"))
        if len(matches) != 1:
            raise ValueError("expected exactly one native object: " + stem)
        path = matches[0]
        with path.open("rb") as stream:
            header = stream.read(64)
        # ELF64 little-endian relocatable AArch64 object.
        if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
                or header[16:20] != b"\x01\x00\xb7\x00"):
            raise ValueError("not an AArch64 relocatable ELF: " + stem)
        objects[stem] = {"bytes": path.stat().st_size, "sha256": build_necko.sha256(path)}
    record.update(status="android-objects-compiled-not-runtime-tested", objects=objects)
    record_path.write_text(json.dumps(record, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--verify-objects", action="store_true")
    args = parser.parse_args()
    if args.verify_objects:
        verify_objects(args.out)
    elif args.source is None:
        parser.error("--source is required to stage")
    else:
        stage(args.source, args.out, args.jobs)


if __name__ == "__main__":
    main()
