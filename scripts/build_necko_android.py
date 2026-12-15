#!/usr/bin/env python3
"""Experimental Android ARM64 Gecko source build; not a proxy runtime yet."""

import argparse
import json
import os
from pathlib import Path
import re
import sys
import zipfile

import build_necko
import necko_android_dependencies
import stage_necko_android_module as runtime_module


TARGET = "android-arm64"
BUILD_PROFILES = ("baseline", "compact", "lite")
PACKAGING_FILE = "mobile/android/gradle.configure"
ARCHIVE_FUNCTION = "def gradle_android_archive_geckoview_tasks(build_config, appservices_in_tree):"
ARCHIVE_END = '\n\nset_config(\n    "GRADLE_ANDROID_ARCHIVE_GECKOVIEW_TASKS",'
ANDROID_TEST_TASK = """        "geckoview:assemble{geckoview.variant.name}AndroidTest".format(
            geckoview=build_config.geckoview
        ),
"""


def planned_packaging(source):
    """Omit the browser instrumentation APK from experimental AAR packaging."""
    def transform(original):
        if original.count(ARCHIVE_FUNCTION) != 1 or original.count(ARCHIVE_END) != 1:
            raise ValueError("unexpected Android archive task definition")
        start = original.index(ARCHIVE_FUNCTION)
        end = original.index(ARCHIVE_END, start)
        tasks = original[start:end]
        if tasks.count(ANDROID_TEST_TASK) != 1:
            raise ValueError("unexpected Android instrumentation archive task")
        return original[:start] + tasks.replace(ANDROID_TEST_TASK, "", 1) + original[end:]

    return runtime_module.checked_change(source, PACKAGING_FILE, transform)



def mozconfig(objdir, jobs, profile="baseline"):
    if profile not in BUILD_PROFILES:
        raise ValueError("unknown Android Gecko build profile")
    if not re.fullmatch(r"[/A-Za-z0-9_.-]+", str(objdir)):
        raise ValueError("Gecko object path must not contain shell metacharacters")
    if not 1 <= jobs <= 16:
        raise ValueError("Gecko jobs must be between 1 and 16")
    extra = ""
    if profile in ("compact", "lite"):
        # Experimental: trade compiler optimization level and unused browser
        # WebRTC functionality for size, not transport security or features.
        extra = "ac_add_options --enable-optimize=-Os\nac_add_options --disable-webrtc\n"
    if profile == "lite":
        # One additional upstream option relative to compact. It remains
        # a GeckoView build, not a standalone Necko runtime.
        extra += "ac_add_options --enable-geckoview-lite\n"
    return f"""mk_add_options MOZ_OBJDIR={objdir}
mk_add_options MOZ_MAKE_FLAGS=-j{jobs}
ac_add_options --enable-project=mobile/android
ac_add_options --target=aarch64-linux-android
ac_add_options --disable-debug
ac_add_options --disable-debug-symbols
{extra}"""


def inspect_aar(path):
    """Check packaging and architecture, not native runtime functionality."""
    import struct

    with zipfile.ZipFile(path) as aar:
        names = aar.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate GeckoView archive entry")
        libraries = [name for name in names
                     if name.startswith("jni/") and name.endswith(".so")]
        if not libraries or any(not name.startswith("jni/arm64-v8a/")
                                for name in libraries):
            raise ValueError("expected only Android ARM64 native libraries")
        required = {"jni/arm64-v8a/libxul.so",
                    "jni/arm64-v8a/libmozglue.so"}
        if not required <= set(libraries) or "classes.jar" not in names:
            raise ValueError("missing GeckoView runtime or Java API")
        for name in libraries:
            with aar.open(name) as stream:
                header = stream.read(64)
            if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
                    or struct.unpack_from("<H", header, 16)[0] != 3
                    or struct.unpack_from("<H", header, 18)[0] != 183
                    or struct.unpack_from("<I", header, 20)[0] != 1):
                raise ValueError("invalid Android AArch64 shared object: " + name)
        return sorted(libraries)


def archive_size_report(path):
    """Measure ZIP components without changing the Mozilla archive."""
    with zipfile.ZipFile(path) as aar:
        entries = [
            {"name": info.filename, "bytes": info.file_size,
             "compressed_bytes": info.compress_size}
            for info in aar.infolist() if not info.is_dir()
        ]
    entries.sort(key=lambda entry: (-entry["compressed_bytes"], entry["name"]))
    return {
        "aar_bytes": path.stat().st_size,
        "uncompressed_entry_bytes": sum(entry["bytes"] for entry in entries),
        "compressed_entry_bytes": sum(entry["compressed_bytes"] for entry in entries),
        "largest_entries": entries[:20],
    }


def build(source, out, jobs, prepare_only, include_runtime_module=False,
          profile="baseline"):
    source, out = source.resolve(), out.resolve()
    if out == source or out.is_relative_to(source):
        raise ValueError("keep build configuration outside the source checkout")
    config_text = mozconfig(out / "obj", jobs, profile)
    if not prepare_only and (out / "obj").exists():
        raise ValueError("use a fresh Android object directory for native compilation")
    lock = build_necko.load_lock()
    native_dependencies = necko_android_dependencies.verify_source(source, lock["revision"])
    # Reuse the pinned source/patch integrity contract, not the Linux
    # executable or its platform qualification. Android remains experimental.
    allowed = []
    packaging = None
    if include_runtime_module or profile != "baseline":
        if build_necko.git(source, "rev-parse", "HEAD") != lock["revision"]:
            raise ValueError("Gecko checkout revision differs from source lock")
    if include_runtime_module:
        # Validate permitted Android changes before accepting them in prepare.
        runtime_module.planned_files(source)
        allowed.extend((runtime_module.BUILD_FILE, runtime_module.STARTUP_FILE))
    if profile != "baseline":
        # Upstream archives include an instrumentation APK whose camera tests
        # require WebRTC. Do not compile that APK in our library-only experiment.
        packaging = planned_packaging(source)
        allowed.append(PACKAGING_FILE)
    build_necko.prepare(source, lock, additional_allowed=tuple(allowed))
    module_record = runtime_module.stage(source) if include_runtime_module else None
    packaging_record = None
    if packaging is not None:
        path, expected = packaging
        path.write_text(expected, encoding="utf-8")
        packaging_record = {
            "path": PACKAGING_FILE,
            "sha256": build_necko.sha256(path),
            "android_instrumentation_archive": False,
        }
    out.mkdir(parents=True, exist_ok=True)
    config = out / "mozconfig"
    config.write_text(config_text)
    provenance = {
        "schema": 1,
        "target_platform": TARGET,
        "build_profile": profile,
        "source_revision": lock["revision"],
        "gecko_native_dependencies": native_dependencies,
        "source_lock_sha256": build_necko.sha256(build_necko.LOCK),
        "mozconfig_sha256": build_necko.sha256(config),
        "status": "source-prepared",
        "proxy_runtime_qualified": False,
    }
    if module_record is not None:
        provenance["embedded_module"] = module_record
    if packaging_record is not None:
        provenance["packaging_adjustment"] = packaging_record
    manifest = out / "provenance.json"

    def record():
        manifest.write_text(json.dumps(provenance, indent=2) + "\n")

    record()
    if prepare_only:
        return
    env = os.environ.copy()
    env["MOZCONFIG"] = str(config)
    env["MOZ_OBJDIR"] = str(out / "obj")
    env.pop("MOZ_ARTIFACT_BUILDS", None)
    mach = [sys.executable, str(source / "mach"), "--no-interactive"]
    build_necko.run(mach + ["build"], source, env=env)
    provenance["status"] = "compiled-not-packaged"
    record()
    if module_record is not None:
        installed = out / "obj/dist/bin/modules" / runtime_module.MODULE_NAME
        if not installed.is_file() or build_necko.sha256(installed) != module_record["sha256"]:
            raise ValueError("generated runtime module missing from native build output")
        module_record["build_output_verified"] = True
        record()
    build_necko.run(mach + ["package"], source, env=env)
    build_necko.run(mach + ["android", "archive-geckoview"], source, env=env)
    provenance["status"] = "packaged-not-verified"
    record()
    candidates = sorted((out / "obj/gradle/build/mobile/android/geckoview/outputs/aar").glob("*.aar"))
    if len(candidates) != 1:
        raise ValueError("expected one GeckoView AAR; use a clean object directory")
    archive = candidates[0]
    provenance["libraries"] = inspect_aar(archive)
    if module_record is not None:
        runtime_module.verify_packaged_module(archive, module_record["sha256"])
        module_record["archive_verified"] = True
        record()
    # Keep one predictable artifact path independent of Gradle variant naming.
    import shutil
    packaged = out / "geckoview-android-arm64.aar"
    shutil.copyfile(archive, packaged)
    archive = packaged
    provenance["aar"] = {"name": archive.name,
                         "sha256": build_necko.sha256(archive)}
    provenance["size_report"] = archive_size_report(archive)
    provenance["status"] = "archive-checked-not-runtime-tested"
    record()
    print(archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--include-runtime-module", action="store_true",
                        help="stage the experimental internal Gecko module without autostart")
    parser.add_argument("--profile", choices=BUILD_PROFILES, default="baseline")
    args = parser.parse_args()
    build(args.source, args.out, args.jobs, args.prepare_only,
          args.include_runtime_module, args.profile)


if __name__ == "__main__":
    main()
