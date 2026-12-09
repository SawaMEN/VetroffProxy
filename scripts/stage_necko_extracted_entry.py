#!/usr/bin/env python3
"""Stage and verify the combined private Gecko bootstrap, not a runtime."""
import argparse
import json
import subprocess
from pathlib import Path

import build_necko
import stage_necko_xpcom_adapter as base

EXTRA = {
    "directory_provider.h": "directory_provider.h",
    "directory_provider.cpp": "VetroffNeckoDirectoryProvider.cpp",
    "omnijar_preflight.h": "omnijar_preflight.h",
    "omnijar_preflight.cpp": "VetroffNeckoOmnijar.cpp",
    "extracted_entry.h": "extracted_entry.h",
    "extracted_entry.cpp": "VetroffNeckoExtractedEntry.cpp",
    "host_entry.h": "host_entry.h",
    "jni_preflight.h": "jni_preflight.h",
    "runtime_paths.h": "runtime_paths.h",
    "stop_loop.h": "stop_loop.h",
    "gecko_loop.h": "gecko_loop.h",
    "android/native/process_bridge.h": "android/native/process_bridge.h",
    "android/native/process_bridge.cpp": "android/native/VetroffNeckoProcessBridge.cpp",
    "android/native/extracted_backend.h": "android/native/extracted_backend.h",
    "android/native/extracted_backend.cpp": "android/native/VetroffNeckoExtractedBackend.cpp",
    "android/native/jni_probe_fixture.cpp": "android/native/VetroffNeckoJniProbeFixture.cpp",
    "android/native/stop_handoff.h": "android/native/stop_handoff.h",
}
STEMS = tuple(Path(name).stem for name in (*base.FILES.values(), *EXTRA.values())
              if name.endswith(".cpp"))
EXPERIMENT = "combined-extracted-entry"
SYMBOLS = "toolkit/library/libxul.symbols"
JNI_EXPORTS = (
    "Java_org_vetroff_necko_bootstrap_NativeProcessBackend_nativeRun",
    "Java_org_vetroff_necko_bootstrap_NativeProcessBackend_nativeStop",
    "Java_org_vetroff_necko_bootstrap_JniProbeService_nativeRegisterFixture",
    "Java_org_vetroff_necko_bootstrap_JniProbeService_nativeAwaitFixture",
)


def add_jni_exports(original):
    marker = "#ifdef ANDROID\n"
    if original.count(marker) != 1 or any(name in original for name in JNI_EXPORTS):
        raise ValueError("unexpected libxul symbol list")
    return original.replace(marker, marker + "\n".join(JNI_EXPORTS) + "\n", 1)


def verify_dynamic_symbols(output):
    found = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].endswith(":"):
            continue
        name = fields[7].split("@", 1)[0]
        if (name in JNI_EXPORTS and fields[3:6] == ["FUNC", "GLOBAL", "DEFAULT"]
                and fields[6].isdigit() and int(fields[6]) > 0):
            found.add(name)
    if found != set(JNI_EXPORTS):
        raise ValueError("missing defined JNI export: " + ", ".join(sorted(set(JNI_EXPORTS) - found)))
    return sorted(found)


def verify_linked_library(path):
    if not path.is_file():
        raise ValueError("linked libxul.so is missing")
    with path.open("rb") as stream:
        header = stream.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or header[16:24] != b"\x03\x00\xb7\x00\x01\x00\x00\x00"
            or path.stat().st_size <= 64):
        raise ValueError("linked libxul is not AArch64 ET_DYN")
    output = subprocess.check_output(
        ["readelf", "--dyn-syms", "--wide", str(path)], text=True, encoding="utf-8")
    return {"bytes": path.stat().st_size, "sha256": build_necko.sha256(path),
            "jni_exports": verify_dynamic_symbols(output)}


def stage(source, out, jobs):
    source, out = source.resolve(), out.resolve()
    inputs = build_necko.ROOT / "experiments/necko-bootstrap"
    payloads = {target: (inputs / name).read_bytes() for name, target in EXTRA.items()}
    symbols = build_necko.checked_path(source, SYMBOLS)
    original_symbols = symbols.read_text(encoding="utf-8")
    updated_symbols = add_jni_exports(original_symbols)
    base.stage(source, out, jobs)
    if symbols.read_text(encoding="utf-8") != original_symbols:
        raise ValueError("locked patches changed libxul exports")
    symbols.write_text(updated_symbols, encoding="utf-8")
    dest = build_necko.checked_path(source, base.SUBDIR)
    manifest = build_necko.checked_path(source, base.BUILD)
    original = manifest.read_text(encoding="utf-8")
    if not original.endswith(base.SUFFIX):
        raise ValueError("unexpected staged adapter manifest")
    if any((dest / name).exists() for name in payloads):
        raise ValueError("combined source collision")
    for name, data in payloads.items():
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    additions = [name for name in payloads if name.endswith(".cpp")]
    suffix = "SOURCES += [\n" + "".join(
        '    "vetroff_necko_bootstrap/' + name + '",\n'
        for name in sorted(additions, key=str.lower)
    ) + "]\n"
    manifest.write_text(original + suffix, encoding="utf-8")
    record_path = out / "provenance.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record.update(experiment=EXPERIMENT, expected_objects=list(STEMS),
                  expected_jni_exports=list(JNI_EXPORTS))
    record["staged_sources"].update({
        str(path.relative_to(source)): build_necko.sha256(path)
        for path in [manifest, symbols, *(dest / name for name in payloads)]
    })
    record_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def verify(source, out):
    source, out = source.resolve(), out.resolve()
    record_path = out / "provenance.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if (record.get("experiment") != EXPERIMENT
            or record.get("expected_objects") != list(STEMS)
            or record.get("expected_jni_exports") != list(JNI_EXPORTS)
            or record.get("status") != "source-prepared"
            or record.get("target_platform") != "android-arm64"):
        raise ValueError("unexpected combined experiment provenance")
    if build_necko.sha256(out / "mozconfig") != record.get("mozconfig_sha256"):
        raise ValueError("changed build configuration")
    expected = {base.BUILD, SYMBOLS, *(base.SUBDIR + "/" + name
                              for name in (*base.FILES.values(), *EXTRA.values()))}
    if set(record["staged_sources"]) != expected:
        raise ValueError("incomplete staged source evidence")
    for name, digest in record["staged_sources"].items():
        if build_necko.sha256(build_necko.checked_path(source, name)) != digest:
            raise ValueError("changed staged source: " + name)
    packaging = record["packaging_adjustment"]
    if (packaging["path"] != base.build_necko_android.PACKAGING_FILE
            or packaging["android_instrumentation_archive"] is not False
            or build_necko.sha256(build_necko.checked_path(source, packaging["path"]))
            != packaging["sha256"]):
        raise ValueError("changed packaging configuration")
    objects = {}
    for stem in STEMS:
        matches = list((out / "obj/xpcom/build").rglob(stem + ".o"))
        if len(matches) != 1:
            raise ValueError("expected exactly one native object: " + stem)
        path = matches[0]
        with path.open("rb") as stream:
            header = stream.read(64)
        if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
                or header[16:20] != b"\x01\x00\xb7\x00"
                or header[20:24] != b"\x01\x00\x00\x00"
                or path.stat().st_size <= 64):
            raise ValueError("invalid AArch64 relocatable object: " + stem)
        objects[stem] = {"bytes": path.stat().st_size,
                         "sha256": build_necko.sha256(path)}
    linked = verify_linked_library(out / "obj/dist/bin/libxul.so")
    record.update(status="android-objects-and-jni-exports-verified-not-runtime-tested",
                  objects=objects, linked_library=linked, standalone_runtime_built=False,
                  runtime_qualified=False)
    record_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--verify-objects", action="store_true")
    args = parser.parse_args()
    if args.verify_objects:
        verify(args.source, args.out)
    else:
        stage(args.source, args.out, args.jobs)


if __name__ == "__main__":
    main()
