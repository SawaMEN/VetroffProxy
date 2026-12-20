#!/usr/bin/env python3
"""Verify Android AAR ABI and bindings; report comparable component sizes."""
import argparse
import io
import json
from pathlib import Path
import struct
import zipfile


MODULE_BINDINGS = {
    "sdk": ("androidsdk", "Androidsdk"),
    "tun": ("androidtun", "Androidtun"),
}


def check(path, kind="sdk", *, abi="arm64-v8a"):
    machine, arch = {"arm64-v8a": (183, "AArch64"), "x86_64": (62, "x86-64")}[abi]
    package, module = MODULE_BINDINGS[kind]
    prefix = "com/vetroff/" + package + "/"
    with zipfile.ZipFile(path) as aar:
        entries = aar.namelist()
        if len(entries) != len(set(entries)):
            raise ValueError("duplicate AAR entry")
        libraries = [n for n in entries if n.startswith("jni/") and n.endswith(".so")]
        if libraries != [f"jni/{abi}/libgojni.so"]:
            raise ValueError(f"expected only {abi} libgojni.so; got " + str(libraries))
        if "classes.jar" not in entries:
            raise ValueError("missing Java API")
        native = aar.getinfo(libraries[0])
        # Only the ELF header is needed for ABI verification.
        with aar.open(native) as binary:
            elf = binary.read(64)
        if len(elf) < 64 or elf[:4] != bytes([127, 69, 76, 70]) or elf[4] != 2 or elf[5] != 1:
            raise ValueError("not ELF64 little-endian")
        if struct.unpack_from("<H", elf, 18)[0] != machine:
            raise ValueError(f"JNI binary is not {arch}")
        java = aar.getinfo("classes.jar")
        with zipfile.ZipFile(io.BytesIO(aar.read(java))) as jar:
            classes = jar.namelist()
            if len(classes) != len(set(classes)):
                raise ValueError("duplicate Java binding entry")
            if prefix + "Session.class" not in classes:
                raise ValueError("missing Session binding")
            if prefix + module + ".class" not in classes:
                raise ValueError("missing " + module + " module binding")
            class_count = sum(name.endswith(".class") for name in classes)
        # Read through every entry in bounded chunks (ZipFile.testzip) to
        # retain CRC validation without loading the complete native library.
        corrupt = aar.testzip()
        if corrupt is not None:
            raise ValueError("corrupt AAR entry: " + corrupt)
        return {
            "schema": 1,
            "component": kind,
            "abi": abi,
            "aar_bytes": Path(path).stat().st_size,
            "native_bytes": native.file_size,
            "native_compressed_bytes": native.compress_size,
            "classes_jar_bytes": java.file_size,
            "java_class_count": class_count,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path)
    parser.add_argument("--kind", choices=MODULE_BINDINGS, default="sdk")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = json.dumps(check(args.aar, args.kind), indent=2, sort_keys=True) + "\n"
    if args.report is not None:
        args.report.write_text(report, encoding="utf-8")
    print(report, end="")
