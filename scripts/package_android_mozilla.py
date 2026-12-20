#!/usr/bin/env python3
"""Package the combined SDK/TUN AAR and inspect its native dependency closure."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

import check_android_aar


NSS = {"lib" + name + ".so" for name in (
    "freebl3", "nspr4", "nss3", "nssckbi", "nssutil3", "plc4", "plds4",
    "smime3", "softokn3", "sqlite3", "ssl3")}
NATIVE = NSS | {"libgojni.so", "libc++_shared.so"}
SYSTEM = {"libandroid.so", "libdl.so", "libc.so", "libm.so", "liblog.so"}
MACHINES = {"arm64-v8a": "AArch64", "x86_64": "Advanced Micro Devices X86-64"}


def inspect_elf(path, abi="arm64-v8a"):
    raw = subprocess.check_output(["readelf", "-Whld", path], text=True)
    if not re.search(r"Machine:\s+" + re.escape(MACHINES[abi]), raw) or "ELF64" not in raw or "little endian" not in raw:
        raise ValueError(f"{path.name} is not Android {abi}")
    if "(RPATH)" in raw or "(RUNPATH)" in raw or "(TEXTREL)" in raw:
        raise ValueError(f"{path.name} has an unsafe dynamic section")
    loads = [line.split() for line in raw.splitlines() if line.strip().startswith("LOAD ")]
    if not loads or any(int(row[-1], 0) < 16384 or
                        (int(row[1], 0) - int(row[2], 0)) % 16384 for row in loads):
        raise ValueError(f"{path.name} needs 16 KiB page alignment")
    needed = set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", raw))
    if needed - SYSTEM - NATIVE:
        raise ValueError(f"unbundled libraries for {path.name}: {needed - SYSTEM - NATIVE}")
    if path.name == "libgojni.so" and not {"libnss3.so", "libssl3.so"} <= needed:
        raise ValueError("the JNI module does not link NSS")
    return {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "needed": sorted(needed)}


def verify(aar, abi="arm64-v8a"):
    prefix = f"jni/{abi}/"
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(aar) as z:
        names = z.namelist()
        libs = {n for n in names if n.endswith(".so")}
        if len(set(names)) != len(names) or z.testzip() or libs != {prefix + n for n in NATIVE}:
            raise ValueError("unexpected AAR contents")
        inventory = {}
        for name in sorted(NATIVE):
            path = Path(tmp) / name
            path.write_bytes(z.read(prefix + name))
            inventory[name] = inspect_elf(path, abi)
        for module, methods in (("androidsdk.Androidsdk", ("newProtectedSession", "validateLink",
                                 "linkQRCodePNG", "createRealityLink")), ("androidtun.Androidtun", ("startProtected",))):
            jar = Path(tmp) / "classes.jar"
            jar.write_bytes(z.read("classes.jar"))
            api = subprocess.check_output(["javap", "-classpath", jar, "com.vetroff." + module], text=True)
            if any(" " + method + "(" not in api for method in methods):
                raise ValueError(f"missing Android API in {module}")
    return inventory


def package(source, nss, ndk, output, abi="arm64-v8a"):
    prefix = f"jni/{abi}/"
    for kind in ("sdk", "tun"):
        check_android_aar.check(source, kind, abi=abi)
    tools = ndk / "toolchains/llvm/prebuilt/linux-x86_64"
    triple = "aarch64-linux-android" if abi == "arm64-v8a" else "x86_64-linux-android"
    libcxx = tools / "sysroot/usr/lib" / triple / "libc++_shared.so"
    if output.exists():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        staged = Path(tmp) / output.name
        with zipfile.ZipFile(source) as src, zipfile.ZipFile(staged, "x", zipfile.ZIP_DEFLATED) as dst:
            for entry in src.infolist():
                dst.writestr(entry, src.read(entry))
            for name in sorted(NATIVE - {"libgojni.so"}):
                lib = Path(tmp) / name
                shutil.copyfile(libcxx if name == libcxx.name else nss / name, lib)
                subprocess.run([tools / "bin/llvm-strip", "--strip-debug", lib], check=True)
                dst.write(lib, prefix + name)
        inventory = verify(staged, abi)
        staged.rename(output)
    return inventory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "nss", "ndk", "output"):
        parser.add_argument("--" + key, required=True, type=Path)
    parser.add_argument("--abi", choices=MACHINES, default="arm64-v8a")
    args = parser.parse_args()
    libs = package(args.source, args.nss, args.ndk, args.output, args.abi)
    args.output.with_suffix(".json").write_text(json.dumps({
        "schema": 1, "abi": args.abi, "min_sdk": 24, "libraries": libs,
        "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest()
    }, indent=2) + "\n")
