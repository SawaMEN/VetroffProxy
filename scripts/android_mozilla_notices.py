#!/usr/bin/env python3
"""Collect notices from the exact Android JNI module and its native sources."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

import build_neqo


def go_licenses(aar, dest):
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(aar) as archive:
        jni = Path(tmp) / "libgojni.so"
        jni.write_bytes(archive.read("jni/arm64-v8a/libgojni.so"))
        info = subprocess.check_output(["go", "version", "-m", jni], text=True)
    goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
    shutil.copyfile(goroot / "LICENSE", dest / "Go-LICENSE")
    modules = []
    for line in info.splitlines():
        if not line.startswith("\tdep\t"):
            continue
        _, _, module, version, *hashes = line.split("\t")
        if module in {"github.com/SawaMEN/VetroffProxy", "github.com/SawaMEN/VetroffProxy/host/tun"}:
            continue
        dep = json.loads(subprocess.check_output(["go", "mod", "download", "-json", module + "@" + version]))
        if not hashes or dep["Sum"] != hashes[0]:
            raise ValueError(f"Go dependency mismatch for {module}")
        source = Path(dep["Dir"])
        files = [p for p in source.iterdir() if p.name.upper().startswith(("LICENSE", "NOTICE", "COPYING"))
                 and p.is_file()]
        if not files:
            raise ValueError(f"missing license for {module}")
        for path in files:
            shutil.copyfile(path, dest / (module.replace("/", "_") + "-" + path.name))
        modules.append(dict(name=module, version=version, checksum=hashes[0]))
    (dest / "go-dependencies.json").write_text(json.dumps(modules, indent=2) + "\n")


def collect(out, workspace, commit):
    licenses = out / "licenses"
    licenses.mkdir(exist_ok=True)
    go_licenses(out / "vetroff-mozilla-arm64.aar", licenses)
    build_neqo.export_licenses(out, os.environ.copy(), "aarch64-linux-android")
    ndk = Path(os.environ["ANDROID_NDK_HOME"])
    for notice in ("NOTICE", "NOTICE.toolchain"):
        shutil.copyfile(ndk / notice, licenses / ("NDK-" + notice))
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    rustdoc = sysroot / "share/doc/rust"
    if (rustdoc / "COPYRIGHT-library.html").exists():
        shutil.copyfile(rustdoc / "COPYRIGHT-library.html", licenses / "Rust-library.html")
    shutil.copyfile(workspace / "nspr/LICENSE", licenses / "MPL-2.0")
    shutil.copyfile(workspace / "nss/lib/zlib/LICENSE", licenses / "zlib")
    shutil.copyfile("LICENSE", out / "LICENSE")
    lock_path = Path("scripts/standalone-native.lock.json")
    lock = json.loads(lock_path.read_text())
    for name in ("nss-3.135-reality.patch", "neqo-0.37.0-classic-connect-half-close.patch"):
        shutil.copyfile(Path("rust/patches") / name, licenses / name)
    sources = {"nss": "nss_headers_commit", "nspr": "nspr_commit", "neqo": "neqo_commit",
               "nss-rs": "nss_rs_commit"}
    urls = [f"https://github.com/mozilla/{name}/tree/{lock[key]}" for name, key in sources.items()]
    (out / "THIRD_PARTY_NOTICES.txt").write_text(
        f"VetroffProxy (MIT) https://github.com/SawaMEN/VetroffProxy/tree/{commit}\n"
        "Android arm64, API 24. Go 1.27.5, Rust 1.100.1, NDK r30.\n"
        "NSS 3.135 with the included REALITY patch and NSPR 4.41 are available under MPL 2.0.\n"
        "Neqo 0.37.0 includes the bundled transport patch. Upstream sources follow.\n"
        + "\n".join(urls) + "\nSee licenses/ and rust-dependencies.json for licensing details.\n")


if __name__ == "__main__":
    collect(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
