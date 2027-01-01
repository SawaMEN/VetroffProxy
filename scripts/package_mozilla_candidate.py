#!/usr/bin/env python3
"""Package a local qualification bundle, not a production release."""
import argparse
import hashlib
import gzip
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import tarfile

import release
from release_verify import safe_name

ROOT = Path(__file__).resolve().parents[1]
STANDALONE_LOCK = ROOT / "scripts/standalone-native.lock.json"
PINS = json.loads(STANDALONE_LOCK.read_text())
NSS_REV = PINS["nss_headers_commit"]
NSPR_REV = PINS["nspr_commit"]
NEQO_REV = PINS["neqo_commit"]
ROOT_LIBS = {"libnss3.so", "libnssutil3.so", "libssl3.so", "libsmime3.so",
             "libnspr4.so", "libplc4.so", "libplds4.so", "libsoftokn3.so",
             "libfreeblpriv3.so"}
SYSTEM_LIBS = {"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0",
               "librt.so.1", "libgcc_s.so.1", "libstdc++.so.6", "libz.so.1",
               "ld-linux-x86-64.so.2"}
OPTIONAL_LIBS = {"libsqlite3.so", "libmozsqlite3.so", "libfreebl3.so",
                 "libnssckbi.so"}


def digest(path):
    with path.open("rb") as f:
        if hasattr(hashlib, "file_digest"):
            return hashlib.file_digest(f, "sha256").hexdigest()
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
        return h.hexdigest()


def needed(path):
    result = subprocess.check_output(["readelf", "-d", str(path)], text=True)
    return set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", result))


def check_elf(path):
    with path.open("rb") as f:
        header = f.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != 62:
        raise ValueError("unexpected ELF format: " + str(path))


def copy_regular(source, dest):
    if not source.is_file() or source.stat().st_size <= 0 or source.stat().st_size > 150 * 1024 * 1024:
        raise ValueError("missing or oversized input: " + str(source))
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)


def package(args):
    source = args.source.resolve()
    lib = source / "dist/Release/lib"
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    exe = out / "vetroff"
    copy_regular(args.binary, exe)
    exe.chmod(0o755)
    check_elf(exe)
    pending = set(ROOT_LIBS) | (needed(exe) - SYSTEM_LIBS)
    copied = set()
    while pending:
        name = pending.pop()
        if name in copied:
            continue
        if name not in ROOT_LIBS | OPTIONAL_LIBS:
            raise ValueError("unapproved library dependency: " + name)
        path = lib / name
        if not path.resolve().is_relative_to(lib.resolve()):
            raise ValueError("library escapes build directory")
        check_elf(path)
        copy_regular(path, out / "lib" / name)
        copied.add(name)
        pending |= needed(path) - SYSTEM_LIBS - copied
    for name in ("nss", "nspr"):
        revision = NSS_REV if name == "nss" else NSPR_REV
        got = subprocess.check_output(["git", "-C", str(source / name), "rev-parse", "HEAD"], text=True).strip()
        if got != revision:
            raise ValueError("source revision mismatch")
        filename = "COPYING" if name == "nss" else "LICENSE"
        copy_regular(source / name / filename, out / "licenses" / (name + ".txt"))
    for name in sorted(copied):
        # NSS ships integrity sidecars for some crypto modules.
        sidecar = lib / (name.removesuffix(".so") + ".chk")
        if sidecar.exists():
            copy_regular(sidecar, out / "lib" / sidecar.name)
    inventory = args.rust_inventory.resolve()
    manifest = json.loads((inventory / "rust-dependencies.json").read_text())
    if manifest.get("schema") != 1 or not manifest.get("packages"):
        raise ValueError("missing Rust dependency inventory")
    expected = set()
    for package in manifest["packages"]:
        name = package["name"] + "-" + package["version"]
        safe_name(name)
        if name in expected:
            raise ValueError("duplicate Rust package identity: " + name)
        expected.add(name)
        base = inventory / "licenses" / name
        entries = sorted(base.iterdir())
        license_files = package.get("license_files")
        if not isinstance(license_files, dict) or not license_files:
            raise ValueError("missing Rust license inventory for " + name)
        for filename, sha in license_files.items():
            safe_name(filename)
            if "/" in filename or not (base / filename).is_file() or digest(base / filename) != sha:
                raise ValueError("Rust license digest mismatch: " + name + "/" + filename)
        for path in entries:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
                raise ValueError("unsafe Rust license entry")
            dest = safe_name("licenses/rust/" + name + "/" + path.name)
            copy_regular(path, out / dest)
    copy_regular(inventory / "rust-dependencies.json", out / "rust-dependencies.json")
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit) or args.epoch <= 0:
        raise ValueError("invalid candidate build identity")
    # Include the exact input graph from the staged checkout, not the older
    # production lock. Candidate patches remain visible in this evidence.
    root = Path(__file__).resolve().parents[1]
    lock = json.loads((root / "scripts/neqo.lock.json").read_text())
    if lock != PINS or lock.get("runtime_kind") != "standalone-source":
        raise ValueError("unexpected staged native dependency lock")
    for filename in ("Cargo.toml", "Cargo.lock"):
        candidate = root / "rust/candidates" / ("neqo-" + PINS["neqo_version"]) / filename
        if digest(root / "rust/neqo-bridge" / filename) != digest(candidate):
            raise ValueError("staged Cargo input differs from retained candidate: " + filename)
    patch = lock["source_patch"]
    patch_path = root / safe_name(patch["path"])
    if digest(patch_path) != patch["sha256"]:
        raise ValueError("candidate source patch digest differs")
    for path, dest in (("go.mod", "go.mod"), ("go.sum", "go.sum"),
                       ("rust/neqo-bridge/Cargo.toml", "Cargo.toml"),
                       ("rust/neqo-bridge/Cargo.lock", "Cargo.lock"),
                       ("scripts/neqo.lock.json", "neqo.lock.json"),
                       (patch["path"], "neqo-source.patch"),
                       ("rust/candidates/neqo-0.37.0/bridge-compatibility.patch", "bridge-compatibility.patch")):
        copy_regular(root / path, out / "build-inputs" / dest)
    env = dict(os.environ, GOOS="linux", GOARCH="amd64", GOAMD64="v1",
               CGO_ENABLED="1", GOWORK="off", GOFLAGS="")
    notice = ("Standalone qualification build, not a Firefox distribution. "
              "NSS source: https://github.com/mozilla/nss/tree/" + NSS_REV +
              "; license: licenses/nss.txt. NSPR source: https://github.com/mozilla/nspr/tree/" +
              NSPR_REV + "; license: licenses/nspr.txt. "
              "Neqo and Cargo dependencies: rust-dependencies.json and licenses/rust/. "
              "Exact staged dependency inputs: build-inputs/.")
    if args.reality:
        copy_regular(root / "rust/patches/nss-3.135-reality.patch",
                     out / "build-inputs/nss-3.135-reality.patch")
        copy_regular(root / "docs/REALITY.md", out / "REALITY.md")
        notice += (" Experimental REALITY. Modified NSS is licensed under MPL-2.0. "
                   "Apply build-inputs/nss-3.135-reality.patch to the pinned NSS source above.")
    for name, content in release.licenses("go", env, tags="nss,neqo,mozilla",
                                           native_notice=notice).items():
        target = out / safe_name(name)
        if not content or len(content) > 2 * 1024 * 1024:
            raise ValueError("invalid linked Go license: " + name)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as f:
            f.write(content)
    files = {safe_name(str(p.relative_to(out))): digest(p)
             for p in sorted(out.rglob("*")) if p.is_file()}
    info = {"schema": 1, "qualification_only": True, "published": False,
            "nss": {"version": PINS["nss_version"], "commit": NSS_REV},
            "nspr": {"version": PINS["nspr_version"], "commit": NSPR_REV},
            "neqo": {"version": PINS["neqo_version"], "commit": NEQO_REV},
            "nss_rs": {"version": PINS["nss_rs_version"], "commit": PINS["nss_rs_commit"]},
            "rust_toolchain": PINS["rust_toolchain"],
            "source_commit": args.commit, "source_date_epoch": args.epoch,
            "build_tags": ["nss", "neqo", "mozilla"],
            "staged_source": True,
            "libraries": sorted(copied), "system_dependencies_allowlist": sorted(SYSTEM_LIBS),
            "asset_sha256": files}
    if args.reality:
        info["nss_reality_abi"] = 1
    (out / "candidate-provenance.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    clean = {k: v for k, v in os.environ.items() if k not in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")}
    dynamic = subprocess.check_output(["readelf", "-d", str(exe)], text=True)
    if "[$ORIGIN/lib]" not in dynamic or "(RUNPATH)" in dynamic or "(RPATH)" not in dynamic:
        raise ValueError("candidate executable lacks transitive bundled RPATH")
    for path in [exe] + [out / "lib" / n for n in sorted(copied)]:
        env = clean if path == exe else dict(clean, LD_LIBRARY_PATH=str(out / "lib"))
        result = subprocess.check_output(["ldd", str(path)], text=True, env=env)
        if "not found" in result:
            raise ValueError("unresolved dependency: " + str(path))
        for name, resolved in re.findall(r"^\s*(\S+) => (\S+)", result, re.M):
            if name in copied and Path(resolved).resolve() != (out / "lib" / name).resolve():
                raise ValueError("unexpected runtime resolution: " + name)
    # This is deliberately not the release schema. The old release verifier
    # requires a signed Firefox archive and must not accept this candidate.
    manifest = json.dumps(info, indent=2, sort_keys=True)
    print(manifest)
    archive = out.parent / ("mozilla-reality-experimental.tar.gz" if args.reality
                            else "mozilla-source-qualification.tar.gz")
    with archive.open("xb") as f:
        with gzip.GzipFile(fileobj=f, mode="wb", filename="", mtime=args.epoch) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for path in sorted(out.rglob("*")):
                    if path.is_file():
                        name = safe_name(str(path.relative_to(out)))
                        member = tarfile.TarInfo(name)
                        member.size = path.stat().st_size
                        member.mode = 0o755 if name == "vetroff" else 0o644
                        member.mtime = args.epoch
                        with path.open("rb") as data:
                            tar.addfile(member, data)
    (out.parent / (archive.name + ".sha256")).write_text(digest(archive) + "  " + archive.name + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rust-inventory", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--reality", action="store_true")
    parser.add_argument("--epoch", type=int, required=True)
    package(parser.parse_args())
