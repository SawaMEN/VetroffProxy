#!/usr/bin/env python3
"""Verify the freshly generated standalone qualification archive."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

from package_mozilla_candidate import digest, NSS_REV, NSPR_REV, NEQO_REV, PINS, ROOT
from release_verify import safe_name

MAX_TOTAL = 256 * 1024 * 1024


def unpack(archive, target):
    seen = set()
    total = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = safe_name(member.name)
            total += member.size
            if (not member.isfile() or name in seen or member.size <= 0
                    or total > MAX_TOTAL or len(seen) >= 4096):
                raise ValueError("unsafe archive entry: " + name)
            seen.add(name)
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src, path.open("xb") as dst:
                while data := src.read(1024 * 1024):
                    dst.write(data)
    return seen


def verify(archive, checksum, expected_commit):
    expected = checksum.read_text().split()
    if expected != [digest(archive), archive.name]:
        raise ValueError("candidate archive checksum differs")
    with tempfile.TemporaryDirectory(prefix="mozilla-qualification-") as directory:
        root = Path(directory)
        seen = unpack(archive, root)
        meta = json.loads((root / "candidate-provenance.json").read_text())
        if (meta.get("schema") != 1 or meta.get("qualification_only") is not True
                or meta.get("published") is not False
                or meta.get("source_commit") != expected_commit
                or meta.get("build_tags") != ["nss", "neqo", "mozilla"]
                or meta.get("staged_source") is not True
                or meta.get("nss") != {"version": "3.135", "commit": NSS_REV}
                or meta.get("nspr") != {"version": "4.41", "commit": NSPR_REV}
                or meta.get("neqo") != {"version": PINS["neqo_version"], "commit": NEQO_REV}
                or meta.get("nss_rs") != {"version": PINS["nss_rs_version"], "commit": PINS["nss_rs_commit"]}
                or meta.get("rust_toolchain") != PINS["rust_toolchain"]):
            raise ValueError("invalid candidate provenance")
        hashes = meta["asset_sha256"]
        if seen != set(hashes) | {"candidate-provenance.json"}:
            raise ValueError("candidate inventory differs from archive")
        for name, value in hashes.items():
            if digest(root / safe_name(name)) != value:
                raise ValueError("asset digest differs: " + name)
        required = {"vetroff", "LICENSE", "licenses/Go-LICENSE",
                    "THIRD_PARTY_NOTICES.txt", "licenses/nss.txt", "licenses/nspr.txt",
                    "rust-dependencies.json",
                    *("build-inputs/" + name for name in
                      ("go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "neqo.lock.json", "neqo-source.patch"))}
        if not required <= seen:
            raise ValueError("candidate assets missing")
        if json.loads((root / "build-inputs/neqo.lock.json").read_text()) != PINS:
            raise ValueError("embedded standalone dependency lock differs")
        if hashes["build-inputs/neqo-source.patch"] != PINS["source_patch"]["sha256"]:
            raise ValueError("embedded Neqo patch differs from trusted lock")
        for filename in ("Cargo.toml", "Cargo.lock"):
            reference = ROOT / "rust/candidates" / ("neqo-" + PINS["neqo_version"]) / filename
            if hashes["build-inputs/" + filename] != digest(reference):
                raise ValueError("embedded Cargo input differs from trusted candidate")
        rust = json.loads((root / "rust-dependencies.json").read_text())
        if rust.get("schema") != 1 or not rust.get("packages"):
            raise ValueError("invalid Rust dependency inventory")
        for p in rust["packages"]:
            prefix = "licenses/rust/" + p["name"] + "-" + p["version"] + "/"
            license_files = p.get("license_files")
            if not isinstance(license_files, dict) or not license_files:
                raise ValueError("missing packaged Rust license inventory: " + prefix)
            for filename, sha in license_files.items():
                safe_name(filename)
                if "/" in filename or hashes.get(prefix + filename) != sha:
                    raise ValueError("packaged Rust license differs: " + prefix + filename)
        exe = root / "vetroff"
        exe.chmod(0o755)
        env = {k: v for k, v in os.environ.items()
               if k not in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")}
        # The executable must load from the unpacked bundle, not build outputs.
        loaded = subprocess.check_output(["ldd", str(exe)], text=True, env=env)
        import re
        for name, location in re.findall(r"^\s*(\S+) => (\S+)", loaded, re.M):
            if name in meta["libraries"] and Path(location).resolve() != (root / "lib" / name).resolve():
                raise ValueError("library resolved outside extracted archive: " + name)
        if "not found" in loaded:
            raise ValueError("unresolved packaged library")
        versions = json.loads(subprocess.check_output([str(exe), "version", "--json"],
                                                     cwd=root, env=env, text=True, timeout=15))
        if (versions.get("nss_version") != "3.135" or versions.get("neqo_version") != "0.37.0"
                or versions.get("commit") != expected_commit
                or versions.get("neqo_revision") != NEQO_REV
                or versions.get("build_flavor") != "mozilla"
                or versions.get("dirty") is not True):
            raise ValueError("unexpected packaged executable version: " + str(versions))
        print(json.dumps({"archive_verified": True, "rust_packages": len(rust["packages"]),
                          "asset_count": len(hashes), "version": versions}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--checksum", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    verify(args.archive.resolve(), args.checksum.resolve(), args.commit)
