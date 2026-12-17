#!/usr/bin/env python3
"""Verify standalone qualification archives offline; execute only local trusted builds with --smoke."""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
import subprocess
import tarfile
import tempfile

from package_mozilla_candidate import digest, NSS_REV, NSPR_REV, NEQO_REV, PINS, ROOT
from release_verify import safe_name, read_json, MAX_MEMBER, MAX_TOTAL

def unpack(archive, target):
    seen = set()
    folded = set()
    total = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = safe_name(member.name)
            total += member.size
            if (not member.isfile() or name.casefold() in folded or member.size <= 0
                    or member.size > MAX_MEMBER or total > MAX_TOTAL or len(seen) >= 1024
                    or member.mode != (0o755 if name == "vetroff" else 0o644)):
                raise ValueError("unsafe archive entry: " + name)
            seen.add(name)
            folded.add(name.casefold())
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src, path.open("xb") as dst:
                while data := src.read(1024 * 1024):
                    dst.write(data)
    return seen


def packaged_versions(root, env):
    # Load the exact extracted libraries in a fresh process. RPATH on vetroff
    # does not apply to a Python process, so explicitly limit its library path.
    library_env = dict(env, LD_LIBRARY_PATH=str(root / "lib"))
    code = """
import ctypes, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
versions = {}
for name, function in (("libnspr4.so", "PR_GetVersion"), ("libnss3.so", "NSS_GetVersion")):
    f = getattr(ctypes.CDLL(str(root / name)), function)
    f.restype = ctypes.c_char_p
    versions[name] = f().decode()
print(json.dumps(versions))
"""
    versions = json.loads(subprocess.check_output(
        [sys.executable, "-I", "-c", code, str(root / "lib")],
        cwd=root, env=library_env, text=True, timeout=15))
    expected = {"libnspr4.so": PINS["nspr_version"], "libnss3.so": PINS["nss_version"]}
    if versions != expected:
        raise ValueError("unexpected packaged NSS/NSPR versions: " + str(versions))
    return versions


def verify(archive, checksum, expected_commit, *, smoke=False, transport_report=None):
    if transport_report is not None and not smoke:
        raise ValueError("transport smoke requires a trusted local build")
    if not re.fullmatch(r"[a-f0-9]{40}", expected_commit):
        raise ValueError("expected commit must be a full trusted SHA")
    if (archive.is_symlink() or checksum.is_symlink() or not archive.is_file()
            or not checksum.is_file() or not 0 < archive.stat().st_size <= MAX_TOTAL
            or checksum.stat().st_size > 1024):
        raise ValueError("invalid candidate archive or checksum input")
    expected = checksum.read_text().split()
    if expected != [digest(archive), archive.name]:
        raise ValueError("candidate archive checksum differs")
    with tempfile.TemporaryDirectory(prefix="mozilla-qualification-") as directory:
        root = Path(directory)
        seen = unpack(archive, root)
        meta = read_json(root / "candidate-provenance.json")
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
        if not isinstance(hashes, dict) or any(
                not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{64}", sha)
                for sha in hashes.values()):
            raise ValueError("invalid per-asset SHA-256 inventory")
        if seen != set(hashes) | {"candidate-provenance.json"}:
            raise ValueError("candidate inventory differs from archive")
        for name, value in hashes.items():
            if digest(root / safe_name(name)) != value:
                raise ValueError("asset digest differs: " + name)
        required = {"vetroff", "LICENSE", "licenses/Go-LICENSE",
                    "THIRD_PARTY_NOTICES.txt", "licenses/nss.txt", "licenses/nspr.txt",
                    "rust-dependencies.json",
                    *("build-inputs/" + name for name in
                      ("go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "neqo.lock.json",
                       "neqo-source.patch", "bridge-compatibility.patch"))}
        patch = "nss-3.135-reality.patch"
        patched = "nss_reality_abi" in meta
        if patched:
            required.update({"build-inputs/" + patch, "REALITY.md"})
            if (meta["nss_reality_abi"] != 1 or
                    hashes.get("build-inputs/" + patch) != digest(ROOT / "rust/patches" / patch)):
                raise ValueError("unexpected NSS REALITY patch or ABI")
        elif "build-inputs/" + patch in seen:
            raise ValueError("undeclared NSS REALITY patch")
        if not required <= seen:
            raise ValueError("candidate assets missing")
        if read_json(root / "build-inputs/neqo.lock.json") != PINS:
            raise ValueError("embedded standalone dependency lock differs")
        if hashes["build-inputs/neqo-source.patch"] != PINS["source_patch"]["sha256"]:
            raise ValueError("embedded Neqo patch differs from trusted lock")
        for filename in ("go.mod", "go.sum"):
            if hashes["build-inputs/" + filename] != digest(ROOT / filename):
                raise ValueError("embedded Go input differs from trusted checkout")
        for filename in ("Cargo.toml", "Cargo.lock", "bridge-compatibility.patch"):
            reference = ROOT / "rust/candidates" / ("neqo-" + PINS["neqo_version"]) / filename
            if hashes["build-inputs/" + filename] != digest(reference):
                raise ValueError("embedded Cargo input differs from trusted candidate")
        rust = read_json(root / "rust-dependencies.json")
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
        result = {"archive_verified": True, "rust_packages": len(rust["packages"]),
                  "asset_count": len(hashes), "binary_executed": False,
                  "qualification_only": True}
        if not smoke:
            print(json.dumps(result, sort_keys=True))
            return result
        # The --smoke option is exclusively for the freshly built local artifact.
        # An archive checksum is not an authenticity signature.
        exe = root / "vetroff"
        exe.chmod(0o755)
        env = {k: v for k, v in os.environ.items()
               if k not in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")}
        # The executable must load from the unpacked bundle, not build outputs.
        loaded = subprocess.check_output(["ldd", str(exe)], text=True, env=env)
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
                or versions.get("tls_backends") != ["nss"]
                or versions.get("quic_backends") != ["neqo"]
                or versions.get("default_tls_backend") != "nss"
                or versions.get("build_flavor") != "mozilla"
                or versions.get("dirty") is not True):
            raise ValueError("unexpected packaged executable version: " + str(versions))
        for feature in ("nss-reality", "neqo-reality-quic-v1"):
            actual = versions.get("feature_stability", {}).get(feature)
            if actual != ("experimental" if patched else None):
                raise ValueError(f"loaded {feature} capability differs from archive")
        result.update(binary_executed=True, version=versions,
                      packaged_library_versions=packaged_versions(root, env))
        if transport_report is not None:
            subprocess.run(
                ["bash", str(ROOT / "scripts/smoke_mozilla_transport.sh"),
                 str(exe), str(transport_report.resolve())],
                cwd=root, env=env, check=True, timeout=180)
            result["transport_smoke"] = True
        print(json.dumps(result, sort_keys=True))
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--checksum", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--smoke", action="store_true",
                        help="execute a freshly built, trusted local archive only")
    parser.add_argument("--transport-report", type=Path,
                        help="also test loopback H2/H3 on the extracted trusted binary")
    args = parser.parse_args()
    verify(args.archive, args.checksum, args.commit, smoke=args.smoke,
           transport_report=args.transport_report)
