#!/usr/bin/env python3
"""Stage a signed Firefox 162/NSS 3.134 candidate in a scratch checkout only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import mozilla_runtime

FIREFOX = "162.0.1"
NSS = "3.134"
NSPR = "4.41"
NSS_HEADERS = "72611a02c4348e03bccc684c32990b8c93497648"
PRIMARY = "14F26682D0916CDD81E37B6D61B7B526D98F0353"
SIGNER = "827E658608679618CD349F93678E455D76767AA3"
BASE = "https://archive.mozilla.org/pub/firefox/releases/" + FIREFOX + "/"


def run(*args, **kwargs):
    return subprocess.run([str(x) for x in args], check=True, **kwargs)


def download(url, path, limit):
    run("curl", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
        "--max-filesize", str(limit), "--output", path, url)
    if not 0 < path.stat().st_size <= limit:
        raise ValueError("invalid download size")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = mozilla_runtime.ROOT
    # Never replace the real checkout's release lock.
    if (root / ".git").exists():
        raise ValueError("candidate preparation requires an archived scratch checkout")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    lock = json.loads(mozilla_runtime.LOCK.read_text())
    with tempfile.TemporaryDirectory(prefix="mozilla-candidate-") as directory:
        tmp = Path(directory)
        home = tmp / "gnupg"
        home.mkdir(mode=0o700)
        key = tmp / "KEY"
        sums = tmp / "SHA256SUMS"
        sig = tmp / "SHA256SUMS.asc"
        download("https://keys.openpgp.org/vks/v1/by-fingerprint/" + PRIMARY, key, 1024 * 1024)
        download(BASE + "SHA256SUMS", sums, 4 * 1024 * 1024)
        download(BASE + "SHA256SUMS.asc", sig, 1024 * 1024)
        run("gpg", "--homedir", home, "--batch", "--import", key)
        status = run("gpg", "--homedir", home, "--batch", "--status-fd", "1",
                     "--verify", sig, sums, capture_output=True, text=True).stdout
        valid = [line.split() for line in status.splitlines()
                 if line.startswith("[GNUPG:] VALIDSIG ")]
        if len(valid) != 1 or valid[0][2] != SIGNER or valid[0][-1] != PRIMARY:
            raise ValueError("unexpected Mozilla release signing fingerprint")
        entries = {}
        for line in sums.read_text().splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})\s+\*?(.+)", line)
            if not match:
                raise ValueError("malformed checksum manifest")
            sha, name = match.groups()
            if name in entries:
                raise ValueError("duplicate checksum path")
            entries[name] = sha
        lock.update(firefox_version=FIREFOX, nss_version=NSS, base_url=BASE)
        lock["source"] = {"path": "source/firefox-" + FIREFOX + ".source.tar.xz"}
        lock["source"]["sha256"] = entries[lock["source"]["path"]]
        for arch, platform in (("amd64", "linux-x86_64"), ("arm64", "linux-aarch64")):
            name = platform + "/en-US/firefox-" + FIREFOX + ".tar.xz"
            lock["archives"][arch] = {"path": name, "sha256": entries[name]}
        archive = tmp / "firefox.tar.xz"
        spec = lock["archives"]["amd64"]
        download(BASE + spec["path"], archive, 250 * 1024 * 1024)
        mozilla_runtime.check_hash(archive, spec["sha256"])
        extracted = tmp / "extracted"
        names = {"firefox/" + name: "lib/" + name for name in lock["libraries"]}
        names["firefox/omni.ja"] = "omni.ja"
        mozilla_runtime.extract_members(archive, extracted, names)
        mozilla_runtime.inspect_libraries(extracted, lock["libraries"], "amd64")
        result = subprocess.run(["unzip", "-p", str(extracted / "omni.ja"),
                                 mozilla_runtime.LICENSE_MEMBER], capture_output=True)
        if result.returncode not in (0, 1, 2) or not 10000 < len(result.stdout) < 2 * 1024 * 1024:
            raise ValueError("candidate license extraction failed")
        lock["license_sha256"] = hashlib.sha256(result.stdout).hexdigest()
        # Check the actual signed runtime, not a version label from the manifest.
        probe = ("import ctypes, json, pathlib, sys; "
                 "p=pathlib.Path(sys.argv[1]); "
                 "r=ctypes.CDLL(str(p/'libnspr4.so')); "
                 "r.PR_GetVersion.restype=ctypes.c_char_p; "
                 "n=ctypes.CDLL(str(p/'libnss3.so')); "
                 "n.NSS_GetVersion.restype=ctypes.c_char_p; "
                 "print(json.dumps({'nss': n.NSS_GetVersion().decode(), "
                 "'nspr': r.PR_GetVersion().decode()}))")
        env = {k: v for k, v in os.environ.items()
               if k not in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")}
        env["LD_LIBRARY_PATH"] = str(extracted / "lib")
        versions = json.loads(run("python3", "-c", probe, extracted / "lib",
                                  capture_output=True, text=True, env=env).stdout)
        (out / "runtime-versions.json").write_text(json.dumps(versions, indent=2) + "\n")
        print("Signed runtime versions:", versions, flush=True)
        if versions["nss"].split()[0] != NSS:
            raise ValueError("candidate archive NSS version differs")
        if versions["nspr"].split()[0] != NSPR:
            raise ValueError("candidate NSPR differs from required header pin " + NSPR)
        mozilla_runtime.LOCK.write_text(json.dumps(lock, indent=2) + "\n")
        mozilla_runtime.prepare("amd64", out / "runtime", archive)
        (out / "SHA256SUMS").write_bytes(sums.read_bytes())
        (out / "SHA256SUMS.asc").write_bytes(sig.read_bytes())
        (out / "signer.txt").write_text(status)
    neqo_path = root / "scripts/neqo.lock.json"
    neqo = json.loads(neqo_path.read_text())
    neqo.update(nss_version=NSS, nss_headers_commit=NSS_HEADERS)
    neqo_path.write_text(json.dumps(neqo, indent=2) + "\n")
    print(json.dumps(lock, indent=2))


if __name__ == "__main__":
    main()
