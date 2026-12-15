"""Verify the independently pinned Gecko dependency inventory, not runtime versions."""
import json
import re
import tomllib

import build_necko

LOCK = build_necko.ROOT / "experiments/firefox-necko/android-native-dependencies.json"


def expected(revision):
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    if lock.get("schema") != 1 or lock.get("gecko_revision") != revision:
        raise ValueError("Android dependency inventory does not match the pinned Gecko revision")
    return lock


def verify_source(source, revision):
    lock = expected(revision)
    for name, blob in lock["source_blobs"].items():
        path = build_necko.checked_path(source, name)
        if build_necko.git(source, "hash-object", "--no-filters", str(path)) != blob:
            raise ValueError("Android dependency source blob differs: " + name)
        content = path.read_text(encoding="utf-8")
        if name.endswith("Cargo.toml"):
            component = {"version": tomllib.loads(content)["package"]["version"]}
            if component != lock["components"]["neqo"]:
                raise ValueError("Android vendored Neqo version differs: " + name)
        else:
            prefix, flag, component = (
                ("NSS", "PR_TRUE", "nss") if name.endswith("nss.h")
                else ("PR", "PR_TRUE", "nspr"))
            version = re.search(r'^#define\s+' + prefix + r'_VERSION\s+"([^"]+)"', content, re.M)
            beta = re.search(r'^#define\s+' + prefix + r'_BETA\s+(PR_TRUE|PR_FALSE)\b', content, re.M)
            found = {"version": version[1], "beta": beta[1] == flag} if version and beta else {}
            if found != lock["components"][component]:
                raise ValueError("Android dependency header version differs: " + name)
    return lock


def verify_record(record):
    if record.get("gecko_native_dependencies") != expected(record.get("source_revision")):
        raise ValueError("Android dependency provenance is missing or differs")
