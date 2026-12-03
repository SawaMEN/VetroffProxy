"""Pack the independently tested native TUN builds for the same release."""
import argparse
import json
from pathlib import Path
import stat
import struct
import zipfile

from release_verify import validate_version

ROOT = Path(__file__).resolve().parents[1]
TARGETS = (("windows", "amd64"), ("windows", "arm64"),
           ("macos", "amd64"), ("macos", "arm64"), ("android", "arm64"))
BINARIES = {
    ("windows", "amd64"): "vetroff-tun.exe",
    ("windows", "arm64"): "vetroff-tun-arm64.exe",
    ("macos", "amd64"): "vetroff-tun-amd64",
    ("macos", "arm64"): "vetroff-tun-arm64",
    ("android", "arm64"): "vetroff-tun-android-arm64.aar",
}


def names(version):
    validate_version(version)
    return {f"vetroff_{version[1:]}_tun_{os}_{arch}.zip" for os, arch in TARGETS}


def validate_binary(data, os, arch):
    if os == "windows":
        if len(data) < 64 or data[:2] != b"MZ":
            raise ValueError("invalid PE")
        offset = struct.unpack_from("<I", data, 60)[0]
        if offset + 6 > len(data) or data[offset:offset+4] != b"PE\0\0":
            raise ValueError("invalid PE header")
        if struct.unpack_from("<H", data, offset+4)[0] != {"amd64": 0x8664, "arm64": 0xaa64}[arch]:
            raise ValueError("wrong PE architecture")
    elif os == "macos":
        if len(data) < 32 or data[:4] != b"\xcf\xfa\xed\xfe":
            raise ValueError("invalid 64-bit Mach-O")
        if struct.unpack_from("<I", data, 4)[0] != {"amd64": 0x1000007, "arm64": 0x100000c}[arch]:
            raise ValueError("wrong Mach-O architecture")
    elif os == "android":
        import io
        with zipfile.ZipFile(io.BytesIO(data)) as aar:
            lib = aar.read("jni/arm64-v8a/libgojni.so")
            if ("classes.jar" not in aar.namelist() or len(lib) < 20
                    or lib[:7] != b"\x7fELF\x02\x01\x01"
                    or struct.unpack_from("<H", lib, 18)[0] != 183):
                raise ValueError("wrong Android AAR architecture/API")
    else:
        raise ValueError("unsupported TUN target")


def payload_name(os):
    return {"windows": "vetroff-tun.exe", "macos": "vetroff-tun",
            "android": "vetroff-tun.aar"}[os]


def pack(inputs, output, version, commit, gvisor_license, wintun_license, netipx_license):
    validate_version(version)
    output.mkdir(parents=True, exist_ok=True)
    for os, arch in TARGETS:
        source = inputs / os / BINARIES[os, arch]
        data = source.read_bytes()
        validate_binary(data, os, arch)
        doc = {"windows": "wintunhost", "macos": "utunhost", "android": "androidtun"}[os]
        contents = {payload_name(os): data,
                    "README.md": (ROOT / "host/tun" / doc / "README.md").read_bytes(),
                    "LICENSE": (ROOT / "LICENSE").read_bytes(),
                    "gVisor-LICENSE": gvisor_license.read_bytes()}
        if os == "windows":
            contents["Wintun-Go-LICENSE"] = wintun_license.read_bytes()
            contents["WFP-LICENSE"] = (ROOT / "host/tun/wintunhost/licenses/WFP-LICENSE").read_bytes()
            contents["netipx-LICENSE"] = netipx_license.read_bytes()
        import hashlib
        metadata = dict(schema=1, version=version, commit=commit, os=os, arch=arch,
                        files={k: hashlib.sha256(v).hexdigest() for k, v in contents.items()})
        contents["manifest.json"] = (json.dumps(metadata, sort_keys=True, indent=2) + "\n").encode()
        target = output / f"vetroff_{version[1:]}_tun_{os}_{arch}.zip"
        with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for name, content in sorted(contents.items()):
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                mode = 0o755 if name == payload_name(os) and os != "android" else 0o644
                info.external_attr = (stat.S_IFREG | mode) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, content)
    verify(output, version, commit)


def verify(folder, version, commit):
    import hashlib
    if {p.name for p in folder.glob("*.zip")} != names(version):
        raise ValueError("missing or unexpected TUN platform archives")
    for os, arch in TARGETS:
        path = folder / f"vetroff_{version[1:]}_tun_{os}_{arch}.zip"
        with zipfile.ZipFile(path) as z:
            expected = {payload_name(os), "README.md", "LICENSE", "gVisor-LICENSE", "manifest.json"}
            if os == "windows":
                expected.update({"Wintun-Go-LICENSE", "WFP-LICENSE", "netipx-LICENSE"})
            if set(z.namelist()) != expected or len(z.namelist()) != len(expected):
                raise ValueError("unexpected TUN archive contents")
            manifest = json.loads(z.read("manifest.json"))
            hashes = {name: hashlib.sha256(z.read(name)).hexdigest()
                      for name in expected - {"manifest.json"}}
            if manifest != dict(schema=1, version=version, commit=commit, os=os, arch=arch, files=hashes):
                raise ValueError("TUN archive manifest mismatch")
            validate_binary(z.read(payload_name(os)), os, arch)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("input", "output", "gvisor-license", "wintun-license", "netipx-license"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--commit", required=True)
    a = p.parse_args()
    pack(a.input, a.output, a.version, a.commit, a.gvisor_license, a.wintun_license, a.netipx_license)
