"""Stage the generated, non-autostarting Gecko module into the pinned source."""
import hashlib
import io
import zipfile

import build_necko
from export_necko_module import export_module


BUILD_FILE = "mobile/android/modules/geckoview/moz.build"
STARTUP_FILE = "mobile/shared/components/geckoview/GeckoViewStartup.sys.mjs"
MODULE_FILE = "mobile/android/modules/geckoview/VetroffRuntime.sys.mjs"
MODULE_NAME = "VetroffRuntime.sys.mjs"
SOURCE = build_necko.ROOT / "experiments/firefox-necko/client.js"
ADDITION = '\nEXTRA_JS_MODULES += ["VetroffRuntime.sys.mjs"]\n'
STARTUP_ANCHOR = "          lazy.ActorManagerParent.addJSWindowActors(JSWINDOWACTORS);"
STARTUP_ADDITION = """          GeckoViewUtils.addLazyGetter(this, "VetroffModuleInfo", {
            module: "resource://gre/modules/VetroffRuntime.sys.mjs",
            ged: ["Vetroff:ModuleInfo"],
          });
          GeckoViewUtils.addLazyGetter(this, "VetroffTransportControl", {
            module: "resource://gre/modules/VetroffRuntime.sys.mjs",
            ged: ["Vetroff:TransportStart", "Vetroff:TransportStop"],
          });

"""


def checked_change(source, relative, transform):
    original = build_necko.git(source, "show", "HEAD:" + relative) + "\n"
    path = build_necko.checked_path(source, relative)
    expected = transform(original)
    if path.read_text(encoding="utf-8") not in (original, expected):
        raise ValueError("unexpected Android module manifest modification: " + relative)
    return path, expected


def planned_files(source, module_source=SOURCE):
    def manifest_change(original):
        if original.count('"AndroidLog.sys.mjs"') != 1 or MODULE_NAME in original:
            raise ValueError("unexpected Gecko module build manifest")
        return original + ADDITION

    def startup_change(original):
        if original.count(STARTUP_ANCHOR) != 1 or "Vetroff:ModuleInfo" in original:
            raise ValueError("unexpected Gecko startup manifest")
        return original.replace(STARTUP_ANCHOR, STARTUP_ADDITION + STARTUP_ANCHOR)

    manifest, expected = checked_change(source, BUILD_FILE, manifest_change)
    startup, startup_expected = checked_change(source, STARTUP_FILE, startup_change)
    module = build_necko.checked_path(source, MODULE_FILE)
    generated = export_module(module_source.read_text(encoding="utf-8"))
    if module.exists() and module.read_text(encoding="utf-8") != generated:
        raise ValueError("unexpected generated Android runtime module")
    return manifest, expected, startup, startup_expected, module, generated


def stage(source, module_source=SOURCE):
    manifest, expected, startup, startup_expected, module, generated = planned_files(source, module_source)
    module.write_text(generated, encoding="utf-8")
    manifest.write_text(expected, encoding="utf-8")
    startup.write_text(startup_expected, encoding="utf-8")
    return {
        "path": MODULE_FILE,
        "sha256": hashlib.sha256(generated.encode("utf-8")).hexdigest(),
        "manifest_sha256": build_necko.sha256(manifest),
        "startup_sha256": build_necko.sha256(startup),
        "autostart": False,
        "bridge_schema": 1,
    }


def verify_packaged_module(path, digest):
    """Check exact module bytes inside the GeckoView resource archive."""
    with zipfile.ZipFile(path) as aar:
        candidates = [i for i in aar.infolist() if i.filename == "assets/omni.ja"]
        if len(candidates) != 1 or candidates[0].file_size > 64 * 1024 * 1024:
            raise ValueError("missing or oversized GeckoView omni.ja")
        with zipfile.ZipFile(io.BytesIO(aar.read(candidates[0]))) as omni:
            entries = [i for i in omni.infolist()
                       if i.filename == "modules/" + MODULE_NAME]
            if len(entries) != 1 or entries[0].file_size > 1024 * 1024:
                raise ValueError("missing or oversized packaged runtime module")
            if hashlib.sha256(omni.read(entries[0])).hexdigest() != digest:
                raise ValueError("packaged runtime module digest mismatch")
