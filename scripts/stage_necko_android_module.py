"""Stage the generated, non-autostarting Gecko module into the pinned source.

The module is an internal build input, not a public Android entry point.
"""
import hashlib

import build_necko
from export_necko_module import export_module


BUILD_FILE = "mobile/android/modules/geckoview/moz.build"
MODULE_FILE = "mobile/android/modules/geckoview/VetroffRuntime.sys.mjs"
MODULE_NAME = "VetroffRuntime.sys.mjs"
SOURCE = build_necko.ROOT / "experiments/firefox-necko/client.js"
ADDITION = '\nEXTRA_JS_MODULES += ["VetroffRuntime.sys.mjs"]\n'


def planned_files(source, module_source=SOURCE):
    # Read the original from the verified checkout, never from a dirty file.
    original = build_necko.git(source, "show", "HEAD:" + BUILD_FILE) + "\n"
    if original.count('"AndroidLog.sys.mjs"') != 1 or MODULE_NAME in original:
        raise ValueError("unexpected Gecko module build manifest")
    manifest = build_necko.checked_path(source, BUILD_FILE)
    module = build_necko.checked_path(source, MODULE_FILE)
    # Do not silently overwrite a modified manifest or generated module.
    generated = export_module(module_source.read_text(encoding="utf-8"))
    expected = original + ADDITION
    current = manifest.read_text(encoding="utf-8")
    if current not in (original, expected):
        raise ValueError("unexpected Android module manifest modification")
    if module.exists() and module.read_text(encoding="utf-8") != generated:
        raise ValueError("unexpected generated Android runtime module")
    return manifest, expected, module, generated


def stage(source, module_source=SOURCE):
    manifest, expected, module, generated = planned_files(source, module_source)
    module.write_text(generated, encoding="utf-8")
    manifest.write_text(expected, encoding="utf-8")
    return {
        "path": MODULE_FILE,
        "sha256": hashlib.sha256(generated.encode("utf-8")).hexdigest(),
        "manifest_sha256": build_necko.sha256(manifest),
        "autostart": False,
    }
