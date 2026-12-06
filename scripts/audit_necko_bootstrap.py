#!/usr/bin/env python3
"""Record the pinned Android Gecko bootstrap dependencies; no native execution."""
import argparse
import hashlib
import json
from pathlib import Path

import build_necko

JAVA = "mobile/android/geckoview/src/main/java/org/mozilla/"
# Anchors are reviewed against the locked Mozilla source, not a promise of
# reachability or of a standalone runtime. Ordered sequences are within a file.
CONTRACT = (
    ("runtime-init", JAVA + "geckoview/GeckoRuntime.java", (
        "GeckoThread.InitInfo.builder()",
        'Only the test app can run -xpcshell.',
        "GeckoThread.init(info)", "GeckoThread.launch()",
    )),
    ("runtime-shutdown", JAVA + "geckoview/GeckoRuntime.java", (
        "public void shutdown()", "GeckoSystemStateListener.getInstance().shutdown()",
        "GeckoThread.forceQuit()",
    )),
    ("native-libraries", JAVA + "gecko/GeckoThread.java", (
        "GeckoLoader.loadSQLiteLibs(context);",
        "GeckoLoader.loadNSSLibs(context);",
        "GeckoLoader.loadGeckoLibs(context);",
        "setState(State.LIBS_READY);",
    )),
    ("native-thread", JAVA + "gecko/GeckoThread.java", (
        "Looper.prepare();", "GeckoThread.msgQueue = Looper.myQueue();",
        "ThreadUtils.sGeckoThread = this;", "GeckoLoader.loadMozGlue(context);",
        "GeckoLoader.setupGeckoEnvironment(", "initGeckoEnvironment();",
        "GeckoLoader.nativeRun(", "setState(State.EXITED);",
        'dispatch("Gecko:Exited", data)',
    )),
    ("jni-loader", JAVA + "gecko/mozglue/GeckoLoader.java", (
        "public static synchronized void setupGeckoEnvironment(",
        "public static synchronized void loadSQLiteLibs(",
        "public static synchronized void loadNSSLibs(",
        "public static synchronized void loadMozGlue(",
        "public static synchronized void loadGeckoLibs(",
        "public static native void nativeRun(",
    )),
    ("xul-bootstrap", "mozglue/android/APKOpen.cpp", (
        "static LoadGeckoLibsResult loadGeckoLibs()",
        "GetBootstrap(", "gBootstrap->XRE_StartupTimelineRecord(",
        "Java_org_mozilla_gecko_mozglue_GeckoLoader_nativeRun(",
        "gBootstrap->XRE_SetGeckoThreadEnv(jenv);",
        "GetArrayLength(jfds)", "gBootstrap->XRE_XPCShellMain(",
        "gBootstrap->XRE_main(argc, argv, config);",
    )),
    ("one-shot-bootstrap", "toolkit/xre/Bootstrap.cpp", (
        "XRE_GetBootstrap(Bootstrap::UniquePtr& b)",
        "static bool sBootstrapInitialized = false;",
        "MOZ_RELEASE_ASSERT(!sBootstrapInitialized);",
    )),
    ("xpcom-link", "xpcom/build/moz.build", ('FINAL_LIBRARY = "xul"',)),
    ("necko-link", "netwerk/build/moz.build", ('FINAL_LIBRARY = "xul"',)),
    ("xpcshell-link", "js/xpconnect/shell/moz.build", (
        'GeckoProgram("xpcshell", linkage="dependent")',
    )),
)


def inspect_contract(read_source):
    sources = {}
    evidence = []
    for name, path, anchors in CONTRACT:
        if path not in sources:
            sources[path] = read_source(path)
        source = sources[path]
        offset = 0
        lines = []
        for anchor in anchors:
            start = source.find(anchor, offset)
            if start < 0:
                raise ValueError("bootstrap contract mismatch: " + name + ": " + anchor)
            lines.append({"anchor": anchor, "line": source.count("\n", 0, start) + 1})
            offset = start + len(anchor)
        evidence.append({
            "dependency": name, "source": path,
            "source_text_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "anchors": lines,
        })
    return evidence


def audit(source):
    lock = build_necko.load_lock()
    if build_necko.git(source, "rev-parse", "HEAD") != lock["revision"]:
        raise ValueError("Gecko checkout revision differs from source lock")
    # Read committed source, not local changes or an arbitrary path. The
    # helper strips surrounding whitespace; line numbers refer to that text.
    evidence = inspect_contract(lambda path: build_necko.git(
        source, "show", "HEAD:" + path))
    return {
        "schema": 1,
        "source_revision": lock["revision"],
        "source_lock_sha256": build_necko.sha256(build_necko.LOCK),
        "status": "source-contract-reviewed",
        "standalone_runtime_built": False,
        "runtime_qualified": False,
        "dependency_evidence": evidence,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    source, out = args.source.resolve(), args.out.resolve()
    if out == source or out.is_relative_to(source):
        parser.error("keep evidence outside the Mozilla source checkout")
    report = audit(source)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
