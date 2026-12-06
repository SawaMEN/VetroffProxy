# Experimental native Necko entry

This private C ABI is a lifecycle orchestration prototype, not a Gecko
implementation, Android library, or a runnable proxy. No production host
calls it. The fixture backend is synthetic and performs no networking.

The caller supplies a prepared owner-thread context and real backend
callbacks. Initialization, module activation, event-loop run, module
deactivation and runtime shutdown all execute on the same thread.
The process is claimed exactly once. Failure during initialization or
deactivation is terminal; no unsafe retry or native unload is attempted.
The host must arrange stop dispatch and process retirement independently.

At Mozilla revision 0f76fed7aea1f77db85afbf5a895754d8ad971d7,
xpcom/build/nsXPCOM.h exposes NS_InitXPCOM with directory-provider
and JS-context options. XPCOMInit.cpp creates a parent UI message loop,
thread manager and runtime resources; NS_InitMinimalXPCOM is not a
network-ready runtime. XPCShellImpl.cpp uses full NS_InitXPCOM with
directory provider and releases nsCOMPtrs before NS_ShutdownXPCOM.
widget/android/nsAppShell.cpp initializes Java/JNI bindings, AndroidBridge
and UI-thread support. These are dependencies to establish in a real
backend, not features implemented by this prototype.

Next: validate an actual pinned Gecko embedding target with directory
provider, omnijar, JNI/main-thread initialization and owned module
activation. Do not use the xpcshell test-app path as a production loader.
No additional build flags or changes to Baseline/Compact.

## Real XPCOM adapter (compile experiment)

xpcom_adapter.cpp uses the actual Gecko APIs, not replacement headers.
The caller must supply prepared native context, directory provider,
module callbacks and stop dispatch. The separate Android source compile
workflow stages these files into xpcom/build of a clean pinned checkout.
It checks the two native objects, but does not execute this entry, expose
JNI, qualify live networking or produce a standalone AAR. Existing
GeckoView initialization is untouched.
