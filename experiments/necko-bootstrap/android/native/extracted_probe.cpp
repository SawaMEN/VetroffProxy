// Offline diagnostic entry reached only from the experimental XRE shell hook.
#include "extracted_backend.h"
#include "../../jni_preflight.h"

#include "MainThreadUtils.h"
#include "mozilla/Preferences.h"
#include "mozilla/jni/Utils.h"
#include "nsCOMPtr.h"
#include "nsIIOService.h"
#include "nsIURI.h"
#include "nsServiceManagerUtils.h"
#include "nsString.h"
#include "nsThreadUtils.h"

#include <cstdio>

namespace {
struct ProbeState {
    FILE* output = nullptr;
    bool eventRan = false;
    bool stopAccepted = false;
    bool deactivated = false;
};
ProbeState state;

void Mark(const char* marker) {
    fprintf(state.output, "%s\n", marker);
    fflush(state.output);
}

void Trace(void*, const char* stage) {
    fprintf(state.output, "STAGE: %s\n", stage);
    fflush(state.output);
}

// XRE's Android loader already established its actual JNI environment.
// Do not attach a new thread, call SetGeckoThreadEnv again, or init XPCOM here.
jint PreparePlatform(void*, JavaVM* vm, JNIEnv* env) {
    if (!mozilla::jni::IsAvailable() || vm != mozilla::jni::sJavaVM ||
        env != mozilla::jni::sGeckoThreadEnv ||
        vetroff::necko::CheckJni(vm, env, std::this_thread::get_id()) !=
            vetroff::necko::JniPreflight::ready) return -1;
    Mark("VETROFF_EXTRACTED_PLATFORM=PASS");
    return 0;
}

int32_t Activate(void*) {
    if (!NS_IsMainThread()) return -1;
    mozilla::Preferences::SetInt("toolkit.shutdown.fastShutdownStage", 0);
    Mark("VETROFF_EXTRACTED_XPCOM=PASS");
    {
        nsresult rv = NS_OK;
        nsCOMPtr<nsIIOService> io = do_GetService("@mozilla.org/network/io-service;1", &rv);
        if (NS_FAILED(rv) || !io) return -1;
        nsCOMPtr<nsIURI> uri;
        rv = io->NewURI(nsDependentCString("https://example.invalid/vetroff-extracted"),
                        nullptr, nullptr, getter_AddRefs(uri));
        if (NS_FAILED(rv) || !uri) return -1;
        nsAutoCString scheme, host;
        if (NS_FAILED(uri->GetScheme(scheme)) || NS_FAILED(uri->GetHost(host)) ||
            !scheme.EqualsLiteral("https") || !host.EqualsLiteral("example.invalid")) return -1;
    }
    Mark("VETROFF_EXTRACTED_URI=PASS");
    // Process a real XPCOM event through the private adapter's event pump.
    // The runnable has no reference to a stack object or XPCOM service.
    nsresult rv = NS_DispatchToMainThread(NS_NewRunnableFunction(
        "VetroffExtractedDiagnosticStop", [] {
            state.eventRan = true;
            Mark("VETROFF_EXTRACTED_EVENT=PASS");
            state.stopAccepted = vetroff::necko::StopProcessBridge();
            if (state.stopAccepted) Mark("VETROFF_EXTRACTED_STOP=PASS");
        }), NS_DISPATCH_NORMAL | NS_DISPATCH_FALLIBLE);
    return NS_SUCCEEDED(rv) ? 0 : -1;
}

int32_t Deactivate(void*) {
    if (!NS_IsMainThread()) return -1;
    state.deactivated = true;
    Mark("VETROFF_EXTRACTED_DEACTIVATE=PASS");
    return 0;
}
}

// Not exported through the dynamic symbol table. Called inside libxul by
// XRE_XPCShellMain before its ordinary XPCOM initialization.
int VetroffRunExtractedProbe(FILE* output, const char* binary,
                             const char* profile, const char* archive) {
    using namespace vetroff::necko;
    if (!output || !binary || !profile || !archive ||
        !mozilla::jni::IsAvailable()) return 60;
    state.output = output;
    Trace(&state, "EXTRACTED_REGISTER_BEGIN");
    ExtractedBackendConfig config{
        {binary, profile, archive}, {&state, Activate, Deactivate, Trace},
        PreparePlatform, &state
    };
    if (!RegisterExtractedBackend(std::move(config))) return 61;
    Mark("VETROFF_EXTRACTED_REGISTER=PASS");
    const jint code = RunProcessBridge(mozilla::jni::sGeckoThreadEnv);
    fprintf(output, "VETROFF_EXTRACTED_ABI_RESULT=%d\n", static_cast<int>(code));
    fflush(output);
    if (code != VETROFF_NECKO_OK) return 62;
    if (!state.eventRan || !state.stopAccepted || !state.deactivated) return 63;
    // ABI OK is only returned after the real adapter's NS_ShutdownXPCOM
    // returns successfully. Check the bridge's terminal state as well.
    if (RunProcessBridge(mozilla::jni::sGeckoThreadEnv) != kBridgeAlreadyRun ||
        !StopProcessBridge()) return 64;
    Mark("VETROFF_EXTRACTED_SHUTDOWN=PASS");
    return 0;
}
