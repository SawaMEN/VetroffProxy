#include "extracted_entry.h"

#include "directory_provider.h"
#include "gecko_loop.h"
#include "omnijar_preflight.h"
#include "xpcom_adapter.h"

#include "nsCOMPtr.h"
#include "nsDependentString.h"
#include "nsIDirectoryService.h"
#include "nsIFile.h"
#include "nsXPCOM.h"

namespace vetroff::necko {
namespace {
struct State {
    const RuntimePaths& paths;
    StopLoop& loop;
    ExtractedModule module;
    nsresult preparation = NS_OK;
    bool moduleEntered = false;
};

void Trace(void* raw, const char* stage) {
    auto& state = *static_cast<State*>(raw);
    if (state.module.trace) state.module.trace(state.module.context, stage);
}

nsresult PrepareResources(State& state, nsIFile** binary,
                          nsIDirectoryServiceProvider** provider) {
    Trace(&state, "RESOURCE_FILES_BEGIN");
    nsCOMPtr<nsIFile> bin, profile, archive;
    nsresult rv = NS_NewNativeLocalFile(
        nsDependentCString(state.paths.binary_dir.c_str()), getter_AddRefs(bin));
    if (NS_FAILED(rv)) return rv;
    rv = NS_NewNativeLocalFile(
        nsDependentCString(state.paths.profile_dir.c_str()), getter_AddRefs(profile));
    if (NS_FAILED(rv)) return rv;
    rv = NS_NewNativeLocalFile(
        nsDependentCString(state.paths.runtime_archive.c_str()), getter_AddRefs(archive));
    if (NS_FAILED(rv)) return rv;
    Trace(&state, "RESOURCE_FILES_OK");
    Trace(&state, "DIRECTORY_PROVIDER_BEGIN");
    nsCOMPtr<nsIDirectoryServiceProvider> directories;
    rv = VetroffCreateDirectoryProvider(bin, bin, profile, profile,
                                        getter_AddRefs(directories));
    if (NS_FAILED(rv)) return rv;
    Trace(&state, "DIRECTORY_PROVIDER_OK");
    Trace(&state, "OMNIJAR_BEGIN");
    const auto omni = VetroffInitializeOmnijar(archive, archive);
    if (NS_FAILED(omni.status)) return omni.status;
    Trace(&state, "OMNIJAR_OK");
    bin.forget(binary);
    directories.forget(provider);
    return NS_OK;
}
nsresult Prepare(void* raw, nsIFile** binary,
                 nsIDirectoryServiceProvider** provider) {
    auto& state = *static_cast<State*>(raw);
    state.preparation = PrepareResources(state, binary, provider);
    return state.preparation;
}
int32_t Activate(void* raw) {
    auto& state = *static_cast<State*>(raw);
    // Deactivation must tolerate partial activation, but must not be
    // called if the XPCOM adapter failed before invoking this callback.
    state.moduleEntered = true;
    return state.module.activate(state.module.context);
}
int32_t Run(void* raw) {
    auto& state = *static_cast<State*>(raw);
    return RunGeckoLoop(state.loop) == LoopResult::stopped ? 0 : -1;
}
int32_t Deactivate(void* raw) {
    auto& state = *static_cast<State*>(raw);
    state.loop.Close();
    return state.moduleEntered ? state.module.deactivate(state.module.context) : 0;
}
}

ExtractedResult RunExtractedGecko(JavaVM* vm, JNIEnv* env,
    std::thread::id owner, const RuntimePaths& paths,
    StopLoop& loop, ExtractedModule module) {
    if (!module.context || !module.activate || !module.deactivate) {
        return {{HostStage::invalid_backend}};
    }
    if (module.trace) module.trace(module.context, "ENTRY_JNI_BEGIN");
    const auto jni = CheckJni(vm, env, owner);
    if (jni != JniPreflight::ready) return {{HostStage::jni, jni}};
    RuntimePaths resolved;
    if (module.trace) module.trace(module.context, "ENTRY_JNI_OK");
    const auto checked = CheckRuntimePaths(paths, resolved, module.trace, module.context);
    if (checked != PathPreflight::ready) {
        return {{HostStage::resources, jni, checked}};
    }
    State state{resolved, loop, module};
    const VetroffNeckoXPCOMBackend backend{
        &state, Prepare, Activate, Run, Deactivate, Trace
    };
    // XPCOM adapter is the sole owner of the process claim. Never call
    // RunHost around it; that would acquire the same claim twice.
    const auto entry = VetroffNeckoRunXPCOM(backend);
    loop.Close();
    return {{HostStage::entry, jni, checked, entry}, state.preparation};
}
}
