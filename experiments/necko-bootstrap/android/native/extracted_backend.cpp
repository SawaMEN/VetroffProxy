#include "extracted_backend.h"
#include "../../gecko_loop.h"
#include "stop_handoff.h"

#include <memory>

namespace vetroff::necko {
namespace {
struct State {
    explicit State(ExtractedBackendConfig value) : config(std::move(value)) {}
    ExtractedBackendConfig config;
    StopHandoff handoff;
};
std::mutex registrationMutex;
std::unique_ptr<State> installed;

jint Run(void* raw, JavaVM* vm, JNIEnv* env) {
    auto& state = *static_cast<State*>(raw);
    auto* loop = state.handoff.Begin();
    if (!loop) return kBridgeAlreadyRun;
    struct Finish {
        StopHandoff& handoff;
        ~Finish() { handoff.Finish(); }
    } finish{state.handoff};
    const auto& module = state.config.module;
    if (module.trace) module.trace(module.context, "EXTRACTED_PREFLIGHT_BEGIN");
    const auto owner = std::this_thread::get_id();
    RuntimePaths resolved;
    if (module.trace) module.trace(module.context, "EXTRACTED_JNI_BEGIN");
    if (CheckJni(vm, env, owner) != JniPreflight::ready) {
        if (module.trace) module.trace(module.context, "EXTRACTED_JNI_FAILED");
        return kExtractedPreflightFailure;
    }
    if (module.trace) module.trace(module.context, "EXTRACTED_JNI_OK");
    if (CheckRuntimePaths(state.config.paths, resolved, module.trace, module.context) !=
        PathPreflight::ready) {
        if (module.trace) module.trace(module.context, "EXTRACTED_PATHS_FAILED");
        return kExtractedPreflightFailure;
    }
    if (module.trace) module.trace(module.context, "EXTRACTED_PREFLIGHT_OK");
    if (state.config.preparePlatform(state.config.platformContext, vm, env) != 0) {
        return kExtractedPlatformFailure;
    }
    if (module.trace) module.trace(module.context, "EXTRACTED_ENTRY_BEGIN");
    const auto result = RunExtractedGecko(vm, env, owner, resolved,
                                         *loop, state.config.module);
    return result.host.stage == HostStage::entry
        ? result.host.entry : kExtractedPreflightFailure;
}

bool Stop(void* raw) {
    return static_cast<State*>(raw)->handoff.Stop(WakeGecko, nullptr);
}
}

bool RegisterExtractedBackend(ExtractedBackendConfig config) {
    std::lock_guard<std::mutex> guard(registrationMutex);
    if (installed || !config.preparePlatform || !config.platformContext ||
        !config.module.context || !config.module.activate ||
        !config.module.deactivate) return false;
    auto candidate = std::make_unique<State>(std::move(config));
    if (!RegisterProcessBridge({candidate.get(), Run, Stop})) return false;
    installed = std::move(candidate);
    return true;
}
}
