#ifndef VETROFF_NECKO_HOST_ENTRY_H
#define VETROFF_NECKO_HOST_ENTRY_H

#include "entry.h"
#include "jni_preflight.h"
#include "runtime_paths.h"

namespace vetroff::necko {
struct HostBackend {
    void* context;
    int32_t (*initialize)(void*, const RuntimePaths&);
    vetroff_necko_step_v1 activate;
    vetroff_necko_step_v1 run_loop;
    vetroff_necko_step_v1 deactivate;
    vetroff_necko_step_v1 shutdown;
};
enum class HostStage { invalid_backend, jni, resources, entry };
struct HostResult {
    HostStage stage;
    JniPreflight jni = JniPreflight::ready;
    PathPreflight paths = PathPreflight::ready;
    int32_t entry = VETROFF_NECKO_INVALID;
};

namespace detail {
struct HostContext {
    HostBackend backend;
    RuntimePaths paths;
};
inline HostContext& Host(void* raw) {
    return *static_cast<HostContext*>(raw);
}
inline int32_t HostInit(void* raw) {
    auto& host = Host(raw);
    return host.backend.initialize(host.backend.context, host.paths);
}
inline int32_t HostActivate(void* raw) {
    auto& host = Host(raw);
    return host.backend.activate(host.backend.context);
}
inline int32_t HostLoop(void* raw) {
    auto& host = Host(raw);
    return host.backend.run_loop(host.backend.context);
}
inline int32_t HostDeactivate(void* raw) {
    auto& host = Host(raw);
    return host.backend.deactivate(host.backend.context);
}
inline int32_t HostShutdown(void* raw) {
    auto& host = Host(raw);
    return host.backend.shutdown(host.backend.context);
}
}

// Preflight failures do not consume the one-shot entry claim. All callbacks
// run on the calling thread and must not throw or retain the path reference.
// The caller owns the real Gecko/JNI setup, directory provider and stop
// dispatch. This wrapper does not implement any of these platform services.
inline HostResult RunHost(JavaVM* vm, JNIEnv* env, std::thread::id owner,
                          const RuntimePaths& paths, HostBackend backend) {
    if (!backend.context || !backend.initialize || !backend.activate ||
        !backend.run_loop || !backend.deactivate || !backend.shutdown) {
        return {HostStage::invalid_backend};
    }
    const auto jni = CheckJni(vm, env, owner);
    if (jni != JniPreflight::ready) return {HostStage::jni, jni};
    detail::HostContext host{backend, {}};
    const auto checked = CheckRuntimePaths(paths, host.paths);
    if (checked != PathPreflight::ready) {
        return {HostStage::resources, jni, checked};
    }
    const vetroff_necko_backend_v1 entry{
        1, sizeof(vetroff_necko_backend_v1), &host,
        detail::HostInit, detail::HostActivate, detail::HostLoop,
        detail::HostDeactivate, detail::HostShutdown
    };
    return {HostStage::entry, jni, checked, vetroff_necko_run_v1(&entry)};
}
}
#endif
