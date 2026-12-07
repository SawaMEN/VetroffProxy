#include "process_bridge.h"

#include <mutex>

namespace vetroff::necko {
namespace {
enum class Phase { unregistered, idle, running, closed };
std::mutex mutex;
Phase phase = Phase::unregistered;
ProcessBridgeBackend backend{};
}

bool RegisterProcessBridge(ProcessBridgeBackend candidate) {
    std::lock_guard<std::mutex> lock(mutex);
    if (phase != Phase::unregistered || !candidate.context ||
        !candidate.run || !candidate.stop) return false;
    backend = candidate;
    phase = Phase::idle;
    return true;
}

jint RunProcessBridge(JNIEnv* env) {
    ProcessBridgeBackend current{};
    JavaVM* vm = nullptr;
    if (!env || env->ExceptionCheck() || env->GetJavaVM(&vm) != JNI_OK || !vm) {
        return kBridgeUnavailable;
    }
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (phase == Phase::unregistered) return kBridgeUnavailable;
        if (phase != Phase::idle) return kBridgeAlreadyRun;
        current = backend;
        phase = Phase::running;
    }
    const jint result = current.run(current.context, vm, env);
    {
        std::lock_guard<std::mutex> lock(mutex);
        phase = Phase::closed;
    }
    return result;
}

bool StopProcessBridge() {
    std::lock_guard<std::mutex> lock(mutex);
    if (phase == Phase::unregistered) return false;
    if (phase == Phase::closed) return true;
    return backend.stop(backend.context);
}
}

extern "C" JNIEXPORT jint JNICALL
Java_org_vetroff_necko_bootstrap_NativeProcessBackend_nativeRun(
        JNIEnv* env, jclass) {
    return vetroff::necko::RunProcessBridge(env);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_vetroff_necko_bootstrap_NativeProcessBackend_nativeStop(
        JNIEnv*, jclass) {
    return vetroff::necko::StopProcessBridge() ? JNI_TRUE : JNI_FALSE;
}
