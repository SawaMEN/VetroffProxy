#include "process_bridge.h"

#include <condition_variable>
#include <mutex>

namespace {
struct Fixture {
    std::mutex mutex;
    std::condition_variable cv;
    bool stopped = false;
};
Fixture fixture;

jint Run(void* raw, JavaVM* vm, JNIEnv* env) {
    void* current = nullptr;
    if (!vm || !env || vm->GetEnv(&current, JNI_VERSION_1_6) != JNI_OK ||
        current != env) return -1;
    auto& f = *static_cast<Fixture*>(raw);
    std::unique_lock<std::mutex> lock(f.mutex);
    f.cv.wait(lock, [&] { return f.stopped; });
    return 17;
}

bool Stop(void* raw) {
    auto& f = *static_cast<Fixture*>(raw);
    std::lock_guard<std::mutex> lock(f.mutex);
    f.stopped = true;
    f.cv.notify_all();
    return true;
}
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    using namespace vetroff::necko;
    if (RegisterProcessBridge({nullptr, Run, Stop})) return JNI_ERR;
    if (!RegisterProcessBridge({&fixture, Run, Stop})) return JNI_ERR;
    if (RegisterProcessBridge({&fixture, Run, Stop})) return JNI_ERR;
    return JNI_VERSION_1_6;
}
