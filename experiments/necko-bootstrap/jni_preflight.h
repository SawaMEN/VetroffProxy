#ifndef VETROFF_NECKO_JNI_PREFLIGHT_H
#define VETROFF_NECKO_JNI_PREFLIGHT_H

#include <jni.h>
#include <thread>

namespace vetroff::necko {
enum class JniPreflight {
    ready, invalid, wrong_owner, detached, get_env_failed,
    wrong_env, pending_exception
};

// vm must be a live JavaVM supplied by the host. Never dereference a
// JNIEnv obtained on another thread, attach implicitly or clear exceptions.
// This validates JNI only; it does not initialize Gecko or claim its runtime.
inline JniPreflight CheckJni(JavaVM* vm, JNIEnv* supplied,
                             std::thread::id owner) {
    if (!vm || !supplied || owner == std::thread::id{}) {
        return JniPreflight::invalid;
    }
    if (std::this_thread::get_id() != owner) {
        return JniPreflight::wrong_owner;
    }
    void* current = nullptr;
    const jint status = vm->GetEnv(&current, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) return JniPreflight::detached;
    if (status != JNI_OK || !current) return JniPreflight::get_env_failed;
    if (current != supplied) return JniPreflight::wrong_env;
    if (supplied->ExceptionCheck()) return JniPreflight::pending_exception;
    return JniPreflight::ready;
}
}
#endif
