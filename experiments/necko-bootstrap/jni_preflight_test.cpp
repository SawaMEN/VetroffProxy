#include "jni_preflight.h"
#include <cassert>

using vetroff::necko::CheckJni;
using vetroff::necko::JniPreflight;

int main() {
    JavaVM* vm = nullptr;
    JNIEnv* env = nullptr;
    JavaVMInitArgs args{};
    args.version = JNI_VERSION_1_6;
    assert(JNI_CreateJavaVM(&vm, reinterpret_cast<void**>(&env), &args) == JNI_OK);
    const auto owner = std::this_thread::get_id();
    assert(CheckJni(vm, env, owner) == JniPreflight::ready);
    assert(CheckJni(nullptr, env, owner) == JniPreflight::invalid);
    assert(CheckJni(vm, nullptr, owner) == JniPreflight::invalid);
    assert(CheckJni(vm, env, {}) == JniPreflight::invalid);
    std::thread worker([&] {
        const auto self = std::this_thread::get_id();
        assert(CheckJni(vm, env, owner) == JniPreflight::wrong_owner);
        assert(CheckJni(vm, env, self) == JniPreflight::detached);
        void* raw = nullptr;
        assert(vm->AttachCurrentThread(&raw, nullptr) == JNI_OK);
        auto* local = static_cast<JNIEnv*>(raw);
        assert(CheckJni(vm, env, self) == JniPreflight::wrong_env);
        assert(CheckJni(vm, local, owner) == JniPreflight::wrong_owner);
        assert(CheckJni(vm, local, self) == JniPreflight::ready);
        assert(vm->DetachCurrentThread() == JNI_OK);
        assert(CheckJni(vm, env, self) == JniPreflight::detached);
    });
    worker.join();
    jclass exception = env->FindClass("java/lang/IllegalStateException");
    assert(exception);
    assert(env->ThrowNew(exception, "fixture") == JNI_OK);
    assert(CheckJni(vm, env, owner) == JniPreflight::pending_exception);
    assert(env->ExceptionCheck());
    env->ExceptionClear();
    env->DeleteLocalRef(exception);
    assert(CheckJni(vm, env, owner) == JniPreflight::ready);
    assert(vm->DestroyJavaVM() == JNI_OK);
}
