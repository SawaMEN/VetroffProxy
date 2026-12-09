#ifndef VETROFF_NECKO_PROCESS_BRIDGE_H
#define VETROFF_NECKO_PROCESS_BRIDGE_H

#include <jni.h>

namespace vetroff::necko {
struct ProcessBridgeBackend {
    void* context;
    jint (*run)(void*, JavaVM*, JNIEnv*);
    bool (*stop)(void*);
};

// Install exactly once before publishing the Java service. Backend context
// and callbacks must remain valid for the process lifetime. Run executes on
// the Java owner thread; stop is nonblocking, must support early requests,
// and may run concurrently with run. No callback may throw or reenter the
// bridge. This contract does not establish Gecko JNI/XRE globals.
bool RegisterProcessBridge(ProcessBridgeBackend backend);
// Internal entry points used by the experimental native XRE owner.
jint RunProcessBridge(JNIEnv* env);
bool StopProcessBridge();
constexpr jint kBridgeUnavailable = -1000;
constexpr jint kBridgeAlreadyRun = -1001;
}
#endif
