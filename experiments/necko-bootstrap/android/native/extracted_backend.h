#ifndef VETROFF_NECKO_EXTRACTED_BACKEND_H
#define VETROFF_NECKO_EXTRACTED_BACKEND_H

#include "../../extracted_entry.h"
#include "process_bridge.h"

namespace vetroff::necko {
struct ExtractedBackendConfig {
    RuntimePaths paths;
    ExtractedModule module;
    // Host-specific Gecko platform preparation on the Java worker:
    // JNI/XRE globals, Android Looper, libraries and profile ownership.
    // Zero means success. No callback may throw.
    jint (*preparePlatform)(void*, JavaVM*, JNIEnv*);
    void* platformContext;
};

// Registers the actual extracted-entry callback table. Configuration
// is copied; host callback contexts must outlive the isolated process.
// Not a platform loader; the real host must supply preparePlatform.
bool RegisterExtractedBackend(ExtractedBackendConfig config);
constexpr jint kExtractedPreflightFailure = -1100;
constexpr jint kExtractedPlatformFailure = -1101;
}
#endif
