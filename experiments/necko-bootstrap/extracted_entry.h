#ifndef VETROFF_NECKO_EXTRACTED_ENTRY_H
#define VETROFF_NECKO_EXTRACTED_ENTRY_H

#include "host_entry.h"
#include "stop_loop.h"
#include "nsError.h"

namespace vetroff::necko {
struct ExtractedModule {
    void* context;
    vetroff_necko_step_v1 activate;
    vetroff_necko_step_v1 deactivate;
    void (*trace)(void*, const char*) = nullptr;
};

struct ExtractedResult {
    HostResult host;
    nsresult preparation = NS_OK;
};

// Private experiment for an already prepared, isolated Android Gecko
// process. The host must establish JNI/XRE globals and own profile locks.
// Uses one unified extracted GRE/APP archive, and one profile for both
// profile keys. No production caller or Java entry point is supplied.
// The loop is dedicated to this attempt and the host must keep it alive
// until every stop caller has returned. No callback may throw.
ExtractedResult RunExtractedGecko(JavaVM* vm, JNIEnv* env,
    std::thread::id owner, const RuntimePaths& paths,
    StopLoop& loop, ExtractedModule module);

}
#endif
