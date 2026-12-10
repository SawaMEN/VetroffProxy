#ifndef VETROFF_NECKO_XPCOM_ADAPTER_H
#define VETROFF_NECKO_XPCOM_ADAPTER_H

#include "entry.h"
#include "nsError.h"

class nsIFile;
class nsIDirectoryServiceProvider;

// Private Gecko-side adapter. The caller must establish the Android JNI,
// Gecko owner thread, process globals and resource discovery before entry.
// prepare transfers owning references to the bin directory and provider;
// do not retain XPCOM objects in context beyond successful deactivate.
// All callbacks must run on the calling thread and must not throw.
struct VetroffNeckoXPCOMBackend {
    void* context;
    nsresult (*prepare)(void*, nsIFile**, nsIDirectoryServiceProvider**);
    vetroff_necko_step_v1 activate;
    vetroff_necko_step_v1 run_loop;
    vetroff_necko_step_v1 deactivate;
    void (*trace)(void*, const char*) = nullptr;
};

// No JNI export, no Java/production caller, no automatic activation.
// After any claimed attempt the host must retire the isolated process.
int32_t VetroffNeckoRunXPCOM(const VetroffNeckoXPCOMBackend& backend);

#endif
