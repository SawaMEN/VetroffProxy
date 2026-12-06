#include "xpcom_adapter.h"

#include "MainThreadUtils.h"
#include "nsCOMPtr.h"
#include "nsIDirectoryService.h"
#include "nsIFile.h"
#include "nsIIOService.h"
#include "nsServiceManagerUtils.h"
#include "nsXPCOM.h"

namespace {
struct State {
    const VetroffNeckoXPCOMBackend& ops;
};

State& GetState(void* raw) {
    return *static_cast<State*>(raw);
}

int32_t Initialize(void* raw) {
    const auto& ops = GetState(raw).ops;
    nsCOMPtr<nsIFile> bin;
    nsCOMPtr<nsIDirectoryServiceProvider> provider;
    nsresult rv = ops.prepare(ops.context, getter_AddRefs(bin),
                              getter_AddRefs(provider));
    if (NS_FAILED(rv) || !bin || !provider) {
        return -1;
    }
    // Full XPCOM, including JS context. MinimalXPCOM is not sufficient.
    rv = NS_InitXPCOM(nullptr, bin, provider, true);
    // Local references are released before module activation.
    return NS_SUCCEEDED(rv) && NS_IsMainThread() ? 0 : -1;
}

int32_t Activate(void* raw) {
    if (!NS_IsMainThread()) {
        return -1;
    }
    {
        nsresult rv = NS_OK;
        nsCOMPtr<nsIIOService> io =
            do_GetService("@mozilla.org/network/io-service;1", &rv);
        if (NS_FAILED(rv) || !io) {
            return -1;
        }
    }
    const auto& ops = GetState(raw).ops;
    return ops.activate(ops.context);
}

int32_t RunLoop(void* raw) {
    const auto& ops = GetState(raw).ops;
    return NS_IsMainThread() ? ops.run_loop(ops.context) : -1;
}

int32_t Deactivate(void* raw) {
    const auto& ops = GetState(raw).ops;
    // Must also work if activation did not reach the module callback.
    return NS_IsMainThread() ? ops.deactivate(ops.context) : -1;
}

int32_t Shutdown(void*) {
    // All module-owned XPCOM references must have been released.
    if (!NS_IsMainThread()) {
        return -1;
    }
    return NS_SUCCEEDED(NS_ShutdownXPCOM(nullptr)) ? 0 : -1;
}
}

int32_t VetroffNeckoRunXPCOM(const VetroffNeckoXPCOMBackend& backend) {
    if (!backend.context || !backend.prepare || !backend.activate ||
        !backend.run_loop || !backend.deactivate) {
        return VETROFF_NECKO_INVALID;
    }
    State state{backend};
    const vetroff_necko_backend_v1 entry{
        1, sizeof(vetroff_necko_backend_v1), &state,
        Initialize, Activate, RunLoop, Deactivate, Shutdown
    };
    return vetroff_necko_run_v1(&entry);
}
