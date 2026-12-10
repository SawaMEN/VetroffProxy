#include "directory_provider.h"

#include <cstring>
#include <initializer_list>

#include "mozilla/RefPtr.h"

#include "nsAppDirectoryServiceDefs.h"
#include "nsCOMPtr.h"
#include "nsDirectoryServiceDefs.h"
#include "nsDependentString.h"
#include "nsIDirectoryService.h"
#include "nsIFile.h"
#include "nsISupportsImpl.h"
#include "nsXULAppAPI.h"

namespace {
class DirectoryProvider final : public nsIDirectoryServiceProvider {
public:
    NS_DECL_ISUPPORTS
    NS_DECL_NSIDIRECTORYSERVICEPROVIDER

    nsresult Initialize(nsIFile* gre, nsIFile* binaries,
                        nsIFile* profile, nsIFile* localProfile) {
        nsIFile* inputs[] = {gre, binaries, profile, localProfile};
        nsCOMPtr<nsIFile>* outputs[] = {&gre_, &binaries_, &profile_, &local_};
        for (unsigned i = 0; i < 4; ++i) {
            if (!inputs[i]) return NS_ERROR_INVALID_ARG;
            nsresult rv = inputs[i]->Clone(getter_AddRefs(*outputs[i]));
            if (NS_FAILED(rv)) return rv;
            if (!*outputs[i]) return NS_ERROR_FAILURE;
            bool directory = false;
            rv = (*outputs[i])->IsDirectory(&directory);
            if (NS_FAILED(rv)) return rv;
            if (!directory) return NS_ERROR_INVALID_ARG;
        }
        // Refuse to use the binary or GRE directory as a writable profile.
        for (auto* writable : {profile_.get(), local_.get()}) {
            for (auto* resource : {gre_.get(), binaries_.get()}) {
                bool same = false;
                nsresult rv = writable->Equals(resource, &same);
                if (NS_FAILED(rv)) return rv;
                if (same) return NS_ERROR_INVALID_ARG;
            }
        }
        // Match the upstream shell's executable property before initialization.
        nsresult rv = XRE_GetBinaryPath(getter_AddRefs(executable_));
        if (NS_FAILED(rv) || !executable_) return NS_ERROR_FAILURE;
        return NS_OK;
    }

private:
    ~DirectoryProvider() = default;
    nsCOMPtr<nsIFile> gre_, binaries_, profile_, local_, executable_;
};

NS_IMPL_ISUPPORTS(DirectoryProvider, nsIDirectoryServiceProvider)

NS_IMETHODIMP DirectoryProvider::GetFile(const char* property,
                                         bool* persistent, nsIFile** result) {
    if (!result || !persistent) return NS_ERROR_INVALID_ARG;
    *result = nullptr;
    *persistent = false;
    if (!property) return NS_ERROR_INVALID_ARG;
    nsIFile* selected = nullptr;
    if (!std::strcmp(property, NS_GRE_DIR)) {
        selected = gre_;
    } else if (!std::strcmp(property, NS_GRE_BIN_DIR)) {
        selected = binaries_;
    } else if (!std::strcmp(property, XRE_EXECUTABLE_FILE)) {
        selected = executable_;
    } else if (!std::strcmp(property, NS_APP_PREF_DEFAULTS_50_DIR)) {
        nsCOMPtr<nsIFile> defaults;
        nsresult rv = gre_->Clone(getter_AddRefs(defaults));
        if (NS_FAILED(rv) || !defaults) return NS_ERROR_FAILURE;
        rv = defaults->AppendNative(nsDependentCString("defaults"));
        if (NS_FAILED(rv)) return rv;
        rv = defaults->AppendNative(nsDependentCString("pref"));
        if (NS_FAILED(rv)) return rv;
        defaults.forget(result);
        *persistent = true;
        return NS_OK;
    } else if (!std::strcmp(property, NS_APP_USER_PROFILE_50_DIR) ||
               !std::strcmp(property, NS_APP_PROFILE_DIR_STARTUP)) {
        selected = profile_;
    } else if (!std::strcmp(property, NS_APP_USER_PROFILE_LOCAL_50_DIR) ||
               !std::strcmp(property, NS_APP_PROFILE_LOCAL_DIR_STARTUP)) {
        selected = local_;
    } else {
        return NS_ERROR_FAILURE;
    }
    if (!selected) return NS_ERROR_FAILURE;
    nsresult rv = selected->Clone(result);
    if (NS_SUCCEEDED(rv)) *persistent = true;
    return rv;
}
}

nsresult VetroffCreateDirectoryProvider(nsIFile* gre, nsIFile* binaries,
    nsIFile* profile, nsIFile* localProfile,
    nsIDirectoryServiceProvider** result) {
    if (!result) return NS_ERROR_INVALID_ARG;
    *result = nullptr;
    RefPtr<DirectoryProvider> provider = new DirectoryProvider();
    nsresult rv = provider->Initialize(gre, binaries, profile, localProfile);
    if (NS_FAILED(rv)) return rv;
    nsCOMPtr<nsIDirectoryServiceProvider> iface = provider.get();
    iface.forget(result);
    return NS_OK;
}
