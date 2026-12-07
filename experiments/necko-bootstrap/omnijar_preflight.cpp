#include "omnijar_preflight.h"

#include "mozilla/Omnijar.h"
#include "nsCOMPtr.h"
#include "nsIFile.h"

namespace {
nsresult CloneArchive(nsIFile* input, nsIFile** result) {
    if (!input || !result) return NS_ERROR_INVALID_ARG;
    *result = nullptr;
    nsCOMPtr<nsIFile> file;
    nsresult rv = input->Clone(getter_AddRefs(file));
    if (NS_FAILED(rv)) return rv;
    if (!file) return NS_ERROR_FAILURE;
    bool regular = false;
    rv = file->IsFile(&regular);
    if (NS_FAILED(rv)) return rv;
    if (!regular) return NS_ERROR_INVALID_ARG;
    file.forget(result);
    return NS_OK;
}
}

VetroffOmnijarResult VetroffInitializeOmnijar(nsIFile* gre, nsIFile* app) {
    using mozilla::Omnijar;
    if (Omnijar::IsInitialized()) return {NS_ERROR_ALREADY_INITIALIZED, false};
    nsCOMPtr<nsIFile> greFile, appFile;
    nsresult rv = CloneArchive(gre, getter_AddRefs(greFile));
    if (NS_FAILED(rv)) return {rv, false};
    rv = CloneArchive(app, getter_AddRefs(appFile));
    if (NS_FAILED(rv)) return {rv, false};
    bool unified = false;
    rv = greFile->Equals(appFile, &unified);
    if (NS_FAILED(rv)) return {rv, false};

    // Explicit file inputs avoid directory-service autodetection before XPCOM.
    // Gecko marks Omnijar initialized even when opening an archive fails.
    rv = Omnijar::FallibleInit(greFile, appFile);
    if (NS_FAILED(rv)) return {rv, true};

    if (!Omnijar::HasOmnijar(Omnijar::GRE) ||
        (!unified && !Omnijar::HasOmnijar(Omnijar::APP)) ||
        (unified && Omnijar::HasOmnijar(Omnijar::APP))) {
        return {NS_ERROR_FAILURE, true};
    }
    return {NS_OK, true};
}
