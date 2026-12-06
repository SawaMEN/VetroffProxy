#ifndef VETROFF_NECKO_DIRECTORY_PROVIDER_H
#define VETROFF_NECKO_DIRECTORY_PROVIDER_H

#include "nsError.h"

class nsIFile;
class nsIDirectoryServiceProvider;

// Experimental extracted-resource provider, not the Android APK provider.
// Caller supplies existing directories and owns process/profile locking.
// Returns an owning provider reference, with cloned directory inputs.
nsresult VetroffCreateDirectoryProvider(nsIFile* gre, nsIFile* binaries,
    nsIFile* profile, nsIFile* localProfile,
    nsIDirectoryServiceProvider** result);

#endif
