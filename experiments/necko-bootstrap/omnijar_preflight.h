#ifndef VETROFF_NECKO_OMNIJAR_PREFLIGHT_H
#define VETROFF_NECKO_OMNIJAR_PREFLIGHT_H

#include "nsError.h"

class nsIFile;

// Private pre-XPCOM experiment. Both files must be explicit, existing
// archives; the same file may be used for a unified GRE/APP archive.
// Only call on the prepared Gecko owner thread in an isolated process.
// Any call to FallibleInit consumes the attempt, even on failure.
// The host must retire the process after a failed initialization;
// this helper must never reset or clean up another runtime's Omnijar.
struct VetroffOmnijarResult {
    nsresult status;
    bool initializationAttempted;
};

VetroffOmnijarResult VetroffInitializeOmnijar(nsIFile* gre, nsIFile* app);

#endif
