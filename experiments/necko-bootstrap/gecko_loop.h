#ifndef VETROFF_NECKO_GECKO_LOOP_H
#define VETROFF_NECKO_GECKO_LOOP_H

#include "stop_loop.h"

#include "MainThreadUtils.h"
#include "nsThreadUtils.h"

namespace vetroff::necko {
// The host owns the prepared Gecko runtime and must retire the loop
// before XPCOM shutdown. This is not an Android UI/Looper replacement.
inline bool PumpGecko(void*) {
    return NS_IsMainThread() && NS_ProcessNextEvent(nullptr, true);
}
inline bool WakeGecko(void*) {
    // No captured state; the queued event remains safe if Run has returned.
    return NS_SUCCEEDED(NS_DispatchToMainThread(
        NS_NewRunnableFunction("VetroffNeckoWake", [] {}),
        NS_DISPATCH_NORMAL | NS_DISPATCH_FALLIBLE));
}
inline LoopResult RunGeckoLoop(StopLoop& loop) {
    if (!NS_IsMainThread()) return LoopResult::invalid_owner;
    return loop.Run(PumpGecko, nullptr);
}
inline StopResult RequestGeckoStop(StopLoop& loop) {
    return loop.RequestStop(WakeGecko, nullptr);
}
}
#endif
