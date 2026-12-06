#ifndef VETROFF_NECKO_ENTRY_H
#define VETROFF_NECKO_ENTRY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Experimental private ABI. Backend owns the real Gecko/XPCOM context.
 * All callbacks run synchronously on the calling Gecko owner thread.
 * Callback results: zero means success; nonzero means failure.
 * No callback may throw across this C boundary. */
enum vetroff_necko_result_v1 {
    VETROFF_NECKO_OK = 0,
    VETROFF_NECKO_INVALID = 1,
    VETROFF_NECKO_ALREADY_CLAIMED = 2,
    VETROFF_NECKO_INIT_FAILED = 3,
    VETROFF_NECKO_ACTIVATE_FAILED = 4,
    VETROFF_NECKO_LOOP_FAILED = 5,
    VETROFF_NECKO_DEACTIVATE_FAILED = 6,
    VETROFF_NECKO_SHUTDOWN_FAILED = 7
};

typedef int32_t (*vetroff_necko_step_v1)(void* context);

struct vetroff_necko_backend_v1 {
    uint32_t version; /* must be 1 */
    uint32_t size;    /* sizeof this structure */
    void* context;
    vetroff_necko_step_v1 initialize;
    vetroff_necko_step_v1 activate;
    vetroff_necko_step_v1 run_loop;
    vetroff_necko_step_v1 deactivate;
    vetroff_necko_step_v1 shutdown;
};

/* One attempt per process, including partial initialization failure.
 * The caller must already own the correct JNI/Gecko thread and validated
 * profile/resource paths. initialize establishes the real runtime.
 * activate starts the module; deactivate must tolerate partial activation.
 * run_loop owns event processing until an externally requested terminal
 * stop or failure; this interface does not implement stop dispatch.
 * On failed initialize or deactivate, do not attempt unsafe teardown.
 * All failures after claiming require the host to retire this process;
 * never unload libxul or attempt to start a second runtime.
 * No callback table or context is retained after this call returns. */
int32_t vetroff_necko_run_v1(const struct vetroff_necko_backend_v1* backend);

#ifdef __cplusplus
}
#endif

#endif
