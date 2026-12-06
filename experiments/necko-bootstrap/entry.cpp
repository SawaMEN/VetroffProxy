#include "entry.h"

#include <atomic>

namespace {
std::atomic<bool> claimed{false};
}

extern "C" int32_t vetroff_necko_run_v1(const vetroff_necko_backend_v1* backend) {
    if (!backend || backend->version != 1 || backend->size != sizeof(*backend) ||
        !backend->context || !backend->initialize || !backend->activate ||
        !backend->run_loop || !backend->deactivate || !backend->shutdown) {
        return VETROFF_NECKO_INVALID;
    }
    const auto ops = *backend;
    bool expected = false;
    if (!claimed.compare_exchange_strong(expected, true)) {
        return VETROFF_NECKO_ALREADY_CLAIMED;
    }
    if (ops.initialize(ops.context) != 0) {
        // Partial initialization cannot be safely rolled back here.
        return VETROFF_NECKO_INIT_FAILED;
    }

    int32_t result = VETROFF_NECKO_OK;
    if (ops.activate(ops.context) != 0) {
        result = VETROFF_NECKO_ACTIVATE_FAILED;
    } else if (ops.run_loop(ops.context) != 0) {
        result = VETROFF_NECKO_LOOP_FAILED;
    }

    // Cleanup must be valid after either full or partial activation.
    if (ops.deactivate(ops.context) != 0) {
        return VETROFF_NECKO_DEACTIVATE_FAILED;
    }
    if (ops.shutdown(ops.context) != 0) {
        return VETROFF_NECKO_SHUTDOWN_FAILED;
    }
    return result;
}
