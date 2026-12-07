#ifndef VETROFF_NECKO_STOP_HANDOFF_H
#define VETROFF_NECKO_STOP_HANDOFF_H

#include "../../stop_loop.h"
#include <optional>

namespace vetroff::necko {
// The owner constructs the loop on its actual worker thread. Requests
// before publication are remembered, and no caller sees a destroyed loop.
class StopHandoff {
public:
    StopLoop* Begin() {
        std::lock_guard<std::mutex> guard(mutex_);
        if (closed_ || loop_) return nullptr;
        loop_.emplace(std::this_thread::get_id());
        if (early_) loop_->RequestStop(nullptr, nullptr);
        return &*loop_;
    }
    bool Stop(StopLoop::Step wake, void* context) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (closed_) return true;
        if (!loop_) {
            early_ = true;
            return true;
        }
        return loop_->RequestStop(wake, context) != StopResult::wake_failed;
    }
    // Called only by the owner after the synchronous entry has returned.
    void Finish() {
        std::lock_guard<std::mutex> guard(mutex_);
        closed_ = true;
        loop_.reset();
    }
private:
    std::mutex mutex_;
    std::optional<StopLoop> loop_;
    bool early_ = false;
    bool closed_ = false;
};
}
#endif
