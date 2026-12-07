#ifndef VETROFF_NECKO_STOP_LOOP_H
#define VETROFF_NECKO_STOP_LOOP_H

#include <mutex>
#include <thread>

namespace vetroff::necko {
enum class StopResult { accepted, already_requested, closed, wake_failed };
enum class LoopResult { stopped, invalid_owner, already_run, pump_failed };

// One-shot owner-thread event pump. Wake must enqueue asynchronously,
// must not invoke this object, and must not wait for the owner thread.
// Pump processes one event and may block. Neither callback may throw.
// The host keeps this object and callback contexts alive until every
// request caller has returned, and shuts down the runtime after Run.
class StopLoop {
public:
    using Step = bool (*)(void*);
    explicit StopLoop(std::thread::id owner) : owner_(owner) {}

    StopResult RequestStop(Step wake, void* context) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ == State::closed) return StopResult::closed;
        if (stop_) return StopResult::already_requested;
        if (state_ == State::running && (!wake || !wake(context))) {
            return StopResult::wake_failed;
        }
        stop_ = true;
        return StopResult::accepted;
    }

    LoopResult Run(Step pump, void* context) {
        if (std::this_thread::get_id() != owner_) return LoopResult::invalid_owner;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (state_ != State::idle) return LoopResult::already_run;
            state_ = State::running;
        }
        for (;;) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (stop_ || !pump) {
                    state_ = State::closed;
                    return stop_ ? LoopResult::stopped : LoopResult::pump_failed;
                }
            }
            if (!pump(context)) {
                std::lock_guard<std::mutex> lock(mutex_);
                state_ = State::closed;
                return stop_ ? LoopResult::stopped : LoopResult::pump_failed;
            }
        }
    }

    // Call on the owner thread when activation fails before Run; prevents
    // further stop requests from dispatching into a retiring runtime.
    void Close() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ == State::idle) state_ = State::closed;
    }

private:
    enum class State { idle, running, closed };
    const std::thread::id owner_;
    std::mutex mutex_;
    State state_ = State::idle;
    bool stop_ = false;
};
}
#endif
