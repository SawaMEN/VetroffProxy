#include "stop_loop.h"

#include <cassert>
#include <condition_variable>
#include <string>

using namespace vetroff::necko;

struct Queue {
    std::mutex mutex;
    std::condition_variable cv;
    bool entered = false;
    bool event = false;
    unsigned wake_count = 0;
};

bool Pump(void* raw) {
    auto& q = *static_cast<Queue*>(raw);
    std::unique_lock<std::mutex> lock(q.mutex);
    q.entered = true;
    q.cv.notify_all();
    q.cv.wait(lock, [&] { return q.event; });
    q.event = false;
    return true;
}
bool Wake(void* raw) {
    auto& q = *static_cast<Queue*>(raw);
    std::lock_guard<std::mutex> lock(q.mutex);
    ++q.wake_count;
    q.event = true;
    q.cv.notify_all();
    return true;
}
bool Fail(void*) { return false; }
bool Unexpected(void*) { assert(false); return false; }

int main() {
    const auto owner = std::this_thread::get_id();
    StopLoop early(owner);
    assert(early.RequestStop(Unexpected, nullptr) == StopResult::accepted);
    assert(early.RequestStop(Unexpected, nullptr) == StopResult::already_requested);
    assert(early.Run(Unexpected, nullptr) == LoopResult::stopped);
    assert(early.Run(Unexpected, nullptr) == LoopResult::already_run);
    assert(early.RequestStop(Unexpected, nullptr) == StopResult::closed);

    StopLoop abandoned(owner);
    abandoned.Close();
    assert(abandoned.RequestStop(Unexpected, nullptr) == StopResult::closed);
    assert(abandoned.Run(Unexpected, nullptr) == LoopResult::already_run);

    StopLoop failed(owner);
    assert(failed.Run(Fail, nullptr) == LoopResult::pump_failed);
    assert(failed.RequestStop(Unexpected, nullptr) == StopResult::closed);

    for (unsigned i = 0; i < 50; ++i) {
        Queue q;
        StopLoop loop(owner);
        std::thread worker([&] {
            assert(loop.Run(Unexpected, nullptr) == LoopResult::invalid_owner);
            {
                std::unique_lock<std::mutex> lock(q.mutex);
                q.cv.wait(lock, [&] { return q.entered; });
            }
            assert(loop.RequestStop(Fail, nullptr) == StopResult::wake_failed);
            assert(loop.RequestStop(Wake, &q) == StopResult::accepted);
            // Owner may have exited already.
            const auto again = loop.RequestStop(Unexpected, nullptr);
            assert(again == StopResult::already_requested || again == StopResult::closed);
        });
        assert(loop.Run(Pump, &q) == LoopResult::stopped);
        worker.join();
        assert(q.wake_count == 1);
        assert(loop.RequestStop(Unexpected, nullptr) == StopResult::closed);
    }
}
