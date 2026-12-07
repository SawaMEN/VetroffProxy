#include "stop_handoff.h"
#include <cassert>
#include <condition_variable>

using namespace vetroff::necko;

struct Queue {
    std::mutex mutex;
    std::condition_variable cv;
    bool entered = false;
    bool wake = false;
};

bool Pump(void* raw) {
    auto& q = *static_cast<Queue*>(raw);
    std::unique_lock<std::mutex> lock(q.mutex);
    q.entered = true;
    q.cv.notify_all();
    q.cv.wait(lock, [&] { return q.wake; });
    return true;
}
bool Wake(void* raw) {
    auto& q = *static_cast<Queue*>(raw);
    std::lock_guard<std::mutex> lock(q.mutex);
    q.wake = true;
    q.cv.notify_all();
    return true;
}
bool Fail(void*) { return false; }
bool Unexpected(void*) { assert(false); return false; }

int main() {
    StopHandoff early;
    assert(early.Stop(Unexpected, nullptr));
    auto* loop = early.Begin();
    assert(loop);
    assert(!early.Begin());
    assert(loop->Run(Unexpected, nullptr) == LoopResult::stopped);
    early.Finish();
    assert(!early.Begin());
    assert(early.Stop(Unexpected, nullptr));

    for (unsigned i = 0; i < 50; ++i) {
        Queue q;
        StopHandoff handoff;
        std::thread owner([&] {
            auto* active = handoff.Begin();
            assert(active);
            assert(active->Run(Pump, &q) == LoopResult::stopped);
            handoff.Finish();
        });
        {
            std::unique_lock<std::mutex> lock(q.mutex);
            q.cv.wait(lock, [&] { return q.entered; });
        }
        assert(!handoff.Stop(Fail, nullptr));
        assert(handoff.Stop(Wake, &q));
        owner.join();
        assert(handoff.Stop(Unexpected, nullptr));
    }
}
