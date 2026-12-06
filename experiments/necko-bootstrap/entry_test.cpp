#include "entry.h"

#include <atomic>
#include <cassert>
#include <initializer_list>
#include <string>
#include <thread>

extern "C" int32_t vetroff_necko_c_invalid(void);

struct Fixture {
    std::string calls;
    char fail = 0;
    bool reentrant = false;
    bool concurrent = false;
    std::thread::id owner = std::this_thread::get_id();
    const vetroff_necko_backend_v1* backend = nullptr;
};

int32_t step(void* raw, char code) {
    auto& fixture = *static_cast<Fixture*>(raw);
    assert(std::this_thread::get_id() == fixture.owner);
    fixture.calls += code;
    return fixture.fail == code ? -1 : 0;
}

int32_t init(void* raw) {
    auto& fixture = *static_cast<Fixture*>(raw);
    if (fixture.reentrant) {
        assert(vetroff_necko_run_v1(fixture.backend) == VETROFF_NECKO_ALREADY_CLAIMED);
    }
    if (fixture.concurrent) {
        // No callback should run on the competing thread.
        std::thread contender([&fixture] {
            assert(vetroff_necko_run_v1(fixture.backend) == VETROFF_NECKO_ALREADY_CLAIMED);
        });
        contender.join();
    }
    return step(raw, 'I');
}

int32_t activate(void* raw) { return step(raw, 'A'); }
int32_t loop(void* raw) { return step(raw, 'L'); }
int32_t deactivate(void* raw) { return step(raw, 'D'); }
int32_t shutdown(void* raw) { return step(raw, 'S'); }

// Both callers compete for the initial claim with independent contexts.
// The existing nested contender in init additionally guarantees an attempt
// while the winning backend is active, regardless of thread scheduling.
void testConcurrentClaim() {
    std::atomic<int> ready{0};
    std::atomic<bool> start{false};
    int32_t results[2] = {-1, -1};
    auto attempt = [&](int index) {
        Fixture f;
        vetroff_necko_backend_v1 backend{
            1, sizeof(vetroff_necko_backend_v1), &f,
            init, activate, loop, deactivate, shutdown
        };
        f.backend = &backend;
        f.reentrant = true;
        f.concurrent = true;
        ready.fetch_add(1);
        while (!start.load()) {
            std::this_thread::yield();
        }
        const int32_t result = vetroff_necko_run_v1(&backend);
        assert(result == VETROFF_NECKO_OK ||
               result == VETROFF_NECKO_ALREADY_CLAIMED);
        const std::string expected = result == VETROFF_NECKO_OK ? "IALDS" : "";
        assert(f.calls == expected);
        assert(vetroff_necko_run_v1(&backend) == VETROFF_NECKO_ALREADY_CLAIMED);
        assert(f.calls == expected);
        results[index] = result;
    };
    std::thread first(attempt, 0);
    std::thread second(attempt, 1);
    while (ready.load() != 2) {
        std::this_thread::yield();
    }
    start.store(true);
    first.join();
    second.join();
    assert((results[0] == VETROFF_NECKO_OK &&
            results[1] == VETROFF_NECKO_ALREADY_CLAIMED) ||
           (results[1] == VETROFF_NECKO_OK &&
            results[0] == VETROFF_NECKO_ALREADY_CLAIMED));
}

int main(int argc, char** argv) {
    assert(argc == 2);
    const std::string scenario = argv[1];
    if (scenario == "concurrent") {
        testConcurrentClaim();
        return 0;
    }
    Fixture f;
    vetroff_necko_backend_v1 backend{
        1, sizeof(vetroff_necko_backend_v1), &f,
        init, activate, loop, deactivate, shutdown
    };
    f.backend = &backend;
    int32_t expected = VETROFF_NECKO_OK;
    std::string calls = "IALDS";
    if (scenario == "invalid") {
        assert(vetroff_necko_c_invalid() == VETROFF_NECKO_INVALID);
        auto invalid = backend;
        invalid.version = 2;
        assert(vetroff_necko_run_v1(&invalid) == VETROFF_NECKO_INVALID);
        invalid = backend;
        invalid.size = 0;
        assert(vetroff_necko_run_v1(&invalid) == VETROFF_NECKO_INVALID);
        invalid = backend;
        invalid.size = sizeof(backend) + 1;
        assert(vetroff_necko_run_v1(&invalid) == VETROFF_NECKO_INVALID);
        invalid = backend;
        invalid.context = nullptr;
        assert(vetroff_necko_run_v1(&invalid) == VETROFF_NECKO_INVALID);
        for (auto member : {&vetroff_necko_backend_v1::initialize,
                            &vetroff_necko_backend_v1::activate,
                            &vetroff_necko_backend_v1::run_loop,
                            &vetroff_necko_backend_v1::deactivate,
                            &vetroff_necko_backend_v1::shutdown}) {
            invalid = backend;
            invalid.*member = nullptr;
            assert(vetroff_necko_run_v1(&invalid) == VETROFF_NECKO_INVALID);
        }
        assert(f.calls.empty());
    } else if (scenario == "init-fail") {
        f.fail = 'I'; expected = VETROFF_NECKO_INIT_FAILED; calls = "I";
    } else if (scenario == "activate-fail") {
        f.fail = 'A'; expected = VETROFF_NECKO_ACTIVATE_FAILED; calls = "IADS";
    } else if (scenario == "loop-fail") {
        f.fail = 'L'; expected = VETROFF_NECKO_LOOP_FAILED;
    } else if (scenario == "deactivate-fail") {
        f.fail = 'D'; expected = VETROFF_NECKO_DEACTIVATE_FAILED; calls = "IALD";
    } else if (scenario == "shutdown-fail") {
        f.fail = 'S'; expected = VETROFF_NECKO_SHUTDOWN_FAILED;
    } else if (scenario == "reentrant") {
        f.reentrant = true;
    } else {
        assert(scenario == "success");
    }
    assert(vetroff_necko_run_v1(&backend) == expected);
    assert(f.calls == calls);
    assert(vetroff_necko_run_v1(&backend) == VETROFF_NECKO_ALREADY_CLAIMED);
    assert(f.calls == calls);
}
