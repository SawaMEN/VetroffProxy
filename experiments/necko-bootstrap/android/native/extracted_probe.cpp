// Diagnostic entry reached only from the experimental XRE shell hook.
#include "extracted_backend.h"
#include "../../jni_preflight.h"

#include "MainThreadUtils.h"
#include "mozilla/Preferences.h"
#include "mozilla/jni/Utils.h"
#include "nsCOMPtr.h"
#include "nsIIOService.h"
#include "nsContentUtils.h"
#include "nsIPrincipal.h"
#include "nsIChannel.h"
#include "nsIContentPolicy.h"
#include "nsIHttpChannel.h"
#include "nsIInputStream.h"
#include "nsILoadInfo.h"
#include "nsIStreamListener.h"
#include "nsITimer.h"
#include "nsNetUtil.h"
#include "nsIURI.h"
#include "nsServiceManagerUtils.h"
#include "nsString.h"
#include "nsThreadUtils.h"

#include <cstdio>

namespace {
struct ProbeState {
    FILE* output = nullptr;
    bool eventRan = false;
    bool stopAccepted = false;
    bool deactivated = false;
    unsigned port = 0;
    unsigned requestCount = 1, completed = 0;
    bool networkStarted = false, networkDone = false, networkOk = false, timedOut = false;
    nsCOMPtr<nsIChannel> channel;
    nsCOMPtr<nsITimer> timer;
};
ProbeState state;

void Mark(const char* marker) {
    fprintf(state.output, "%s\n", marker);
    fflush(state.output);
}

void Trace(void*, const char* stage) {
    fprintf(state.output, "STAGE: %s\n", stage);
    fflush(state.output);
}

// XRE's Android loader already established its actual JNI environment.
// Do not attach a new thread, call SetGeckoThreadEnv again, or init XPCOM here.
jint PreparePlatform(void*, JavaVM* vm, JNIEnv* env) {
    if (!mozilla::jni::IsAvailable() || vm != mozilla::jni::sJavaVM ||
        env != mozilla::jni::sGeckoThreadEnv ||
        vetroff::necko::CheckJni(vm, env, std::this_thread::get_id()) !=
            vetroff::necko::JniPreflight::ready) return -1;
    Mark("VETROFF_EXTRACTED_PLATFORM=PASS");
    return 0;
}


void StopProbe() {
    state.stopAccepted = vetroff::necko::StopProcessBridge();
    if (state.stopAccepted) Mark("VETROFF_EXTRACTED_STOP=PASS");
}

bool BeginLoopback();

class LoopbackListener final : public nsIStreamListener {
public:
    NS_DECL_ISUPPORTS
    NS_DECL_NSIREQUESTOBSERVER
    NS_DECL_NSISTREAMLISTENER
private:
    ~LoopbackListener() = default;
    nsCString body_;
    bool started_ = false;
};
NS_IMPL_ISUPPORTS(LoopbackListener, nsIStreamListener, nsIRequestObserver)

NS_IMETHODIMP LoopbackListener::OnStartRequest(nsIRequest* request) {
    nsCOMPtr<nsIHttpChannel> http = do_QueryInterface(request);
    uint32_t status = 0;
    const uint32_t expected = state.requestCount == 3 && state.completed == 1 ? 404 : 200;
    started_ = http && NS_SUCCEEDED(http->GetResponseStatus(&status)) && status == expected;
    if (started_) Mark(expected == 200 ? "VETROFF_LOOPBACK_HTTP_200=PASS" :
                                              "VETROFF_LOOPBACK_HTTP_404=PASS");
    return started_ ? NS_OK : NS_ERROR_FAILURE;
}

NS_IMETHODIMP LoopbackListener::OnDataAvailable(nsIRequest*, nsIInputStream* stream,
                                               uint64_t offset, uint32_t count) {
    constexpr uint32_t kMaxBody = 1024;
    if (offset != body_.Length() || count > kMaxBody - body_.Length()) {
        return NS_ERROR_FAILURE;
    }
    char buffer[kMaxBody];
    while (count != 0) {
        uint32_t read = 0;
        nsresult rv = stream->Read(buffer, count, &read);
        if (NS_FAILED(rv) || read == 0 || read > count) return NS_ERROR_FAILURE;
        body_.Append(buffer, read);
        count -= read;
    }
    return NS_OK;
}

NS_IMETHODIMP LoopbackListener::OnStopRequest(nsIRequest*, nsresult status) {
    state.networkDone = true;
    if (state.timer) {
        state.timer->Cancel();
        state.timer = nullptr;
    }
    state.channel = nullptr;
    nsAutoCString expected("vetroff-necko-loopback-v1");
    if (state.requestCount == 3) {
        expected.AppendLiteral("/");
        expected.AppendInt(state.completed);
    }
    const bool success = started_ && NS_SUCCEEDED(status) && !state.timedOut && body_.Equals(expected);
    fprintf(state.output, "VETROFF_LOOPBACK_STATUS=0x%08x; bytes=%u\n",
            static_cast<unsigned>(status), static_cast<unsigned>(body_.Length()));
    fflush(state.output);
    if (!success) {
        Mark("VETROFF_LOOPBACK_RESULT=FAIL");
        StopProbe();
        return NS_OK;
    }
    Mark("VETROFF_LOOPBACK_BODY=PASS");
    ++state.completed;
    if (state.requestCount == 3) {
        fprintf(state.output, "VETROFF_LOOPBACK_BATCH_STEP=%u\n", state.completed);
        fflush(state.output);
    }
    if (state.completed == state.requestCount) {
        state.networkOk = true;
        if (state.requestCount == 3) Mark("VETROFF_LOOPBACK_BATCH=PASS");
        StopProbe();
    } else {
        // Leave the terminal callback before opening another channel.
        // The same initialized XPCOM and event loop own every request.
        nsresult next = NS_DispatchToMainThread(NS_NewRunnableFunction(
            "VetroffLoopbackNext", [] {
                if (!BeginLoopback()) {
                    Mark("VETROFF_LOOPBACK_SETUP=FAIL");
                    StopProbe();
                }
            }), NS_DISPATCH_NORMAL | NS_DISPATCH_FALLIBLE);
        if (NS_FAILED(next)) {
            Mark("VETROFF_LOOPBACK_DISPATCH=FAIL");
            StopProbe();
        }
    }
    return NS_OK;
}

bool BeginLoopback() {
    // All endpoints are fixed to local loopback. No redirects, credentials,
    // cache reuse, custom TLS behavior or remote host input.
    if (state.channel || state.timer || state.completed >= state.requestCount) return false;
    state.timedOut = false;
    Trace(&state, "LOOPBACK_CHANNEL_BEGIN");
    mozilla::Preferences::SetInt("network.proxy.type", 0);
    nsresult rv = NS_OK;
    nsCOMPtr<nsIIOService> io = do_GetService("@mozilla.org/network/io-service;1", &rv);
    if (NS_FAILED(rv) || !io) return false;
    rv = io->SetOffline(false);
    if (NS_FAILED(rv)) return false;
    nsAutoCString spec("http://127.0.0.1:");
    spec.AppendInt(state.port);
    spec.AppendLiteral("/vetroff-necko-probe");
    if (state.requestCount == 3) {
        spec.AppendLiteral("/");
        spec.AppendInt(state.completed);
    }
    nsCOMPtr<nsIURI> uri;
    rv = io->NewURI(spec, nullptr, nullptr, getter_AddRefs(uri));
    if (NS_FAILED(rv) || !uri) return false;
    nsCOMPtr<nsIChannel> channel;
    rv = NS_NewChannel(getter_AddRefs(channel), uri, nsContentUtils::GetSystemPrincipal(),
        nsILoadInfo::SEC_ALLOW_CROSS_ORIGIN_SEC_CONTEXT_IS_NULL, nsIContentPolicy::TYPE_OTHER,
        nullptr, nullptr, nullptr, nullptr,
        nsIRequest::LOAD_ANONYMOUS | nsIRequest::LOAD_BYPASS_CACHE | nsIRequest::INHIBIT_CACHING);
    if (NS_FAILED(rv) || !channel) return false;
    nsCOMPtr<nsIHttpChannel> http = do_QueryInterface(channel);
    if (!http || NS_FAILED(http->SetRedirectionLimit(0))) return false;
    rv = NS_NewTimerWithFuncCallback(getter_AddRefs(state.timer),
        [](nsITimer*, void*) {
            state.timedOut = true;
            Mark("VETROFF_LOOPBACK_TIMEOUT=FAIL");
            if (state.channel) {
                nsresult cancel = state.channel->Cancel(NS_ERROR_NET_TIMEOUT);
                if (NS_FAILED(cancel)) Mark("VETROFF_LOOPBACK_CANCEL=FAIL");
            }
        }, nullptr, 10000, nsITimer::TYPE_ONE_SHOT, nsDependentCString("VetroffLoopbackTimeout"));
    if (NS_FAILED(rv)) return false;
    state.channel = channel;
    nsCOMPtr<nsIStreamListener> listener = new LoopbackListener();
    rv = channel->AsyncOpen(listener);
    if (NS_FAILED(rv)) {
        state.timer->Cancel();
        state.timer = nullptr;
        state.channel = nullptr;
        fprintf(state.output, "VETROFF_LOOPBACK_OPEN_FAILED=0x%08x\n", static_cast<unsigned>(rv));
        fflush(state.output);
        return false;
    }
    state.networkStarted = true;
    state.networkDone = false;
    Mark("VETROFF_LOOPBACK_OPEN=PASS");
    return true;
}


// Separate fixed four-channel regression. No remote targets or relay API.
struct FailureSlot {
    nsCOMPtr<nsIChannel> channel;
    nsCOMPtr<nsITimer> timer;
    bool opened = false, done = false, cancelSent = false, cancelOk = false;
};
FailureSlot failureSlots[4];
bool failureSetup = true;
bool failureAllOk = true;
unsigned failurePending = 0;

void FinishFailureBatch() {
    if (failurePending != 0) return;
    state.networkDone = true;
    state.networkOk = failureSetup && failureAllOk;
    for (const auto& slot : failureSlots) state.networkOk &= slot.opened && slot.done;
    if (state.networkOk) Mark("VETROFF_FAILURE_BATCH=PASS");
    StopProbe();
}

void CancelFailureSlot(unsigned index, nsresult reason) {
    auto& slot = failureSlots[index];
    if (!slot.channel || slot.done || slot.cancelSent) return;
    slot.cancelSent = true;
    nsCOMPtr<nsIChannel> channel = slot.channel;
    slot.cancelOk = NS_SUCCEEDED(channel->Cancel(reason));
    if (!slot.cancelOk) {
        failureAllOk = false;
        Mark("VETROFF_FAILURE_CANCEL=FAIL");
    }
}

class FailureListener final : public nsIStreamListener {
public:
    explicit FailureListener(unsigned index) : index_(index) {}
    NS_DECL_ISUPPORTS
    NS_DECL_NSIREQUESTOBSERVER
    NS_DECL_NSISTREAMLISTENER
private:
    ~FailureListener() = default;
    unsigned index_;
    nsCString body_;
    bool started_ = false;
};
NS_IMPL_ISUPPORTS(FailureListener, nsIStreamListener, nsIRequestObserver)

NS_IMETHODIMP FailureListener::OnStartRequest(nsIRequest* request) {
    nsCOMPtr<nsIHttpChannel> http = do_QueryInterface(request);
    uint32_t status = 0;
    started_ = http && NS_SUCCEEDED(http->GetResponseStatus(&status)) && status == 200;
    // Keep the original error code on an unsuccessful start.
    return NS_OK;
}

NS_IMETHODIMP FailureListener::OnDataAvailable(nsIRequest*, nsIInputStream* stream,
                                               uint64_t offset, uint32_t count) {
    if (offset != body_.Length() || count > 128u - body_.Length()) return NS_ERROR_FAILURE;
    char data[128];
    while (count) {
        uint32_t read = 0;
        nsresult rv = stream->Read(data, count, &read);
        if (NS_FAILED(rv) || !read || read > count) return NS_ERROR_FAILURE;
        body_.Append(data, read);
        count -= read;
    }
    if (index_ == 2) CancelFailureSlot(index_, NS_BINDING_ABORTED);
    return NS_OK;
}

NS_IMETHODIMP FailureListener::OnStopRequest(nsIRequest*, nsresult status) {
    auto& slot = failureSlots[index_];
    if (slot.done || !slot.opened || !failurePending) {
        failureAllOk = false;
        return NS_OK;
    }
    slot.done = true;
    if (slot.timer) {
        slot.timer->Cancel();
        slot.timer = nullptr;
    }
    slot.channel = nullptr;
    bool ok = false;
    switch (index_) {
        case 0:
            ok = started_ && NS_SUCCEEDED(status) && !slot.cancelSent &&
                 body_.EqualsLiteral("loopback-ok");
            break;
        case 1:
            ok = started_ && NS_FAILED(status) && !slot.cancelSent &&
                 body_.Length() < 128;
            break;
        case 2:
            ok = started_ && slot.cancelSent && slot.cancelOk &&
                 status == NS_BINDING_ABORTED && body_.EqualsLiteral("part");
            break;
        case 3:
            ok = started_ && slot.cancelSent && slot.cancelOk &&
                 status == NS_ERROR_NET_TIMEOUT && body_.EqualsLiteral("part");
            break;
    }
    fprintf(state.output, "VETROFF_FAILURE_SLOT=%u; status=0x%08x; bytes=%u; %s\n",
            index_, static_cast<unsigned>(status), static_cast<unsigned>(body_.Length()),
            ok ? "PASS" : "FAIL");
    fflush(state.output);
    if (ok) {
        const char* markers[] = {"VETROFF_PARALLEL_SUCCESS=PASS", "VETROFF_TRUNCATED=PASS",
            "VETROFF_CANCELLED=PASS", "VETROFF_DEADLINE=PASS"};
        Mark(markers[index_]);
    }
    failureAllOk &= ok;
    --failurePending;
    FinishFailureBatch();
    return NS_OK;
}

bool OpenFailureSlot(unsigned index, nsIIOService* io) {
    auto& slot = failureSlots[index];
    nsAutoCString spec("http://127.0.0.1:");
    spec.AppendInt(state.port);
    spec.AppendLiteral("/vetroff-necko-failure/");
    spec.AppendInt(index);
    nsCOMPtr<nsIURI> uri;
    nsresult rv = io->NewURI(spec, nullptr, nullptr, getter_AddRefs(uri));
    if (NS_FAILED(rv) || !uri) return false;
    nsCOMPtr<nsIChannel> channel;
    rv = NS_NewChannel(getter_AddRefs(channel), uri, nsContentUtils::GetSystemPrincipal(),
        nsILoadInfo::SEC_ALLOW_CROSS_ORIGIN_SEC_CONTEXT_IS_NULL, nsIContentPolicy::TYPE_OTHER,
        nullptr, nullptr, nullptr, nullptr,
        nsIRequest::LOAD_ANONYMOUS | nsIRequest::LOAD_BYPASS_CACHE | nsIRequest::INHIBIT_CACHING);
    if (NS_FAILED(rv) || !channel) return false;
    nsCOMPtr<nsIHttpChannel> http = do_QueryInterface(channel);
    if (!http || NS_FAILED(http->SetRedirectionLimit(0))) return false;
    rv = NS_NewTimerWithCallback(getter_AddRefs(slot.timer),
        [index](nsITimer*) {
            CancelFailureSlot(index, NS_ERROR_NET_TIMEOUT);
        }, index == 3 ? 4000 : 10000, nsITimer::TYPE_ONE_SHOT,
        nsDependentCString("VetroffFailureDeadline"));
    if (NS_FAILED(rv)) return false;
    slot.channel = channel;
    nsCOMPtr<nsIStreamListener> listener = new FailureListener(index);
    rv = channel->AsyncOpen(listener);
    if (NS_FAILED(rv)) {
        slot.timer->Cancel();
        slot.timer = nullptr;
        slot.channel = nullptr;
        return false;
    }
    slot.opened = true;
    ++failurePending;
    return true;
}

void BeginFailureBatch() {
    mozilla::Preferences::SetInt("network.proxy.type", 0);
    nsresult rv = NS_OK;
    nsCOMPtr<nsIIOService> io = do_GetService("@mozilla.org/network/io-service;1", &rv);
    failureSetup = NS_SUCCEEDED(rv) && io && NS_SUCCEEDED(io->SetOffline(false));
    if (failureSetup) {
        for (unsigned index = 0; index < 4; ++index) {
            if (!OpenFailureSlot(index, io)) {
                failureSetup = false;
                break;
            }
        }
    }
    state.networkStarted = failurePending != 0;
    if (failureSetup) Mark("VETROFF_PARALLEL_OPEN_4=PASS");
    else {
        Mark("VETROFF_FAILURE_SETUP=FAIL");
        for (unsigned index = 0; index < 4; ++index) CancelFailureSlot(index, NS_BINDING_ABORTED);
        FinishFailureBatch();
    }
}

int32_t Activate(void*) {
    if (!NS_IsMainThread()) return -1;
    mozilla::Preferences::SetInt("toolkit.shutdown.fastShutdownStage", 0);
    Mark("VETROFF_EXTRACTED_XPCOM=PASS");
    {
        nsresult rv = NS_OK;
        nsCOMPtr<nsIIOService> io = do_GetService("@mozilla.org/network/io-service;1", &rv);
        if (NS_FAILED(rv) || !io) return -1;
        nsCOMPtr<nsIURI> uri;
        rv = io->NewURI(nsDependentCString("https://example.invalid/vetroff-extracted"),
                        nullptr, nullptr, getter_AddRefs(uri));
        if (NS_FAILED(rv) || !uri) return -1;
        nsAutoCString scheme, host;
        if (NS_FAILED(uri->GetScheme(scheme)) || NS_FAILED(uri->GetHost(host)) ||
            !scheme.EqualsLiteral("https") || !host.EqualsLiteral("example.invalid")) return -1;
    }
    Mark("VETROFF_EXTRACTED_URI=PASS");
    // Process a real XPCOM event through the private adapter's event pump.
    // The runnable has no reference to a stack object or XPCOM service.
    nsresult rv = NS_DispatchToMainThread(NS_NewRunnableFunction(
        "VetroffExtractedDiagnosticStop", [] {
            state.eventRan = true;
            Mark("VETROFF_EXTRACTED_EVENT=PASS");
            if (state.requestCount == 0) {
                // Real event-loop readiness; wait for the host JNI STOP.
                Mark("VETROFF_EXTRACTED_HOLD_READY=PASS");
            } else if (state.requestCount == 4) {
                BeginFailureBatch();
            } else if (state.port != 0) {
                if (!BeginLoopback()) {
                    Mark("VETROFF_LOOPBACK_SETUP=FAIL");
                    StopProbe();
                }
            } else StopProbe();
        }), NS_DISPATCH_NORMAL | NS_DISPATCH_FALLIBLE);
    return NS_SUCCEEDED(rv) ? 0 : -1;
}

int32_t Deactivate(void*) {
    if (!NS_IsMainThread()) return -1;
    // Do not tear down XPCOM with an unconfirmed pending channel callback.
    if (state.networkStarted && !state.networkDone) return -1;
    if (state.requestCount == 0) Mark("VETROFF_EXTRACTED_HOLD_DRAIN=PASS");
    state.deactivated = true;
    Mark("VETROFF_EXTRACTED_DEACTIVATE=PASS");
    return 0;
}
}

// Not exported through the dynamic symbol table. Called inside libxul by
// XRE_XPCShellMain before its ordinary XPCOM initialization.
int VetroffRunExtractedProbe(FILE* output, const char* binary,
                             const char* profile, const char* archive, unsigned port, unsigned count) {
    using namespace vetroff::necko;
    if (!output || !binary || !profile || !archive ||
        !mozilla::jni::IsAvailable()) return 60;
    state.output = output;
    if (port > 65535 || (count != 0 && count != 1 && count != 3 && count != 4) ||
        (!port && count != 0 && count != 1) || (port && count == 0)) return 65;
    state.requestCount = count;
    state.port = port;
    Trace(&state, "EXTRACTED_REGISTER_BEGIN");
    ExtractedBackendConfig config{
        {binary, profile, archive}, {&state, Activate, Deactivate, Trace},
        PreparePlatform, &state
    };
    if (!RegisterExtractedBackend(std::move(config))) return 61;
    Mark("VETROFF_EXTRACTED_REGISTER=PASS");
    const jint code = RunProcessBridge(mozilla::jni::sGeckoThreadEnv);
    fprintf(output, "VETROFF_EXTRACTED_ABI_RESULT=%d\n", static_cast<int>(code));
    fflush(output);
    if (code != VETROFF_NECKO_OK) return 62;
    if (!state.eventRan || (count != 0 && !state.stopAccepted) || !state.deactivated) return 63;
    // ABI OK is only returned after the real adapter's NS_ShutdownXPCOM
    // returns successfully. Check the bridge's terminal state as well.
    if (RunProcessBridge(mozilla::jni::sGeckoThreadEnv) != kBridgeAlreadyRun ||
        !StopProcessBridge()) return 64;
    Mark("VETROFF_EXTRACTED_SHUTDOWN=PASS");
    if (state.port != 0 && !state.networkOk) return 66;
    return 0;
}
