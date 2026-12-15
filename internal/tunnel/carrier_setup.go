package tunnel

import (
	"context"
	"net/http"
)

// HTTP/2 in Go 1.27 can detach a shared connection dial from cancellation
// of the originating request. WSS and XHTTP dials include application-level
// carrier setup, which must still obey the request's setup budget.
type carrierSetupKey struct{}

func withCarrierSetupContext(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), carrierSetupKey{}, r.Context()))
}

// carrierDialContext links the original request to the dial only until
// carrier establishment returns. The resulting multiplexed connection owns
// its independent lifetime; later requests must not depend on the first one.
func carrierDialContext(dial context.Context) (context.Context, func()) {
	request, ok := dial.Value(carrierSetupKey{}).(context.Context)
	if !ok {
		return dial, func() {}
	}
	ctx, cancel := context.WithCancelCause(dial)
	stop := context.AfterFunc(request, func() { cancel(context.Cause(request)) })
	if err := request.Err(); err != nil {
		cancel(context.Cause(request))
	}
	return ctx, func() {
		stop()
		cancel(context.Canceled)
	}
}
