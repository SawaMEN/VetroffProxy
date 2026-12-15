package tunnel

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestCarrierDialContextCancellation(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		parent, abort := context.WithCancelCause(context.Background())
		req, err := http.NewRequestWithContext(parent, http.MethodConnect, "https://localhost", nil)
		if err != nil {
			t.Fatal(err)
		}
		// net/http may detach cancellation from a dial while preserving values.
		dial := context.WithoutCancel(withCarrierSetupContext(req).Context())
		ctx, finish := carrierDialContext(dial)
		abort(cause)
		select {
		case <-ctx.Done():
			if !errors.Is(context.Cause(ctx), cause) {
				t.Fatal("request cancellation cause lost")
			}
		case <-time.After(time.Second):
			t.Fatal("carrier dial ignored cancellation")
		}
		finish()
	}
}

func TestCarrierDialContextAlreadyCanceled(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(parent, http.MethodConnect, "https://localhost", nil)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	ctx, finish := carrierDialContext(context.WithoutCancel(withCarrierSetupContext(req).Context()))
	defer finish()
	if ctx.Err() == nil {
		t.Fatal("already canceled request accepted")
	}
}
