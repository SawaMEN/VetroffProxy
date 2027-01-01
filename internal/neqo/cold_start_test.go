//go:build nss && neqo && cgo && linux && amd64 && !android

package neqo

import (
	"crypto/tls"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
)

// Each attempt needs a new process. A prior connection would mask races
// between NSS_NoDB_Init in the TCP bridge and the first call to nss-rs.
func TestConcurrentNSSColdStart(t *testing.T) {
	const worker = "VETROFF_TEST_NSS_COLD_START"
	if os.Getenv(worker) != "1" {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for i := range 5 {
			cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestConcurrentNSSColdStart$", "-test.timeout=15s")
			cmd.Env = append(os.Environ(), worker+"=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("cold start %d: %v\n%s", i, err, out)
			}
		}
		return
	}
	start := make(chan struct{})
	ready := make(chan struct{})
	result := make(chan error)
	for i := range 4 {
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			ready <- struct{}{}
			<-start
			if i%2 == 0 {
				result <- initBridge()
				return
			}
			transport, err := nsstls.NewTransport(&tls.Config{MinVersion: tls.VersionTLS13})
			if err == nil {
				transport.CloseIdleConnections()
			}
			result <- err
		}()
	}
	for range 4 {
		<-ready
	}
	close(start)
	for range 4 {
		if err := <-result; err != nil {
			t.Error(err)
		}
	}
}
