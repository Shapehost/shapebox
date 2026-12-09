package nodeclient

import (
	"context"
	"sync"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

// commandContext attaches a durable assignment's opaque correlation so CP
// requests and helper calls made on its behalf carry the operation ID, and
// starts the assignment's span. A root span takes the CP-issued operation ID
// as its trace ID, so the CP api_request event that admitted the operation
// and every node and helper record of the assignment share one ID; the
// command itself carries no new field (OPS-04).
func commandContext(ctx context.Context, command machines.Command) context.Context {
	ctx = telemetry.With(ctx, telemetry.Correlation{Operation: command.OperationID, Machine: command.MachineID, Node: command.NodeID, Generation: command.Generation})
	return telemetry.StartSpan(ctx, command.OperationID)
}

// Relay kinds are a closed enumeration used by RelayObserver.
const (
	RelayTerminal   = "terminal"
	RelayDesktop    = "desktop"
	RelayPreview    = "preview"
	RelayFileStream = "file_stream"
)

// RelayObserver is told when a relay control tunnel is established (+1) and
// when it ends (-1). It must be cheap and non-blocking.
type RelayObserver func(relay string, delta int)

var relayObserver struct {
	sync.RWMutex
	fn RelayObserver
}

// SetRelayObserver installs a process-wide relay tunnel observer.
func SetRelayObserver(fn RelayObserver) {
	relayObserver.Lock()
	relayObserver.fn = fn
	relayObserver.Unlock()
}

// relayConnected reports an established tunnel and returns its release.
func relayConnected(relay string) func() {
	relayObserver.RLock()
	fn := relayObserver.fn
	relayObserver.RUnlock()
	if fn == nil {
		return func() {}
	}
	fn(relay, 1)
	var once sync.Once
	return func() { once.Do(func() { fn(relay, -1) }) }
}
