package nodeclient

import (
	"context"
	"net/http"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

// An assignment's root span takes the CP-issued operation ID as its trace ID,
// so CP → node → helper records of one operation share it without any new
// command field; nested reconciliation stays in the same trace (OPS-04).
func TestCommandContextStartsOperationTrace(t *testing.T) {
	op := "0123456789abcdef0123456789abcdef"
	ctx := commandContext(context.Background(), machines.Command{OperationID: op, MachineID: "m-1", NodeID: "node-1", Generation: 3})
	root := telemetry.SpanFrom(ctx)
	if root.Trace != op || root.Parent != "" || root.ID == "" || telemetry.Operation(ctx) != op {
		t.Fatalf("assignment span %+v op %q", root, telemetry.Operation(ctx))
	}
	nested := telemetry.SpanFrom(commandContext(ctx, machines.Command{OperationID: op}))
	if nested.Trace != op || nested.Parent != root.ID {
		t.Fatalf("nested span %+v under %+v", nested, root)
	}
	h := http.Header{}
	telemetry.SetHeader(ctx, h)
	if h.Get(telemetry.OperationHeader) != op || h.Get(telemetry.TraceparentHeader) != "00-"+op+"-"+root.ID+"-00" {
		t.Fatalf("CP request headers %v", h)
	}
	// A command without a valid operation ID still gets a random trace.
	if s := telemetry.SpanFrom(commandContext(context.Background(), machines.Command{OperationID: "bad"})); s.Trace == "" || s.Trace == "bad" {
		t.Fatalf("invalid operation span %+v", s)
	}
}
