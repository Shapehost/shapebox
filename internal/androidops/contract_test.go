package androidops

import (
	"strings"
	"testing"
)

func binding() Binding {
	return Binding{2, "11111111-2222-3333-4444-555555555555", strings.Repeat("b", 32), strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)}
}
func TestTypedActionBounds(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "list", Binding: &b}
	if !q.Valid() {
		t.Fatal("valid")
	}
	for _, a := range []string{"shell", "adb", "install", "describe"} {
		c := q
		c.Action = a
		if c.Valid() {
			t.Fatal(a)
		}
	}
	q.Action = "launch"
	q.Package = "com.example.app"
	if !q.Valid() {
		t.Fatal("launch")
	}
	for _, p := range []string{"--help", "com.example;id", "com/example", "com.example..app"} {
		q.Package = p
		if q.Valid() {
			t.Fatal(p)
		}
	}
}
func TestResultIdentityAndSortedBounds(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "list", Binding: &b}
	op := strings.Repeat("e", 32)
	r := Result{Version: 1, OperationID: op, DeviceID: q.DeviceID, Action: "list", Binding: b, Packages: []string{"com.example.app"}}
	if !r.ValidFor(q, op) {
		t.Fatal("valid")
	}
	r.Binding.AgentEpoch = strings.Repeat("f", 32)
	if r.ValidFor(q, op) {
		t.Fatal("foreign epoch")
	}
	r.Binding = b
	r.Packages = []string{"com.example.z", "com.example.a"}
	if r.ValidFor(q, op) {
		t.Fatal("order")
	}
	if !ValidActivity("com.example.app/.MainActivity", "com.example.app") || ValidActivity("com.other/.MainActivity", "com.example.app") || ValidActivity("com.example.app/.MainActivity;id", "com.example.app") {
		t.Fatal("component")
	}
}

func TestOldBindingAndContainerRestartRefused(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "list", Binding: &b}
	b.Version = 1
	if q.Valid() {
		t.Fatal("legacy binding accepted")
	}
	b.Version = 2
	b.ContainerEpoch = ""
	if q.Valid() {
		t.Fatal("missing incarnation")
	}
	b = binding()
	r := Result{Version: 1, OperationID: strings.Repeat("e", 32), DeviceID: q.DeviceID, Action: q.Action, Binding: b}
	r.Binding.ContainerEpoch = strings.Repeat("f", 64)
	if r.ValidFor(q, r.OperationID) {
		t.Fatal("restarted container accepted")
	}
}
