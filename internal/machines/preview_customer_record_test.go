package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerPreviewRecord(t *testing.T) {
	const dashboard, shared = "https://example.com", "https://shared.example.net"
	scope := previeworigin.CustomerScope{Installation: [32]byte{1}, Project: strings.Repeat("a", 32), Binding: strings.Repeat("b", 32), Generation: 2, Origin: "https://apps.example.org:8443"}
	registration, err := previeworigin.CustomerRegistration(dashboard, shared, scope.Origin)
	if err != nil {
		t.Fatal(err)
	}
	a := customerPreviewAssignment{Revision: [32]byte{3}, Installation: scope.Installation, Dashboard: dashboard, Shared: shared, Project: scope.Project, Origin: scope.Origin, Registration: registration, Generation: 2, Expires: time.Unix(2000000000, 123456789).UTC()}
	record := customerPreviewRecord{Version: 1, Assignment: a, BindingID: scope.Binding, Receipt: [32]byte{4}}
	encode := func(r customerPreviewRecord) []byte {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(record)
	pin := sha256.Sum256(raw)
	local := a
	local.Expires = a.Expires.In(time.FixedZone("offset", 61))
	expires := a.Expires.Unix()
	got, err := makeCustomerProofRecord(scope, dashboard, shared, local, scope.Binding, record.Receipt, expires)
	if err != nil || got != (customerProofRecord{string(raw), pin, record.Receipt, expires}) {
		t.Fatal("commit changed record or expiry", err)
	}
	rejectRecord := func(binding string, receipt [32]byte, deadline int64) {
		t.Helper()
		if out, err := makeCustomerProofRecord(scope, dashboard, shared, a, binding, receipt, deadline); err != ErrConflict || out != (customerProofRecord{}) {
			t.Fatal("released invalid verification record", err)
		}
	}
	rejectRecord(strings.Repeat("c", 32), record.Receipt, expires)
	rejectRecord(scope.Binding, [32]byte{}, expires)
	rejectRecord(scope.Binding, record.Receipt, expires+1)
	rejectRecord(scope.Binding, record.Receipt, 0)
	proof, err := decodeCustomerPreviewRecord(scope, dashboard, shared, raw, pin)
	if err != nil || proof.assignment != a || proof.receipt != record.Receipt || proof.reservation != (customerReservation{scope.Binding, 2}) {
		t.Fatal("record changed during load", err)
	}
	refuse := func(name string, s previeworigin.CustomerScope, data []byte, digest [32]byte) {
		t.Helper()
		got, err := decodeCustomerPreviewRecord(s, dashboard, shared, data, digest)
		if err != ErrConflict || got != (customerRouteProof{}) {
			t.Fatal(name, "returned proof or wrong error", err)
		}
	}
	wrong := pin
	wrong[0] ^= 1
	refuse("pin", scope, raw, wrong)
	for name, change := range map[string]func(*previeworigin.CustomerScope){
		"installation": func(s *previeworigin.CustomerScope) { s.Installation[0]++ },
		"project":      func(s *previeworigin.CustomerScope) { s.Project = strings.Repeat("c", 32) },
		"binding":      func(s *previeworigin.CustomerScope) { s.Binding = strings.Repeat("c", 32) },
		"port":         func(s *previeworigin.CustomerScope) { s.Origin = "https://apps.example.org" },
		"generation":   func(s *previeworigin.CustomerScope) { s.Generation++ },
	} {
		other := scope
		change(&other)
		refuse(name, other, raw, pin)
	}
	for name, change := range map[string]func(*customerPreviewRecord){
		"version":      func(r *customerPreviewRecord) { r.Version++ },
		"registration": func(r *customerPreviewRecord) { r.Assignment.Registration = "example.net" },
		"revision":     func(r *customerPreviewRecord) { r.Assignment.Revision = [32]byte{} },
		"receipt":      func(r *customerPreviewRecord) { r.Receipt = [32]byte{} },
		"dashboard":    func(r *customerPreviewRecord) { r.Assignment.Dashboard += ":9443" },
		"shared":       func(r *customerPreviewRecord) { r.Assignment.Shared += ":9443" },
	} {
		other := record
		change(&other)
		data := encode(other)
		refuse(name, scope, data, sha256.Sum256(data))
	}
	receipt, err := json.Marshal(record.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"duplicate":     append([]byte(`{"Version":1,`), raw[1:]...),
		"case alias":    bytes.Replace(raw, []byte("Version"), []byte("version"), 1),
		"short receipt": bytes.Replace(raw, receipt, []byte("[4]"), 1),
		"long receipt":  append(bytes.Clone(raw[:len(raw)-2]), []byte(",0]}")...),
		"trailing":      append(bytes.Clone(raw), '\n'),
		"oversized":     bytes.Repeat([]byte(" "), 1<<16),
	} {
		refuse(name, scope, data, sha256.Sum256(data))
	}
}
