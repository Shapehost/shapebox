package userclient

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-19: the user client sends a registration of up to the canonical
// contract bound (two 8 MiB artifacts) and an identifier-only reboot request of
// up to the control plane's 16 KiB ingress. One byte more is refused typed,
// before any durable request state is read or written (this client has no
// store) and before anything is sent.
func TestRebootMutationRefusesOverBoundBodiesBeforeSending(t *testing.T) {
	if rebootRequestLimit("/v1/recovery/roots") != hostruntime.MaxRebootRegistrationBytes || hostruntime.MaxRebootRegistrationBytes != 2*hostruntime.MaxRebootContractBytes {
		t.Fatal("registration send bound is not the contract bound")
	}
	identifier := []string{"/v1/projects/p/machines/m/reboot-retire", "/v1/projects/p/machines/m/reboot-collect", "/v1/recovery/collections/repair"}
	for _, path := range identifier {
		if rebootRequestLimit(path) != RebootIdentifierRequestBytes || RebootIdentifierRequestBytes != 16<<10 {
			t.Fatal(path, "identifier send bound changed")
		}
	}
	c := &Client{session: session{Version: 1, UserID: "u", Cookie: "c", CSRF: "x", ExpiresAt: time.Now().Add(time.Hour)}}
	for _, path := range append(identifier, "/v1/recovery/roots") {
		limit := rebootRequestLimit(path)
		_, e := c.rebootMutation(context.Background(), "request", path, make([]byte, limit+1))
		var tooLarge *RequestTooLargeError
		if !errors.As(e, &tooLarge) || tooLarge.Path != path || tooLarge.Size != limit+1 || tooLarge.Limit != limit {
			t.Fatal(path, "bound+1 not refused typed", e)
		}
	}
}
