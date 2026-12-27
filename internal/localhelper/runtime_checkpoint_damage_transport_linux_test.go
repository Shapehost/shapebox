package localhelper

import (
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

var _ damageRecoveryManager = (*hostruntime.PersistentFleet)(nil)

func TestDamageRecoveryUnixTransport(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket peer fixture")
	}
	for _, kind := range []string{"valid", "held", "foreign", "drift", "lost"} {
		t.Run(kind, func(t *testing.T) {
			h, r, sign, calls := damageTransportFixture(t, kind)
			socket := fakeUnixHelper(t, h)
			got, err := RuntimeDamageRecovery(t.Context(), socket, "lab", r.Command, sign)
			want := kind == "valid" || kind == "held"
			counts := map[string]int32{"valid": 2, "drift": 1, "lost": 2}
			if (err == nil) != want || calls.Load() != counts[kind] || (want && got.SHA256() != r.SHA256()) || (!want && got.Version != 0) {
				t.Fatal(kind, err, calls.Load())
			}
		})
	}
}
