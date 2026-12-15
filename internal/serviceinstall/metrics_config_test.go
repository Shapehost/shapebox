package serviceinstall

import (
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestInstalledNodeMetricsOptIn(t *testing.T) {
	for _, listen := range []string{"", "127.0.0.1:9465"} {
		input := nodeclient.Config{StateDirectory: "/data/service-agent", MetricsListen: listen}
		var installed nodeclient.Config
		if err := json.Unmarshal(installedNodeConfig(Plan{}, input), &installed); err != nil {
			t.Fatal(err)
		}
		if installed.MetricsListen != listen || len(installed.MetricsFilesystems) != 0 ||
			installed.StateDirectory != "/var/lib/shapebox-node" {
			t.Fatalf("unexpected metrics listener %q, extra volumes %d, state %q",
				installed.MetricsListen, len(installed.MetricsFilesystems), installed.StateDirectory)
		}
	}
}
