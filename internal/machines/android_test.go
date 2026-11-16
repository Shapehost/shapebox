package machines

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"testing"
)

func TestAndroidAdmissionRequiresPinnedAndroidShapeAndKernel(t *testing.T) {
	shape := hostruntime.AndroidRuntimeShape()
	artifacts, _ := json.Marshal(hostruntime.RuntimeArtifacts{Kernel: hostruntime.AndroidKernelSHA256})
	current := Command{Template: TemplateSpec{RuntimeProfile: &shape}, Artifacts: artifacts}
	a := &androidAdmission{Session: strings.Repeat("1", 32), Input: AndroidInput{Action: "describe"}}
	c := guestexec.Command{MachineID: strings.Repeat("2", 32)}
	if err := prepareAndroidCommand(context.Background(), nil, "operator", a, current, &c); err != nil || c.Android == nil || c.Version != 2 || c.AuthSessionID != a.Session {
		t.Fatal(c, err)
	}
	for _, bad := range []Command{{}, {Template: current.Template, Artifacts: json.RawMessage(`{"kernel":"unapproved"}`)}, {Artifacts: artifacts}} {
		if err := prepareAndroidCommand(context.Background(), nil, "operator", a, bad, &c); err == nil {
			t.Fatal("non-Android accepted")
		}
	}
}
