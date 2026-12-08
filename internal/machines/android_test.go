package machines

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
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

func TestRawGuestAccessRefusedForAndroidRuntime(t *testing.T) {
	shape := hostruntime.AndroidRuntimeShape()
	kernel, _ := json.Marshal(hostruntime.RuntimeArtifacts{Kernel: hostruntime.AndroidKernelSHA256})
	for name, c := range map[string]Command{
		"shape-and-kernel": {Template: TemplateSpec{RuntimeProfile: &shape}, Artifacts: kernel},
		"shape-only":       {Template: TemplateSpec{RuntimeProfile: &shape}},
		"kernel-only":      {Artifacts: kernel},
	} {
		if e := refuseRawAndroid(c); !errors.Is(e, ErrRawAndroidAccess) || !errors.Is(e, ErrUnauthorized) {
			t.Fatal(name, e)
		}
	}
	legacy := runtimeprofile.Legacy()
	for _, c := range []Command{{}, {Template: TemplateSpec{RuntimeProfile: &legacy}, Artifacts: json.RawMessage(`{"kernel":"` + strings.Repeat("a", 64) + `"}`)}} {
		if e := refuseRawAndroid(c); e != nil {
			t.Fatal("Linux generic access refused", e)
		}
	}
}

func TestAndroidTemplateDiscoveryBlock(t *testing.T) {
	shape := hostruntime.AndroidRuntimeShape()
	if !androidSpec(TemplateSpec{RuntimeProfile: &shape}) || androidSpec(TemplateSpec{}) {
		t.Fatal("Android template identity")
	}
	raw, e := json.Marshal(Template{ID: "t", Android: androidTemplateInfo()})
	if e != nil {
		t.Fatal(e)
	}
	var got struct {
		Android struct {
			Limitations struct {
				Version            int      `json:"version"`
				NativeABIs         []string `json:"native_abis"`
				ARMTranslation     *bool    `json:"arm_translation"`
				GooglePlayServices *bool    `json:"google_play_services"`
				PlayIntegrity      *bool    `json:"play_integrity"`
				Rendering          string   `json:"rendering"`
				DisplayWidth       int      `json:"display_width"`
				DisplayHeight      int      `json:"display_height"`
				DisplayResizable   *bool    `json:"display_resizable"`
				RawADB             *bool    `json:"raw_adb"`
				Statements         []string `json:"statements"`
			} `json:"limitations"`
			SnapshotDisks  []string `json:"snapshot_disks"`
			WritableMounts []struct {
				Path, Disk, Device string
				ContainerPath      string `json:"container_path"`
			} `json:"writable_mounts"`
			ForkDisclosure struct {
				Version int      `json:"version"`
				Copied  []string `json:"copied"`
				Reset   []string `json:"reset"`
				Summary string   `json:"summary"`
			} `json:"fork_disclosure"`
		} `json:"android"`
	}
	if e = json.Unmarshal(raw, &got); e != nil {
		t.Fatal(e)
	}
	l := got.Android.Limitations
	if l.Version != 1 || strings.Join(l.NativeABIs, ",") != "x86_64" || l.ARMTranslation == nil || *l.ARMTranslation || l.GooglePlayServices == nil || *l.GooglePlayServices || l.PlayIntegrity == nil || *l.PlayIntegrity || l.Rendering != "software" || l.DisplayWidth != 720 || l.DisplayHeight != 1280 || l.DisplayResizable == nil || *l.DisplayResizable || l.RawADB == nil || *l.RawADB || len(l.Statements) == 0 {
		t.Fatal("limitations block", string(raw))
	}
	if strings.Join(got.Android.SnapshotDisks, ",") != "root,data" {
		t.Fatal("snapshot disks", got.Android.SnapshotDisks)
	}
	android := false
	for _, m := range got.Android.WritableMounts {
		if m.Disk != "root" && m.Disk != "data" {
			t.Fatal("writable mount outside snapshot set", m)
		}
		android = android || (m.Path == "/data/android" && m.Disk == "data" && m.ContainerPath == "/data")
	}
	if !android {
		t.Fatal("/data/android not declared on the data disk")
	}
	d := got.Android.ForkDisclosure
	copied := strings.Join(d.Copied, ",")
	if d.Version != 1 || !strings.Contains(copied, "android_device_identifiers") || !strings.Contains(copied, "app_credentials_and_tokens") || !strings.Contains(copied, "installed_apps_and_app_data") || strings.Contains(strings.Join(d.Reset, ","), "android") {
		t.Fatal("fork disclosure", d)
	}
	for _, phrase := range []string{"/data/android", "ANDROID_ID", "app credentials", "Only the platform identity"} {
		if !strings.Contains(d.Summary, phrase) {
			t.Fatal("fork summary missing", phrase)
		}
	}
	if raw, _ = json.Marshal(Template{ID: "linux"}); strings.Contains(string(raw), `"android"`) {
		t.Fatal("non-Android template carries Android block")
	}
}
