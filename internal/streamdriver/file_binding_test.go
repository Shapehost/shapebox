package streamdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/userclient"
)

// Each reply is internally consistent. Only comparison with the earlier
// admission or preparation can catch the substitution.
func TestFileTransferActionBinding(t *testing.T) {
	for _, tc := range []struct {
		name, action   string
		streams, steps int
		mutate         func(*userclient.FileTransfer)
	}{
		{"renamed upload", "prepare", 0, 0, func(x *userclient.FileTransfer) { x.Input.Name = "other"; x.Command.Name = x.Input.Name }},
		{"other incarnation", "commit", 1, 0, func(x *userclient.FileTransfer) { x.Command.MachineGeneration++ }},
		{"different snapshot", "release", 2, 1, func(x *userclient.FileTransfer) { x.Descriptor.ContentSHA256 = strings.Repeat("a", 64) }},
		{"missing snapshot", "release", 2, 1, func(x *userclient.FileTransfer) { x.Descriptor = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFakeGateway(t)
			releases := 0
			g.mutateTransfer = func(action string, x *userclient.FileTransfer) {
				if action == "release" {
					releases++
				}
				if action != tc.action {
					return
				}
				tc.mutate(x)
				ch, err := x.Command.SHA256()
				if err != nil {
					t.Error(err)
					return
				}
				dh := ""
				if x.Descriptor != nil {
					x.Descriptor.CommandSHA256 = ch
					dh, err = x.Descriptor.SHA256()
					if err != nil || !x.Descriptor.ValidFor(*x.Command) {
						t.Error("invalid fixture descriptor")
						return
					}
				}
				if x.Receipt != nil {
					x.Receipt.CommandSHA256 = ch
					x.Receipt.DescriptorSHA256 = dh
					if !x.Receipt.ValidFor(*x.Command) {
						t.Error("invalid fixture receipt")
					}
				}
			}
			s := spec(File)
			s.MaxTransfers = 2
			r := Run(context.Background(), g.client(t), s)
			g.mu.Lock()
			defer g.mu.Unlock()
			if r.Error != "integrity" || r.IntegrityFailures != 1 || r.Streams != tc.streams || r.Steps != tc.steps || releases != 1 {
				t.Fatalf("result %+v, releases %d", r, releases)
			}
		})
	}
}

func TestFileDownloadRequiresPreparedSnapshot(t *testing.T) {
	g := newFakeGateway(t)
	g.mutateTransfer = func(action string, x *userclient.FileTransfer) {
		if action == "prepare" && x.Input.Action == "get" {
			x.Phase = "allocated"
		}
	}
	r := Run(context.Background(), g.client(t), spec(File))
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.Error != "protocol" || r.Streams != 1 || r.Steps != 1 || len(g.released) != 1 {
		t.Fatalf("unprepared download: %+v releases=%d", r, len(g.released))
	}
}
