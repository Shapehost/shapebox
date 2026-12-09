package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoricalDeliveryExactReplayAndNoOtherTraffic(t *testing.T) {
	for _, phase := range []string{"resume-retirement", "resume-disposal"} {
		t.Run(phase, func(t *testing.T) {
			s := retirementNodeFixture(t)
			if phase == "resume-disposal" {
				s = disposalNodeFixture(t)
			}
			_, _, operation, _ := s.binding()
			now := time.Now().UTC()
			deliveries, lookups, polls := 0, 0, 0
			var rr hostruntime.CheckpointResumeRetirementResult
			var dr hostruntime.CheckpointResumeDisposalResult
			if phase == "resume-retirement" {
				q := s.ResumeRetirement.Command
				p := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: strings.Repeat("c", 64), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: now.Add(time.Minute)}
				rr = hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q, FenceSHA256: q.FenceSHA256(), Preparation: p, QuarantineSHA256: p.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: now}
				if !rr.ValidFor(q) {
					t.Fatal("retirement fixture")
				}
			} else {
				q := s.ResumeDisposal.Command
				p := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: strings.Repeat("c", 64), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: now.Add(time.Minute)}
				dr = hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q, Preparation: p, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: now}
				if !dr.ValidFor(q) {
					t.Fatal("disposal fixture")
				}
			}
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/nodes/checkpoints/next" && phase == "resume-retirement" {
					polls++
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: commandTestNode, State: "resume_retiring", ResumeRetirementCommand: &s.ResumeRetirement.Command}})
					return
				}
				if r.URL.Path == "/v1/nodes/checkpoints/resume-disposal-next" && phase == "resume-disposal" {
					polls++
					q := s.ResumeDisposal.Command
					json.NewEncoder(w).Encode(map[string]any{"disposal": machines.ResumeDisposalOperation{OperationID: q.OperationID, CheckpointID: s.CheckpointID, RetirementOperationID: q.Retirement.Command.OperationID, ResumeOperationID: q.Retirement.Command.Resume.Identity.OperationID, CopyDiskMiB: q.CopyBudgetMiB(), Command: q}})
					return
				}
				if r.URL.Path != "/v1/nodes/checkpoints/"+phase+"-complete" {
					t.Errorf("unrelated request: %s", r.URL.Path)
					http.Error(w, "forbidden", 403)
					return
				}
				deliveries++
				if deliveries == 1 {
					http.Error(w, "lost acknowledgement", 503)
					return
				}
				if phase == "resume-retirement" {
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: commandTestNode, ResumeRetirementReceipt: &rr}, "replayed": true})
				} else {
					json.NewEncoder(w).Encode(map[string]any{"disposal": machines.ResumeDisposalOperation{OperationID: operation, CheckpointID: s.CheckpointID, Command: dr.Command, Result: &dr}, "replayed": true})
				}
			}))
			c := open()
			cfg := c.cfg
			cfg.HelperSocket = "/fixture"
			cfg.ExpectedNodeID = commandTestNode
			cfg.AutoQualification = true
			cfg.RuntimeReconciliation = true
			cfg.LifecycleReconciliation = true
			unrelated := retirementNodeFixture(t)
			unrelated.ResumeRetirement.Command.OperationID = strings.Repeat("9", 32)
			unrelated.SHA256 = unrelated.ResumeRetirement.Command.SHA256()
			if unrelated.key() == s.key() {
				t.Fatal("unrelated fixture")
			}
			if e := c.saveCheckpoint(unrelated); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, "checkpoints", unrelated.key()+".json")
			before, _ := os.ReadFile(path)
			identityBefore, _ := os.ReadFile(filepath.Join(dir, "identity.json"))
			c.Close()
			c, e := OpenHistoricalRecovery(cfg)
			if e != nil {
				t.Fatal(e)
			}
			c.SetCheckpointRuntime(CheckpointRuntime{ResumeRetirementLookup: func(context.Context, string, hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementResult, bool, error) {
				lookups++
				return rr, true, nil
			}, ResumeDisposalLookup: func(context.Context, string, hostruntime.CheckpointResumeDisposalCommand) (hostruntime.CheckpointResumeDisposalResult, bool, error) {
				lookups++
				return dr, true, nil
			}})
			if e = c.DeliverHistoricalCheckpoint(context.Background(), phase, operation, s.SHA256); e == nil {
				t.Fatal("lost completion concealed")
			}
			c.Close()
			c, e = OpenHistoricalRecovery(cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			// No helper callbacks on restart: saved receipt alone must finish delivery.
			if e = c.DeliverHistoricalCheckpoint(context.Background(), phase, operation, s.SHA256); e != nil {
				t.Fatal(e)
			}
			if e = c.DeliverHistoricalCheckpoint(context.Background(), phase, operation, s.SHA256); e != nil {
				t.Fatal("terminal replay", e)
			}
			if deliveries != 2 || lookups != 1 || polls != 1 {
				t.Fatal("repeated work", deliveries, lookups)
			}
			after, _ := os.ReadFile(path)
			identityAfter, _ := os.ReadFile(filepath.Join(dir, "identity.json"))
			if string(before) != string(after) || string(identityBefore) != string(identityAfter) {
				t.Fatal("unrelated journal or identity changed")
			}
		})
	}
}

func TestHistoricalDeliveryRejectsDifferentPendingOperation(t *testing.T) {
	s := retirementNodeFixture(t)
	for _, mode := range []string{"other-operation", "wrong-hash", "ordinary-phase", "no-work"} {
		t.Run(mode, func(t *testing.T) {
			requests := 0
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.URL.Path != "/v1/nodes/checkpoints/next" {
					t.Errorf("unexpected %s", r.URL.Path)
					http.Error(w, "forbidden", 403)
					return
				}
				o := &machines.CheckpointOperation{ID: s.CheckpointID, NodeID: commandTestNode, State: "resume_retiring", ResumeRetirementCommand: &s.ResumeRetirement.Command}
				if mode == "ordinary-phase" {
					o.State = "resuming"
				}
				if mode == "no-work" {
					o = nil
				}
				json.NewEncoder(w).Encode(map[string]any{"checkpoint": o})
			}))
			c := open()
			defer c.Close()
			c.cfg.HelperSocket = "/fixture"
			op, hash := s.ResumeRetirement.Command.OperationID, s.SHA256
			if mode == "other-operation" {
				op = strings.Repeat("7", 32)
			}
			if mode == "wrong-hash" {
				hash = strings.Repeat("7", 64)
			}
			if e := c.DeliverHistoricalCheckpoint(context.Background(), "resume-retirement", op, hash); e == nil {
				t.Fatal("unselected work accepted")
			}
			if requests != 1 {
				t.Fatal("unexpected dispatch count", requests)
			}
			if files, _ := os.ReadDir(filepath.Join(dir, "checkpoints")); len(files) != 0 {
				t.Fatal("refusal wrote journal")
			}
		})
	}
}

func TestHistoricalOpenNeverGeneratesIdentity(t *testing.T) {
	open, dir := commandClientFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected network") }))
	c := open()
	cfg := c.cfg
	c.Close()
	if e := os.Remove(filepath.Join(dir, "identity.json")); e != nil {
		t.Fatal(e)
	}
	if c, e := OpenHistoricalRecovery(cfg); e == nil {
		c.Close()
		t.Fatal("missing identity accepted")
	}
	if _, e := os.Stat(filepath.Join(dir, "identity.json")); !os.IsNotExist(e) {
		t.Fatal("generated replacement identity")
	}
}

func TestHistoricalDeliveryPreservesIncompleteOtherJournal(t *testing.T) {
	s := retirementNodeFixture(t)
	open, dir := commandClientFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected network") }))
	c := open()
	defer c.Close()
	if e := c.saveCheckpoint(s); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "checkpoints", ".pending-unrelated")
	original := []byte("incomplete private journal")
	if e := os.WriteFile(path, original, 0600); e != nil {
		t.Fatal(e)
	}
	if e := c.DeliverHistoricalCheckpoint(context.Background(), s.Phase, s.ResumeRetirement.Command.OperationID, s.SHA256); e == nil {
		t.Fatal("incomplete journal accepted")
	}
	after, e := os.ReadFile(path)
	if e != nil || string(after) != string(original) {
		t.Fatal("unrelated pending journal altered", e)
	}
}

func TestHistoricalOpenRequiresInstalledCertificate(t *testing.T) {
	open, dir := commandClientFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected network") }))
	c := open()
	cfg := c.cfg
	c.state.CertificatePEM = nil
	if e := c.save(); e != nil {
		t.Fatal(e)
	}
	c.Close()
	before, _ := os.ReadFile(filepath.Join(dir, "identity.json"))
	if c, e := OpenHistoricalRecovery(cfg); e == nil {
		c.Close()
		t.Fatal("unenrolled identity accepted")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "identity.json"))
	if string(before) != string(after) {
		t.Fatal("identity rewritten")
	}
}

func TestHistoricalOpenRejectsExpiredCertificateWithoutRenewal(t *testing.T) {
	cfg, c, _, _ := certificateRecoveryFixture(t, func(http.ResponseWriter, *http.Request, []byte, []byte) {
		t.Error("expired recovery attempted network")
	})
	c.Close()
	path := filepath.Join(cfg.StateDirectory, "identity.json")
	before, _ := os.ReadFile(path)
	if c, e := OpenHistoricalRecovery(cfg); e == nil {
		c.Close()
		t.Fatal("expired identity accepted")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("expired identity altered")
	}
	if _, e := os.Stat(filepath.Join(cfg.StateDirectory, certificateRecoveryFile)); !os.IsNotExist(e) {
		t.Fatal("implicit certificate recovery staged")
	}
}
