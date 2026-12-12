//go:build linux

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// The document kinds an operator reads and writes are Shapebox names. The
// rename release is a fresh reinstall (docs/design/rename-shapebox.md, Q3):
// no parser accepts a pre-rename kind. The hashed digest separators are
// frozen identifiers and are not kinds (internal/docscheck/frozen_format_ids_test.go).
var oldKinds = map[string]string{
	"plan":     "agents-cloud-node-teardown-plan",
	"receipt":  "agents-cloud-node-teardown-receipt",
	"decision": "agents-cloud-node-teardown-decision",
	"anchor":   "agents-cloud-node-teardown-anchor",
}

// TestDocumentKindsAreShapebox pins the four kinds and reads them back from
// the documents a real plan and apply write.
func TestDocumentKindsAreShapebox(t *testing.T) {
	for name, c := range map[string][2]string{
		"plan":     {PlanKind, "shapebox-node-teardown-plan"},
		"receipt":  {ReceiptKind, "shapebox-node-teardown-receipt"},
		"decision": {DecisionKind, "shapebox-node-teardown-decision"},
		"anchor":   {AnchorKind, "shapebox-node-teardown-anchor"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s kind is %q, want %q", name, c[0], c[1])
		}
	}
	kindOf := func(what string, b []byte) string {
		var doc struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(what, err)
		}
		return doc.Kind
	}
	f := newApplyFixture(t, applyOptions{})
	if k := kindOf("plan", f.planBytes); k != "shapebox-node-teardown-plan" {
		t.Errorf("the planner wrote kind %q", k)
	}
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := os.ReadFile(f.host(res.ReceiptPath))
	if err != nil {
		t.Fatal(err)
	}
	if k := kindOf("receipt", receipt); k != "shapebox-node-teardown-receipt" {
		t.Errorf("apply wrote receipt kind %q", k)
	}
	if len(res.Receipt.Anchors) == 0 {
		t.Fatal("no anchors")
	}
	for _, anc := range res.Receipt.Anchors {
		owner, err := os.ReadFile(f.host(anc.Path + "/" + AnchorOwnerName))
		if err != nil {
			t.Fatal(err)
		}
		if k := kindOf("anchor owner", owner); k != "shapebox-node-teardown-anchor" {
			t.Errorf("%s: apply wrote anchor kind %q", anc.Path, k)
		}
	}
	for _, b := range [][]byte{f.planBytes, receipt} {
		for _, old := range oldKinds {
			if bytes.Contains(b, []byte(old)) {
				t.Errorf("a written document holds the old kind %q", old)
			}
		}
	}
}

// TestOldDocumentKindsAreRefused: a document that is correct in every other
// way (digest, canonical bytes, bindings) is refused when it carries the
// pre-rename kind, and apply and verify change nothing.
func TestOldDocumentKindsAreRefused(t *testing.T) {
	t.Run("plan", func(t *testing.T) {
		f := newApplyFixture(t, applyOptions{})
		p := f.plan
		p.Kind = oldKinds["plan"]
		p.Digest = p.digest()
		b, err := Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(b); err == nil {
			t.Fatal("decoded a plan of the old kind")
		}
		in := f.applyInput()
		in.PlanBytes, in.PlanSHA256 = b, FileSHA256(b)
		before := treeSnapshot(t, f.root)
		if _, err := Apply(context.Background(), f.env, in); err == nil {
			t.Fatal("applied a plan of the old kind")
		}
		if treeSnapshot(t, f.root) != before {
			t.Fatal("a refused plan changed the host")
		}
	})
	t.Run("receipt", func(t *testing.T) {
		f := newApplyFixture(t, applyOptions{})
		res, err := f.apply()
		if err != nil {
			t.Fatal(err)
		}
		r := *res.Receipt
		if _, err := EncodeReceipt(r); err != nil {
			t.Fatal(err)
		}
		r.Kind = oldKinds["receipt"]
		r.Digest = r.digest()
		b, err := EncodeReceipt(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeReceipt(b); refusal(err) != RefusalInvalidReceipt {
			t.Fatalf("DecodeReceipt of the old kind: %v", err)
		}
		if _, err := Verify(context.Background(), f.env, b); refusal(err) != RefusalInvalidReceipt {
			t.Fatalf("Verify of the old kind: %v", err)
		}
	})
	t.Run("decision", func(t *testing.T) {
		f := newApplyFixture(t, applyOptions{})
		good := mustJSON(f.decision)
		if _, err := DecodeDecision(good); err != nil {
			t.Fatal(err)
		}
		raw := strings.Replace(string(good), `"`+DecisionKind+`"`, `"`+oldKinds["decision"]+`"`, 1)
		if raw == string(good) {
			t.Fatal("the decision does not carry its kind")
		}
		if _, err := DecodeDecision([]byte(raw)); refusal(err) != RefusalInvalidDecision {
			t.Fatalf("DecodeDecision of the old kind: %v", err)
		}
	})
	// An anchor whose owner record is the pre-rename one is foreign: a
	// resumed apply does not adopt it, and verify reports it.
	oldOwner := func(f *applyFixture, root string) []byte {
		b, _ := json.Marshal(anchorOwner{Version: 1, Kind: oldKinds["anchor"], PlanSHA256: f.planSHA, Root: root})
		return append(b, '\n')
	}
	t.Run("anchor on resume", func(t *testing.T) {
		f := newApplyFixture(t, applyOptions{})
		// Crash right after the first step's result (the journal is
		// committed, no anchor exists yet), then plant the anchor.
		f.env.Fault = func(p string) error {
			if p == "step:001:after-result" {
				return errCrash
			}
			return nil
		}
		if _, err := f.apply(); !errors.Is(err, errCrash) {
			t.Fatal(err)
		}
		f.env.Fault = nil
		f.mkdir("/etc/"+AnchorPrefix+f.planSHA, 0700, 0, 0)
		f.write("/etc/"+AnchorPrefix+f.planSHA+"/"+AnchorOwnerName, oldOwner(f, "/etc"), 0600, 0, 0)
		before := treeSnapshot(t, f.root)
		if _, err := f.apply(); refusal(err) != RefusalForeignJournal {
			t.Fatalf("resume over an old-kind anchor: %v", err)
		}
		if treeSnapshot(t, f.root) != before {
			t.Fatal("a refused resume changed the host")
		}
	})
	t.Run("anchor after apply", func(t *testing.T) {
		f := newApplyFixture(t, applyOptions{})
		res, err := f.apply()
		if err != nil {
			t.Fatal(err)
		}
		receipt, _ := os.ReadFile(f.host(res.ReceiptPath))
		if rep, err := Verify(context.Background(), f.env, receipt); err != nil || rep.Status == "failed" {
			t.Fatal(rep, err)
		}
		anc := res.Receipt.Anchors[0]
		if err := os.WriteFile(f.host(anc.Path+"/"+AnchorOwnerName), oldOwner(f, anc.Root), 0600); err != nil {
			t.Fatal(err)
		}
		rep, err := Verify(context.Background(), f.env, receipt)
		if err == nil || rep.Status != "failed" || !strings.Contains(strings.Join(rep.Problems, " "), "anchor_owner:"+anc.Path) {
			t.Fatalf("verify over an old-kind anchor owner: %v %v", rep, err)
		}
	})
}
