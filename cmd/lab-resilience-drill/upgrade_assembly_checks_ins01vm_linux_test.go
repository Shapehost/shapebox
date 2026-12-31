//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestAssembleL10(t *testing.T) {
	for _, name := range []string{
		"ok", "seven stages", "duplicate", "extra", "oversized", "missing", "newline", "detached",
		"bad issuer", "substituted issuer", "changed issuer length", "bad key", "wrong install", "wrong node", "wrong plan", "wrong receipt", "wrong target",
		"unrestricted", "stale invocation", "pending", "bad role", "wrong pin plan", "inner digest",
		"other confirmation", "late confirmation", "unwrapped", "bad inventory", "missing duplicate check", "duplicate phase", "runtime alias before", "runtime alias after",
	} {
		t.Run(name, func(t *testing.T) {
			encode := func(v any) []byte {
				t.Helper()
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			n := 9
			if name == "seven stages" {
				n = 7
			}
			c := rollbackFixture(n)
			c.Before.RestrictedNetwork, c.After.RestrictedNetwork = true, true
			f := l10Files{Receipt: encode(c.Receipt)}
			c.ReceiptSHA256 = l10Hash(f.Receipt)
			reg := c.Registration
			e := c.Receipt.Evidence
			w := l10Expected{
				Node: c.Node, Plan: reg.Binding.PlanSHA256, Receipt: c.ReceiptSHA256,
				SourceManifest: e.FromManifestSHA256, TargetManifest: e.ToManifestSHA256,
				SourceHelper: c.Before.Generation.HelperSHA256, TargetHelper: e.Files[len(e.Files)-1].SHA256,
				InventoryBefore: c.InventoryBefore, InventoryAfter: c.InventoryAfter, DuplicateCheck: c.DuplicateCheck,
			}
			a := l10Start{Version: 1, Node: c.Node, SourceInvocation: c.PriorInvocation, Source: c.Before, Registration: reg}
			a.Head.PublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
			a.Head.KeyID = executiongrant.KeyIDFor(a.Head.PublicKey)
			a.Head.HeadSHA256, a.Head.InstallSHA256 = reg.IssuerHeadSHA256, reg.Binding.FromReceiptSHA256
			a.Head.Sequence, a.Head.CanonicalBytes = 1, 200
			w.Head = a.Head
			b := l10Finish{Version: 1, ReceiptSHA256: c.ReceiptSHA256, RestoredInvocation: c.Invocation, Restored: c.After, PendingMarkerAbsent: true}
			op := upgradegrant.OperatorConfirmationRecord{Version: 1, Confirmation: c.Confirmation}
			other := l10Hash([]byte("different"))
			switch name {
			case "duplicate phase":
				w.InventoryAfter = w.InventoryBefore
			case "runtime alias before":
				w.DuplicateCheck = w.InventoryBefore
			case "runtime alias after":
				w.DuplicateCheck = w.InventoryAfter
			case "bad issuer":
				a.Head.HeadSHA256 = other
			case "bad key":
				a.Head.KeyID = other
			case "substituted issuer":
				a.Head.PublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
				a.Head.KeyID = executiongrant.KeyIDFor(a.Head.PublicKey)
			case "changed issuer length":
				a.Head.CanonicalBytes++
			case "wrong install":
				a.Head.InstallSHA256 = other
			case "wrong node":
				w.Node = strings.Repeat("d", 32)
			case "wrong plan":
				w.Plan = other
			case "wrong receipt":
				w.Receipt = other
			case "wrong target":
				w.TargetHelper = other
			case "unrestricted":
				b.Restored.RestrictedNetwork = false
			case "stale invocation":
				a.SourceInvocation = b.RestoredInvocation
			case "pending":
				b.PendingMarkerAbsent = false
			case "other confirmation":
				op.Confirmation.Registration.Sequence++
			case "late confirmation":
				op.Confirmation.AcceptedAt = c.Receipt.VerifiedAt.Add(time.Second)
			case "bad inventory":
				w.InventoryBefore = strings.Repeat("0", 64)
			case "missing duplicate check":
				w.DuplicateCheck = ""
			}
			f.Before = encode(a)
			switch name {
			case "duplicate":
				f.Before = bytes.Replace(f.Before, []byte(`"Version":1`), []byte(`"Version":1,"Version":1`), 1)
			case "extra":
				f.Before = append([]byte(`{"Unknown":0,`), f.Before[1:]...)
			case "oversized":
				f.Before = bytes.Repeat([]byte(" "), (64<<10)+1)
			case "missing":
				f.Before = nil
			case "newline":
				f.Before = append(f.Before, '\n')
			}
			b.BeforeSHA256 = l10Hash(f.Before)
			if name == "detached" {
				b.BeforeSHA256 = other
			}
			f.After, f.Operator = encode(b), encode(op)
			if name == "unwrapped" {
				f.Operator = encode(op.Confirmation)
			}
			p := l10Pin{1, c.Node, reg.Binding.PlanSHA256, l10Hash(f.Operator)}
			switch name {
			case "bad role":
				p.Version = 2
			case "wrong pin plan":
				p.Plan = other
			case "inner digest":
				p.Digest = l10Hash(encode(op.Confirmation))
			}
			f.Pin = encode(p)
			raw, err := assembleL10(f, w)
			if name != "ok" {
				if err != errRollbackComparison || raw != nil {
					t.Fatal("unexpected acceptance or disclosure")
				}
				return
			}
			if err != nil || !bytes.Equal(raw, encode(c)) {
				t.Fatal("unexpected comparison bytes")
			}
			var out bytes.Buffer
			if run([]string{"review-upgrade-rollback", "-"}, bytes.NewReader(raw), &out) != nil ||
				out.String() != `{"comparison":"consistent","installed_acceptance":"not_assessed"}`+"\n" {
				t.Fatal("unexpected review result")
			}
		})
	}
}
