//go:build linux || darwin

package serviceinstall

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Synthetic observations only. No package call performs an installation,
// changes the host, or reaches a control plane.
func retirementInputs(t *testing.T) (pendingRegistration, Plan, []byte, completion, enrollment.TicketReceipt) {
	t.Helper()
	a, p, config, _ := registrationFixture(t)
	a.issued -= 300
	a.expires -= 300
	done := retirementCompletionForTest(t, p, config)
	issuer := enrollment.TicketReceipt{Status: "consumed", TicketID: a.id, ReservedNodeID: a.node,
		ExpiresAt: time.Unix(a.expires, 123000), ConsumedAt: time.Unix(a.issued+10, 0),
		CSRMatched: true, CertificateSHA256: hash([]byte("leaf"))}
	return a, p, config, done, issuer
}

func retirementCompletionForTest(t *testing.T, p Plan, config []byte) completion {
	t.Helper()
	var nc nodeclient.Config
	if err := decode(config, &nc); err != nil {
		t.Fatal(err)
	}
	done := completion{Version: 1, PlanDigest: p.Digest,
		State:       record{Path: p.Config.Installer.DataDir + "/service-agent", UID: UID, GID: GID, Mode: 0700, Device: 7, Inode: 1},
		MountTarget: record{Path: TeardownMountTarget, Mode: 0700, Device: 1, Inode: 2}}
	done.State.BootID, done.State.FilesystemUUID = hiBootA, hiUUIDA
	for i, file := range TeardownLayoutOf(p).Files {
		f := record{Path: file.Path, Mode: file.Mode, Device: 1, Inode: uint64(10 + i), SHA256: file.SHA256}
		if file.Path == configRoot+"/node.json" {
			f.SHA256 = hash(installedNodeConfig(p, nc))
		}
		if file.Path == configRoot+"/preflight.json" {
			installed, err := DeriveTeardownFile(p, f.Path, registrationPreflight(t, p))
			if err != nil {
				t.Fatal(err)
			}
			f.SHA256 = hash(installed)
		}
		done.Files = append(done.Files, f)
	}
	return done
}

func retirementReview(t *testing.T) (ticketRetirement, ticketRestart) {
	t.Helper()
	a, p, config, done, issuer := retirementInputs(t)
	raw, err := json.Marshal(done)
	if err != nil {
		t.Fatal(err)
	}
	review, err := a.reviewRetirement(p, config, registrationPreflight(t, p), raw, hash(raw), strings.Repeat("1", 32), issuer)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(review.unit, "LoadCredential=ticket:") || !strings.Contains(review.unit, " run --ensure-enrolled ") ||
		strings.Replace(p.NodeUnit, "LoadCredential=ticket:/etc/shapebox-services/ticket\n", "", 1) != review.unit {
		t.Fatal("unexpected unit change")
	}
	return review, retirementRestartForTest(review)
}

func retirementRestartForTest(review ticketRetirement) ticketRestart {
	done := review.before
	s := ticketRestart{boot: hiBootA, invocation: strings.Repeat("2", 32), sequence: 12, node: review.issuer.ReservedNodeID, fingerprint: review.issuer.CertificateSHA256,
		inputAbsent: true, credentialAbsent: true, state: done.State, mount: done.MountTarget, files: slices.Clone(done.Files)}
	for i, f := range s.files {
		if f.Path == unitPath(nodeUnitName) {
			s.files[i].Inode = 200
			s.files[i].SHA256 = hash([]byte(review.unit))
		}
	}
	return s
}

func TestTicketRetirementReviewRefusals(t *testing.T) {
	for _, name := range []string{"unconfirmed", "revoked", "cancelled", "CSR", "reservation", "ticket", "expiry", "late redemption", "invalid certificate", "plan", "config", "desktop without runtime", "preview without runtime", "file stream without runtime", "pin", "ambiguous JSON", "missing file", "node config", "ticket digest", "alias", "preflight source", "preflight receipt", "helper drift", "mixed completion boots", "inconsistent device stamp"} {
		t.Run(name, func(t *testing.T) {
			a, p, config, done, issuer := retirementInputs(t)
			preflight := registrationPreflight(t, p)
			switch name {
			case "preflight source":
				preflight = append(preflight, ' ')
			case "preflight receipt":
				for i, f := range done.Files {
					if f.Path == configRoot+"/preflight.json" {
						done.Files[i].SHA256 = hash(nil)
					}
				}
			case "unconfirmed":
				issuer.Status = "pending"
			case "revoked":
				issuer.NodeRevoked = true
			case "cancelled":
				issuer.CancelledAt = issuer.ConsumedAt
			case "CSR":
				issuer.CSRMatched = false
			case "reservation":
				issuer.ReservedNodeID = a.id
			case "ticket":
				issuer.TicketID = a.node
			case "expiry":
				issuer.ExpiresAt = issuer.ExpiresAt.Add(time.Second)
			case "late redemption":
				issuer.ConsumedAt = issuer.ExpiresAt
			case "invalid certificate":
				issuer.CertificateSHA256 = ""
			case "plan":
				p.NodeUnit += "\n"
			case "config":
				config = append(config, ' ')
			case "desktop without runtime", "preview without runtime", "file stream without runtime":
				var nc nodeclient.Config
				if err := decode(config, &nc); err != nil {
					t.Fatal(err)
				}
				nc.HelperSocket = "/run/shapebox-helper/helper.sock"
				nc.DesktopRelay = name == "desktop without runtime"
				nc.FileStreamRelay = name == "file stream without runtime"
				nc.PreviewRelay = name == "preview without runtime"
				nc.LifecycleReconciliation, nc.RuntimeReconciliation = true, true
				var err error
				config, err = json.Marshal(nc)
				if err != nil || nc.Validate() != nil || validateRuntimeNode(p, nc) == nil {
					t.Fatal("expected installer runtime refusal")
				}
				p.NodeConfig.SHA256 = hash(config)
				p.Digest = planHash(p)
				a.plan = p.Digest
				done = retirementCompletionForTest(t, p, config)
			case "missing file":
				done.Files = done.Files[1:]
			case "helper drift":
				for i, f := range done.Files {
					if f.Path == configRoot+"/helper.json" {
						done.Files[i].SHA256 = hash(nil)
					}
				}
			case "mixed completion boots":
				done.MountTarget.Device = 9
				done.MountTarget.BootID, done.MountTarget.FilesystemUUID = hiBootB, hiUUIDB
			case "inconsistent device stamp":
				done.MountTarget.BootID, done.MountTarget.FilesystemUUID = hiBootA, hiUUIDB
			case "alias":
				done.Files[1].Inode = done.Files[0].Inode
			case "node config", "ticket digest":
				path := configRoot + "/node.json"
				if name == "ticket digest" {
					path = configRoot + "/ticket"
				}
				for i, f := range done.Files {
					if f.Path == path {
						done.Files[i].SHA256 = hash(nil)
					}
				}
			}
			raw, err := json.Marshal(done)
			if err != nil {
				t.Fatal(err)
			}
			if name == "ambiguous JSON" {
				raw = append(raw, '\n')
			}
			pin := hash(raw)
			if name == "pin" {
				pin = hash(nil)
			}
			got, err := a.reviewRetirement(p, config, preflight, raw, pin, strings.Repeat("1", 32), issuer)
			if !errors.Is(err, ErrRecoveryRequired) || got.unit != "" {
				t.Fatal("unverified retirement review")
			}
		})
	}
}

func TestTicketRetirementRequiresRestartBeforeRemoval(t *testing.T) {
	r, s := retirementReview(t)
	removeTicket := func(files []record) []record {
		return slices.DeleteFunc(slices.Clone(files), func(f record) bool { return f.Path == configRoot+"/ticket" })
	}
	for _, name := range []string{"stale invocation", "stale sequence", "input", "credential", "premature removal", "different leaf", "different node", "old unit", "replaced source", "duplicate", "unknown boot", "foreign boot", "mixed restart boots"} {
		t.Run(name, func(t *testing.T) {
			changed := s
			changed.files = slices.Clone(s.files)
			switch name {
			case "unknown boot":
				changed.boot = ""
			case "foreign boot":
				changed.boot = hiBootB
			case "mixed restart boots":
				changed.mount.BootID, changed.mount.FilesystemUUID = hiBootB, hiUUIDB
			case "stale invocation":
				changed.invocation = r.invocation
			case "stale sequence":
				changed.sequence = 11
			case "input":
				changed.inputAbsent = false
			case "credential":
				changed.credentialAbsent = false
			case "premature removal":
				changed.files = removeTicket(s.files)
			case "different leaf":
				changed.fingerprint = hash(nil)
			case "different node":
				changed.node = r.issuer.TicketID
			case "old unit":
				changed.files = r.before.Files
			case "replaced source":
				for i, f := range changed.files {
					if f.Path == configRoot+"/ticket" {
						changed.files[i].Inode++
					}
				}
			case "duplicate":
				changed.files[1] = changed.files[0]
			}
			if _, err := r.confirmRestart(changed, 11, r.issuer); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("unverified restart")
			}
		})
	}
	retired, err := r.confirmRestart(s, 11, r.issuer)
	if err != nil {
		t.Fatal(err)
	}
	s.installedSourceAbsent = true
	if retired.verifyAfterRemoval(s, r.issuer) == nil {
		t.Fatal("receipt hid residual source")
	}
	s.files = removeTicket(s.files)
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal(err)
	}
	if expected := expectedInstalledFiles(Plan{}); !expected[configRoot+"/ticket"] {
		t.Fatal("legacy Apply no longer requires ticket")
	}
	// A new boot may renumber DATA only with the same filesystem and inode.
	s.state.Device++
	if retired.verifyAfterRemoval(s, r.issuer) == nil {
		t.Fatal("same boot device change")
	}
	s.state.BootID = hiBootB
	s.boot = hiBootB
	s.sequence++
	if retired.verifyAfterRemoval(s, r.issuer) == nil {
		t.Fatal("previous invocation survived reboot")
	}
	s.sequence--
	s.invocation = strings.Repeat("3", 32)
	if retired.verifyAfterRemoval(s, r.issuer) == nil {
		t.Fatal("stale heartbeat from previous invocation")
	}
	s.sequence++
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal(err)
	}
	revoked := r.issuer
	revoked.NodeRevoked = true
	if retired.verifyAfterRemoval(s, revoked) == nil {
		t.Fatal("revocation ignored")
	}
	s.state.FilesystemUUID = hiUUIDB
	if retired.verifyAfterRemoval(s, r.issuer) == nil {
		t.Fatal("foreign filesystem")
	}
	s.state.FilesystemUUID = hiUUIDA
	for i := range s.files {
		s.files[i].Inode++
		if retired.verifyAfterRemoval(s, r.issuer) == nil {
			t.Fatal("replaced installed file", s.files[i].Path)
		}
		s.files[i].Inode--
	}
}

func TestTicketRetirementReplayAfterReboot(t *testing.T) {
	r, s := retirementReview(t)
	retired, err := r.confirmRestart(s, 11, r.issuer)
	if err != nil {
		t.Fatal(err)
	}
	s.installedSourceAbsent = true
	s.files = slices.DeleteFunc(s.files, func(f record) bool { return f.Path == configRoot+"/ticket" })
	first := s
	s.invocation = strings.Repeat("3", 32)
	s.sequence++
	s.state.Device++
	s.state.BootID = hiBootB
	s.boot = hiBootB
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal(err)
	}
	if err := retired.verifyAfterRemoval(first, r.issuer); !errors.Is(err, ErrRecoveryRequired) {
		t.Error("accepted a superseded heartbeat")
	}
	drift := s
	drift.state.Device++
	if err := retired.verifyAfterRemoval(drift, r.issuer); !errors.Is(err, ErrRecoveryRequired) {
		t.Error("accepted same-boot renumbering")
	}
	replay := s
	replay.state.BootID = hiBootA
	replay.boot = hiBootA
	replay.state.Device = first.state.Device
	replay.sequence++
	if err := retired.verifyAfterRemoval(replay, r.issuer); !errors.Is(err, ErrRecoveryRequired) {
		t.Error("accepted invocation across boots")
	}
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal("failed observation changed replay anchor", err)
	}
}

func TestTicketRetirementCannotReturnToPriorInvocationOrBoot(t *testing.T) {
	r, s := retirementReview(t)
	retired, err := r.confirmRestart(s, 11, r.issuer)
	if err != nil {
		t.Fatal(err)
	}
	s.files = slices.DeleteFunc(s.files, func(f record) bool { return f.Path == configRoot+"/ticket" })
	s.installedSourceAbsent = true
	initial := s
	s.invocation = strings.Repeat("3", 32)
	s.sequence++
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal(err)
	}
	refuse := func(old ticketRestart) {
		t.Helper()
		old.sequence = s.sequence + 1
		if err := retired.verifyAfterRemoval(old, r.issuer); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("accepted retired identity with an advancing heartbeat")
		}
		if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
			t.Fatal("rejected observation changed current identity", err)
		}
	}
	refuse(initial)
	s.boot, s.state.BootID = hiBootB, hiBootB
	s.invocation = strings.Repeat("4", 32)
	s.sequence++
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal(err)
	}
	initial.invocation = strings.Repeat("5", 32)
	refuse(initial)
	recycled := s
	recycled.invocation = strings.Repeat("3", 32)
	refuse(recycled)
	s.invocation = initial.invocation
	s.sequence++
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal("failed observation consumed a new invocation", err)
	}
}

func TestTicketRetirementRechecksIssuerBeforeRemoval(t *testing.T) {
	r, s := retirementReview(t)
	for name, change := range map[string]func(*enrollment.TicketReceipt){
		"revoked":               func(v *enrollment.TicketReceipt) { v.NodeRevoked = true },
		"different CSR":         func(v *enrollment.TicketReceipt) { v.CSRMatched = false },
		"different certificate": func(v *enrollment.TicketReceipt) { v.CertificateSHA256 = hash(nil) },
		"other ticket":          func(v *enrollment.TicketReceipt) { v.TicketID = s.node },
		"other node":            func(v *enrollment.TicketReceipt) { v.ReservedNodeID = r.issuer.TicketID },
		"different consumption": func(v *enrollment.TicketReceipt) { v.ConsumedAt = v.ConsumedAt.Add(time.Microsecond) },
		"different expiration":  func(v *enrollment.TicketReceipt) { v.ExpiresAt = v.ExpiresAt.Add(time.Microsecond) },
	} {
		t.Run(name, func(t *testing.T) {
			fresh := r.issuer
			change(&fresh)
			if _, err := r.confirmRestart(s, 11, fresh); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("changed issuer accepted")
			}
		})
	}
	same := r.issuer
	same.ExpiresAt, same.ConsumedAt = same.ExpiresAt.UTC(), same.ConsumedAt.UTC()
	if _, err := r.confirmRestart(s, 11, same); err != nil {
		t.Fatal("same instants rejected", err)
	}
}

func TestTicketRetirementLegacyStateRequiresLiveBoot(t *testing.T) {
	r, s := retirementReview(t)
	// Non-XFS state supplies no filesystem stamp. The live boot observation
	// must still distinguish an idempotent repeat from a different boot.
	r.before.State.BootID, r.before.State.FilesystemUUID = "", ""
	s.state = r.before.State
	retired, err := r.confirmRestart(s, 11, r.issuer)
	if err != nil {
		t.Fatal(err)
	}
	s.installedSourceAbsent = true
	s.files = slices.DeleteFunc(s.files, func(f record) bool { return f.Path == configRoot+"/ticket" })
	s.boot = hiBootB
	s.sequence++
	if retired.verifyAfterRemoval(s, r.issuer) == nil {
		t.Fatal("old invocation accepted on new boot")
	}
	s.invocation = strings.Repeat("3", 32)
	s.state.Device++
	if retired.verifyAfterRemoval(s, r.issuer) == nil {
		t.Fatal("unstamped renumbering accepted")
	}
	s.state.Device--
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal(err)
	}
	previous := slices.Clone(s.files)
	s.files[0].Inode++
	s.files = previous
	if err := retired.verifyAfterRemoval(s, r.issuer); err != nil {
		t.Fatal("caller changed saved replay evidence", err)
	}
}
