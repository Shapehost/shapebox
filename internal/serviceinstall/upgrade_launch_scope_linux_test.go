package serviceinstall

import (
	"testing"
	"time"
)

// Use installedLaunchScope(launchScopeFixture(t, false)) for a fresh signed
// proposal without forwarding. The fixture boot is synthetic.
func launchScopeFixture(t *testing.T, forwarding bool) (reviewed, plan, observation string, forward time.Time) {
	t.Helper()
	return launchScopeBootFixture(t, forwarding, hiBootA)
}

const admissionFixtureCA = "fixture node CA"

// The supervised pipe probe binds the real boot before signing.
func launchScopeBootFixture(t *testing.T, forwarding bool, boot string) (reviewed, plan, observation string, forward time.Time) {
	t.Helper()
	return launchScopeRecoveryFixture(t, forwarding, boot, false)
}

func launchScopeRecoveryFixture(t *testing.T, forwarding bool, boot string, writer bool) (reviewed, plan, observation string, forward time.Time) {
	t.Helper()
	return launchScopeStartupFixture(t, forwarding, boot, writer, false)
}

func launchScopeStartupFixture(t *testing.T, forwarding bool, boot string, writer, enabled bool) (reviewed, plan, observation string, forward time.Time) {
	t.Helper()
	f := newUpgradeFixture(t)
	if writer {
		f.e.Compat.Record.HelperStartWritesState = true
		archiveUpgrade(t, f, "new")
		f.b.AcknowledgeNoAutomaticRollback = true
	}
	f.e.Installed.Snapshot.BootID, f.e.Host.BootID, f.e.Generation.BootID = boot, boot, boot
	now := time.Now().UTC().Truncate(time.Second)
	p := &f.e.Installed
	p.NodeCA.SHA256 = hash([]byte(admissionFixtureCA))
	p.Config.ResourceEnvelope = false
	p.Config.Installer.EnableService = enabled
	if enabled {
		p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
	}
	p.Snapshot.DataDevice = 7
	if forwarding {
		p.Config.ManagedIPv4Forwarding = true
		p.Forwarding = &ForwardingPlan{Before: forwardingFixture(), Unit: networkUnit(*p)}
		p.Forwarding.Before.BootID = f.e.Host.BootID
	}
	*p = sealFixture(*p)
	p.CreatedAt, p.Snapshot.ObservedAt = now.Add(-time.Hour), now.Add(-time.Hour)
	p.Digest = planHash(*p)
	f.e.Host.DataDevice, f.e.Host.ObservedAt = p.Snapshot.DataDevice, now
	f.e.CertificateExpires = now.Add(time.Hour)
	f.e.Generation.ResourceEnvelope = nil
	f.b.FromPlanSHA256, f.b.GenerationSHA256 = p.Digest, f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	f.a.IssuedAt, f.a.ExpiresAt = now, now.Add(30*time.Minute)
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("invalid fixture grant")
	}
	plan = string(upgradeJSON(t, upgradeJournalPlan{1, f.b, auth}))
	return hash([]byte(plan)), plan, string(upgradeJSON(t, f.e)), now.Add(time.Minute)
}

func TestInstalledLaunchRefusesAutostart(t *testing.T) {
	for _, forwarding := range []bool{false, true} {
		reviewed, plan, observation, forward := launchScopeStartupFixture(t, forwarding, hiBootA, false, true)
		var e upgradePlanEvidence
		journalOK(t, decode([]byte(observation), &e))
		o := stageObserver{reviewed: reviewed, evidence: e}
		if !e.Installed.Config.Installer.EnableService || !o.acceptsProposal(plan, e.NodeID, time.Now()) {
			t.Fatal("enabled fixture must be a valid signed proposal")
		}
		if got, err := installedLaunchScope(reviewed, plan, observation, forward); err != ErrRecoveryRequired || got != (upgradeLaunchScope{}) {
			t.Fatal("derived an installed launch from an enabled installation")
		}
	}
}

func TestWriterReviewDoesNotAllowInstalledLaunch(t *testing.T) {
	reviewed, plan, observation, forward := launchScopeRecoveryFixture(t, false, hiBootA, true)
	var e upgradePlanEvidence
	journalOK(t, decode([]byte(observation), &e))
	o := stageObserver{reviewed: reviewed, evidence: e}
	if !o.acceptsProposal(plan, e.NodeID, time.Now()) {
		t.Fatal("invalid writer proposal fixture")
	}
	if got, err := installedLaunchScope(reviewed, plan, observation, forward); err != ErrRecoveryRequired || got != (upgradeLaunchScope{}) {
		t.Fatal("operator review enabled an installed writer", err)
	}
}

func TestInstalledLaunchScope(t *testing.T) {
	for _, forwarding := range []bool{false, true} {
		reviewed, plan, observation, forward := launchScopeFixture(t, forwarding)
		var e upgradePlanEvidence
		journalOK(t, decode([]byte(observation), &e))
		units := [3]string{helperUnitName, nodeUnitName}
		if forwarding {
			units = [3]string{networkUnitName, helperUnitName, nodeUnitName}
		}
		want := upgradeLaunchScope{
			reviewed: reviewed, boot: e.Host.BootID, installation: e.Installed.Digest, node: e.NodeID,
			generation: e.Generation.SHA256(), dataDir: e.Host.DataDir, data: e.Host.DataIdentity(),
			observation: hash([]byte(observation)), units: units, forward: forward, until: forward.Add(upgradeCleanupGrace),
		}
		got, err := installedLaunchScope(reviewed, plan, observation, forward)
		if err != nil || got != want {
			t.Fatal("incorrect launch scope", forwarding, err)
		}
		e.Host.ObservedAt = e.Host.ObservedAt.Add(-time.Second)
		changed, err := installedLaunchScope(reviewed, plan, string(upgradeJSON(t, e)), forward)
		if err != nil || changed == got {
			t.Fatal("observation change did not change scope", err)
		}
		refuse := func(digest, body, raw string, deadline time.Time) {
			t.Helper()
			if got, err := installedLaunchScope(digest, body, raw, deadline); err != ErrRecoveryRequired || got != (upgradeLaunchScope{}) {
				t.Fatal("unexpected launch authority")
			}
		}
		refuse(hash(nil), plan, observation, forward)
		refuse(hash([]byte(plan+" ")), plan+" ", observation, forward)
		refuse(reviewed, plan, observation+" ", forward)
		refuse(reviewed, plan, observation, time.Now())
		unsafe := e
		unsafe.DataFloor = e.Manifest.Version
		refuse(reviewed, plan, string(upgradeJSON(t, unsafe)), forward)
		e.Host.DataInode++
		refuse(reviewed, plan, string(upgradeJSON(t, e)), forward)
	}
}
