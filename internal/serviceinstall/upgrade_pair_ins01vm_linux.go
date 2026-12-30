//go:build linux && integration && ins01vm

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

const (
	ins01PairDir = "/root/ins01vm/pair"
	ins01R1      = "v0.0.0-ci"
	ins01R2      = "v0.0.0-ci.2"
)

type ins01ReleasePins struct {
	Agent     string `json:"agent_sha256"`
	Archive   string `json:"archive_sha256"`
	Compat    string `json:"compat_sha256"`
	Manifest  string `json:"manifest_sha256"`
	Signature string `json:"signature_sha256"`
	Source    string `json:"source_commit"`
}

type ins01PairReview struct {
	CPRelease        string           `json:"cp_release"`
	CPSchemaVersion  int              `json:"cp_schema_version"`
	MinSecurityEpoch int              `json:"min_security_epoch"`
	PreviousRelease  string           `json:"previous_release"`
	Publisher        string           `json:"publisher"`
	R1               ins01ReleasePins `json:"r1"`
	R2               ins01ReleasePins `json:"r2"`
}

type ins01PairInput struct {
	stamp upgradeJournalStamp
	body  string
}

func ins01PairBase(version string) string { return "shapebox-" + version + "-linux-amd64" }

// Capture identities on each side of the path-based release verifier. Only
// read small plan and form bytes here. The VM must exclude other writers.
func readINS01PairInputs(p Plan, planPath string) (map[string]ins01PairInput, error) {
	if rootPath(ins01PairDir, true) != nil {
		return nil, ErrRecoveryRequired
	}
	dir, err := os.Open(ins01PairDir)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer dir.Close()
	parent, ok := ownerDirectoryStamp(dir)
	names, err := journalNames(dir, 8)
	if !ok || err != nil || len(names) != 8 {
		return nil, ErrRecoveryRequired
	}
	inputs := map[string]ins01PairInput{ins01PairDir: {stamp: parent}}
	files := []string{"publisher.pem"}
	for _, version := range []string{ins01R1, ins01R2} {
		base := ins01PairBase(version)
		files = append(files, base+".manifest.json", base+".manifest.sig", base+".tar.gz")
	}
	for _, name := range files {
		var st unix.Stat_t
		if unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 ||
			uint64(st.Dev) != parent.Dev || st.Size <= 0 || st.Size > release.MaxArchiveBytes {
			return nil, ErrRecoveryRequired
		}
		inputs[ins01PairDir+"/"+name] = ins01PairInput{stamp: interruptedStamp(st)}
	}
	read := func(path string, mode uint32) bool {
		if _, exists := inputs[path]; exists || !safePathText(path) || rootPath(path, false) != nil {
			return false
		}
		parent, err := os.Open(filepath.Dir(path))
		if err != nil {
			return false
		}
		defer parent.Close()
		file, stamp, err := readUpgradeForm(int(parent.Fd()), filepath.Base(path), mode)
		if err != nil || !rollbackRootMatches(parent, filepath.Dir(path)) {
			return false
		}
		inputs[path] = ins01PairInput{stamp, file.body}
		return true
	}
	if !read(ins01PairDir+"/review.json", 0600) || !read(planPath, 0600) ||
		!read(p.HelperPreflight.Path, 0600) || !read(configRoot+"/preflight.json", 0600) {
		return nil, ErrRecoveryRequired
	}
	for _, unit := range installationUnits(p) {
		if !read(unitPath(unit), 0644) {
			return nil, ErrRecoveryRequired
		}
	}
	final, ok := ownerDirectoryStamp(dir)
	if !ok || final != parent {
		return nil, ErrRecoveryRequired
	}
	return inputs, nil
}

// CheckINS01VMSignedPair compares two test releases and a read-only projection.
// It neither authorizes a transition nor proves that the candidate can run.
func CheckINS01VMSignedPair(ctx context.Context, p Plan, planPath, pin string) (string, error) {
	plan, err := PlanFileBytes(p)
	if err != nil || upgradeReviewExpired(ctx) || os.Geteuid() != 0 || p.Snapshot.Architecture != "amd64" || p.Forwarding != nil || !validHash(pin) {
		return "preflight", ErrRecoveryRequired
	}
	inputs, err := readINS01PairInputs(p, planPath)
	if err != nil || inputs[planPath].body != string(plan) {
		return "inputs", ErrRecoveryRequired
	}
	raw := inputs[ins01PairDir+"/review.json"].body
	var review ins01PairReview
	if hash([]byte(raw)) != pin {
		return "pair-pin", ErrRecoveryRequired
	}
	if !strings.HasSuffix(raw, "\n") || !canonicalUpgradeRecord(strings.TrimSuffix(raw, "\n"), &review) ||
		review.CPRelease != ins01R2 || review.PreviousRelease != ins01R1 || !release.ValidUpgradeWindow(review.CPRelease, review.PreviousRelease) ||
		review.CPSchemaVersion != 118 || review.MinSecurityEpoch != 0 || review.R1.Agent != p.Agent.SHA256 ||
		review.R1.Agent == review.R2.Agent || review.R1.Source == review.R2.Source {
		return "review", ErrRecoveryRequired
	}
	pub, err := release.ReadTrustedKey(ins01PairDir + "/publisher.pem")
	if err != nil || release.KeyID(pub) != review.Publisher {
		return "publisher", ErrRecoveryRequired
	}
	verify := func(version string, want ins01ReleasePins) (release.Manifest, release.Entry, bool) {
		if len(want.Source) != 40 || !validHash(want.Archive) {
			return release.Manifest{}, release.Entry{}, false
		}
		base := ins01PairDir + "/" + ins01PairBase(version)
		m, compat, digests, err := release.VerifyWithDigests(ctx, base+".manifest.json", base+".manifest.sig", base+".tar.gz", pub, release.Expectation{
			Version: version, OS: "linux", Arch: "amd64", MinSecurityEpoch: review.MinSecurityEpoch,
			ExpectedSourceCommit: want.Source, ExpectedArchiveSHA256: want.Archive,
		})
		agent, ok := release.UpgradeNodeAgent(m, compat, review.CPSchemaVersion)
		if err != nil || !ok || compat == nil || compat.Record.Version != 2 || compat.Epoch() != review.MinSecurityEpoch ||
			compat.Record.CPMinSchemaVersion != review.CPSchemaVersion || !compat.Record.HelperStartWritesState {
			return release.Manifest{}, release.Entry{}, false
		}
		got := ins01ReleasePins{
			Agent: agent.SHA256, Archive: m.Archive.SHA256, Compat: compat.SHA256,
			Manifest: digests.ManifestSHA256, Signature: digests.SignatureSHA256, Source: m.SourceCommit,
		}
		return m, agent, got == want
	}
	r1, current, ok := verify(review.PreviousRelease, review.R1)
	if !ok || current.Size != installedUpgradeAgentSize(p) {
		return "current", ErrRecoveryRequired
	}
	r2, candidate, ok := verify(review.CPRelease, review.R2)
	if !ok {
		return "candidate", ErrRecoveryRequired
	}
	// Change one independently reviewed R2 pin at a time in memory.
	wrongSource, wrongArchive := review.R2, review.R2
	wrongSource.Source, wrongArchive.Archive = review.R1.Source, review.R1.Archive
	for _, wrong := range []ins01ReleasePins{wrongSource, wrongArchive} {
		if _, _, accepted := verify(review.CPRelease, wrong); accepted || upgradeReviewExpired(ctx) {
			return "mismatch", ErrRecoveryRequired
		}
	}
	target, ok := upgradedPlan(p, r2)
	if !ok || target.Digest == p.Digest || target.Agent.SHA256 != candidate.SHA256 || installedUpgradeAgentSize(target) != candidate.Size {
		return "target-plan", ErrRecoveryRequired
	}
	back, ok := upgradedPlan(target, r1)
	restored, err := PlanFileBytes(back)
	if !ok || err != nil || !bytes.Equal(plan, restored) || ValidatePlan(p) != nil {
		return "reverse-plan", ErrRecoveryRequired
	}
	// Only the self digest and installed executable path should change.
	match := func(path string, before, after []byte) bool {
		return inputs[path].body == string(before) && !bytes.Equal(before, after) &&
			bytes.Equal(bytes.ReplaceAll(before, []byte(current.SHA256), []byte(candidate.SHA256)), after)
	}
	from, to, ok := upgradedPreflights(p, target, upgradeInitialInstall{
		Plan: string(plan), HelperPreflight: inputs[p.HelperPreflight.Path].body,
	})
	if !ok || !match(configRoot+"/preflight.json", from, to) {
		return "preflight-files", ErrRecoveryRequired
	}
	for _, unit := range installationUnits(p) {
		path := unitPath(unit)
		before, oldOK := InstalledFileBytes(p, path)
		after, newOK := InstalledFileBytes(target, path)
		if !oldOK || !newOK || !match(path, before, after) {
			return "unit-files", ErrRecoveryRequired
		}
	}
	final, err := readINS01PairInputs(p, planPath)
	if err != nil || !reflect.DeepEqual(inputs, final) || upgradeReviewExpired(ctx) {
		return "final-read", ErrRecoveryRequired
	}
	return "", nil
}
