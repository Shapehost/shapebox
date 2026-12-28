package upgradegrant

import (
	"regexp"
	"slices"
	"time"
)

// ReplayBinding and JournalReceipt describe the private offline journal.
// Field order and names are part of the receipt digest. This projection
// alone cannot establish that an upgrade was completed.
type ReplayBinding struct {
	FromReceiptSHA256, PlanSHA256, AuthorizationSHA256 string
}

type JournalReceipt struct {
	Binding         ReplayBinding
	Stages          []string
	LastStageSHA256 string
	Outcome         string
	Completion      *Completion `json:"completion,omitempty"`
}

// UnverifiedReceipt records the observed forward stages when admission may
// have reopened but node health remains unverified. ToGenerationSHA256
// identifies the helper generation from stage 1. This receipt cannot
// establish completion or authorize replay.
type UnverifiedReceipt struct {
	Binding         ReplayBinding
	Stages          []string
	LastStageSHA256 string
	Outcome         string
	Evidence        Completion `json:"evidence"`
}

// RollbackFailureReceipt records the restored service files and the
// retained staged agent. Only the original generation was verified.
type RollbackFailureReceipt UnverifiedReceipt

// CompletedStages returns a fresh slice in journal order.
func CompletedStages() []string {
	return []string{"intent", "staged", "admission_closed", "helper_quiescent",
		"helper_stopped", "swap_intent", "swapped", "helper_started", "helper_verified",
		"admission_reopen_intent", "node_started", "node_verified", "completed"}
}

// Completion holds class (ii) evidence. StageTimes corresponds positionally
// to the enclosing receipt's stages.
type Completion struct {
	Version              int           `json:"version"`
	Class                string        `json:"class"`
	Ready                string        `json:"ready"`
	FromManifestSHA256   string        `json:"from_manifest_sha256"`
	ToManifestSHA256     string        `json:"to_manifest_sha256"`
	FromGenerationSHA256 string        `json:"from_generation_sha256"`
	ToGenerationSHA256   string        `json:"to_generation_sha256"`
	StageTimes           []time.Time   `json:"stage_times"`
	Files                []ReceiptFile `json:"files"`
}

// ReceiptFile records the observed file with permission bits only.
type ReceiptFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

var receiptDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidCompletion checks the receipt's form. The caller must separately
// authenticate the history and compare the manifest, generations, stage
// times and exact changed files (including forwarding) with its evidence.
func (r JournalReceipt) ValidCompletion() bool {
	return r.Outcome == "completed" && slices.Equal(r.Stages, CompletedStages()) &&
		r.Completion.validEvidence(r.Binding, r.LastStageSHA256, len(r.Stages))
}

// Valid accepts only the exact prefix through admission_reopen_intent or
// node_started. The caller must independently verify the journal and evidence.
func (r UnverifiedReceipt) Valid() bool {
	n := len(r.Stages)
	return r.Outcome == "node_unverified" && (n == 10 || n == 11) &&
		slices.Equal(r.Stages, CompletedStages()[:n]) &&
		r.Evidence.validEvidence(r.Binding, r.LastStageSHA256, n)
}

// Valid requires rollback_intent immediately after swap_intent or
// helper_started. The caller must compare the files with the originals
// and the staged release before publishing the receipt.
func (r RollbackFailureReceipt) Valid() bool {
	n := len(r.Stages)
	return r.Outcome == "rollback_failed" && (n == 7 || n == 9) &&
		r.Stages[n-1] == "rollback_intent" && slices.Equal(r.Stages[:n-1], CompletedStages()[:n-1]) &&
		r.Evidence.ToGenerationSHA256 == "" &&
		r.Evidence.validCommonEvidence(r.Binding, r.LastStageSHA256, n)
}

func (c *Completion) validEvidence(binding ReplayBinding, lastStage string, stages int) bool {
	return c != nil && receiptDigest.MatchString(c.ToGenerationSHA256) &&
		c.FromGenerationSHA256 != c.ToGenerationSHA256 && c.validCommonEvidence(binding, lastStage, stages)
}

func (c *Completion) validCommonEvidence(binding ReplayBinding, lastStage string, stages int) bool {
	if c == nil || c.Version != 1 || c.Class != "ii" || c.Ready != "not_claimed" ||
		len(c.StageTimes) != stages || c.FromManifestSHA256 == c.ToManifestSHA256 {
		return false
	}
	for _, digest := range []string{binding.FromReceiptSHA256, binding.PlanSHA256,
		binding.AuthorizationSHA256, lastStage, c.FromManifestSHA256,
		c.ToManifestSHA256, c.FromGenerationSHA256} {
		if !receiptDigest.MatchString(digest) {
			return false
		}
	}
	for i, at := range c.StageTimes {
		if at.IsZero() || at.Location() != time.UTC || at.Year() < 1 || at.Year() > 9999 ||
			(i > 0 && at.Before(c.StageTimes[i-1])) {
			return false
		}
	}
	// The only optional replacement is the network unit on a forwarding
	// installation. Compare in lexical order without normalizing any path.
	files := c.Files
	if len(files) != 4 && len(files) != 5 {
		return false
	}
	for i, f := range files {
		if f.Device == 0 || f.Inode == 0 || f.UID != 0 || f.GID != 0 || !receiptDigest.MatchString(f.SHA256) {
			return false
		}
		for _, prior := range files[:i] {
			if prior.Device == f.Device && prior.Inode == f.Inode {
				return false
			}
		}
	}
	const units = "/etc/systemd/system/"
	last := files[len(files)-1]
	return files[0].Path == "/etc/shapebox-services/preflight.json" && files[0].Mode == 0600 &&
		files[1].Path == units+"shapebox-helper.service" && files[1].Mode == 0644 &&
		(len(files) == 4 || (files[2].Path == units+"shapebox-network.service" && files[2].Mode == 0644)) &&
		files[len(files)-2].Path == units+"shapebox-node.service" && files[len(files)-2].Mode == 0644 &&
		last.Path == "/opt/shapebox-services/releases/"+last.SHA256+"/node-agent" && last.Mode == 0555
}
