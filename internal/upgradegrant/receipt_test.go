package upgradegrant

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCompactJournalReceiptBytes(t *testing.T) {
	r := JournalReceipt{
		Binding: ReplayBinding{"from", "plan", "authorization"},
		Stages:  []string{"intent"}, LastStageSHA256: "last", Outcome: "rolled_back",
	}
	const want = `{"Binding":{"FromReceiptSHA256":"from","PlanSHA256":"plan","AuthorizationSHA256":"authorization"},"Stages":["intent"],"LastStageSHA256":"last","Outcome":"rolled_back"}`
	if raw, err := json.Marshal(r); err != nil || string(raw) != want || r.ValidCompletion() {
		t.Fatal("compact journal format changed", err)
	}
}

func fullReceipt() JournalReceipt {
	hash := func(c string) string { return strings.Repeat(c, 64) }
	r := JournalReceipt{
		Binding: ReplayBinding{hash("1"), hash("2"), hash("3")},
		Stages:  CompletedStages(), LastStageSHA256: hash("4"), Outcome: "completed",
		Completion: &Completion{
			Version: 1, Class: "ii", Ready: "not_claimed",
			FromManifestSHA256: hash("5"), ToManifestSHA256: hash("6"),
			FromGenerationSHA256: hash("7"), ToGenerationSHA256: hash("8"),
			Files: []ReceiptFile{
				{"/etc/shapebox-services/preflight.json", hash("9"), 1, 1, 0600, 0, 0},
				{"/etc/systemd/system/shapebox-helper.service", hash("a"), 1, 2, 0644, 0, 0},
				{"/etc/systemd/system/shapebox-network.service", hash("b"), 1, 3, 0644, 0, 0},
				{"/etc/systemd/system/shapebox-node.service", hash("c"), 1, 4, 0644, 0, 0},
				{"/opt/shapebox-services/releases/" + hash("d") + "/node-agent", hash("d"), 2, 1, 0555, 0, 0},
			},
		},
	}
	for i := range r.Stages {
		r.Completion.StageTimes = append(r.Completion.StageTimes, time.Unix(int64(i/2), 0).UTC())
	}
	return r
}

func TestJournalReceiptCompletion(t *testing.T) {
	for _, forwarding := range []bool{false, true} {
		r := fullReceipt()
		if !forwarding {
			files := r.Completion.Files
			r.Completion.Files = append(files[:2], files[3:]...)
		}
		raw, err := json.Marshal(r)
		var got JournalReceipt
		if err != nil || !bytes.Contains(raw, []byte(`"completion":{"version":1,"class":"ii","ready":"not_claimed"`)) ||
			json.Unmarshal(raw, &got) != nil || !got.ValidCompletion() {
			t.Fatal("invalid full receipt round trip", forwarding, err)
		}
	}
	for name, mutate := range map[string]func(*JournalReceipt){
		"compact":      func(r *JournalReceipt) { r.Completion = nil },
		"outcome":      func(r *JournalReceipt) { r.Outcome = "node_unverified" },
		"stage":        func(r *JournalReceipt) { r.Stages[0] = "completed" },
		"binding":      func(r *JournalReceipt) { r.Binding.PlanSHA256 = "" },
		"last":         func(r *JournalReceipt) { r.LastStageSHA256 = strings.Repeat("A", 64) },
		"version":      func(r *JournalReceipt) { r.Completion.Version++ },
		"class":        func(r *JournalReceipt) { r.Completion.Class = "i" },
		"ready":        func(r *JournalReceipt) { r.Completion.Ready = "ready" },
		"manifest":     func(r *JournalReceipt) { r.Completion.ToManifestSHA256 = r.Completion.FromManifestSHA256 },
		"generation":   func(r *JournalReceipt) { r.Completion.ToGenerationSHA256 = r.Completion.FromGenerationSHA256 },
		"missing_time": func(r *JournalReceipt) { r.Completion.StageTimes = r.Completion.StageTimes[1:] },
		"zero_time":    func(r *JournalReceipt) { r.Completion.StageTimes[0] = time.Time{} },
		"local": func(r *JournalReceipt) {
			r.Completion.StageTimes[0] = r.Completion.StageTimes[0].In(time.FixedZone("other", 0))
		},
		"reversed":  func(r *JournalReceipt) { r.Completion.StageTimes[0] = r.Completion.StageTimes[2] },
		"unknown":   func(r *JournalReceipt) { r.Completion.Files[2].Path = "/etc/shapebox-services/network.json" },
		"missing":   func(r *JournalReceipt) { r.Completion.Files = r.Completion.Files[1:] },
		"unsorted":  func(r *JournalReceipt) { f := r.Completion.Files; f[1], f[2] = f[2], f[1] },
		"duplicate": func(r *JournalReceipt) { r.Completion.Files[2].Path = r.Completion.Files[1].Path },
		"alias":     func(r *JournalReceipt) { r.Completion.Files[1].Inode = 1 },
		"device":    func(r *JournalReceipt) { r.Completion.Files[0].Device = 0 },
		"inode":     func(r *JournalReceipt) { r.Completion.Files[0].Inode = 0 },
		"uid":       func(r *JournalReceipt) { r.Completion.Files[0].UID++ },
		"gid":       func(r *JournalReceipt) { r.Completion.Files[1].GID++ },
		"mode":      func(r *JournalReceipt) { r.Completion.Files[0].Mode = 0644 },
		"hash":      func(r *JournalReceipt) { r.Completion.Files[2].SHA256 = "" },
		"release":   func(r *JournalReceipt) { r.Completion.Files[4].SHA256 = strings.Repeat("e", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			r := fullReceipt()
			mutate(&r)
			if r.ValidCompletion() {
				t.Fatal("accepted invalid completion")
			}
		})
	}
}
