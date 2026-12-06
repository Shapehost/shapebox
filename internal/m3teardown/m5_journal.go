package m3teardown

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// m5JournalCommands is the order in which the G3 tool's journalling commands
// ran (preflight, plan-review and apply-verify write no journal line).
var m5JournalCommands = []string{"data-fs", "route-account", "cp-prepare", "cp-start", "node-prepare"}

func journalCommandsFor() []string {
	if m5() != nil {
		return m5JournalCommands
	}
	return journalCommands
}

// m5ExpectedJournal is the exact intent sequence of scripts/lab/m5_lab02_install.py
// (G3, #489/#494/#496): data-fs first (its first journal call creates the
// state directory and journals it), then route-account (no state directory
// line: it exists), cp-prepare and cp-start as the M3 tool, and node-prepare
// without the runtime root (data-fs created it as the mount point).
func m5ExpectedJournal() []JournalLine {
	s := m5()
	l := func(cmd, kind, target string, extra ...any) JournalLine {
		j := JournalLine{Command: cmd, Kind: kind, Target: target}
		if len(extra) > 0 {
			j.Extra = map[string]any{}
			for i := 0; i+1 < len(extra); i += 2 {
				j.Extra[extra[i].(string)] = extra[i+1]
			}
		}
		return j
	}
	d, r, n := "data-fs", "route-account", "node-prepare"
	data := labMount()
	cand := data + "/" + labCandidateRel()
	out := []JournalLine{
		l(d, "directory", InstallState),
		l(d, "directory", s.ImageDir),
		l(d, "file", s.Image, "allocation", "posix_fallocate", "bytes", float64(s.ImageBytes)),
		l(d, "mkfs", s.Image, "label", s.FSLabel, "options", "-K -m reflink=1,crc=1"),
		l(d, "loop", s.Image, "note", "losetup --find --show; device recorded in the next line"),
		l(d, "loop-device", s.LoopDevice, "backing", s.Image),
		l(d, "sysfs", discardSysfs(), "value", "0", "note", "no trim may punch holes into the fully allocated image"),
		l(d, "directory", data),
		l(d, "mount", data, "source", s.LoopDevice, "fstype", "xfs", "options", "prjquota"),
		l(d, "chmod", data, "mode", "0700", "owner", "0:0", "note", "root of the fresh filesystem"),
		l(d, "directory", data+"/linux-images"),
		l(d, "directory", cand),
		l(d, "file", cand+"/root.ext4"),
		l(d, "file", cand+"/data.ext4"),
		l(d, "file", InstallState+"/data-fs.json"),
	}
	// route-account journals /run/sshd only when it created it (ssh.service
	// inactive and the directory absent; RunSSHDFound: it was present).
	var route []JournalLine
	if selected.runSSHDCreated() {
		route = []JournalLine{l(r, "directory", RunSSHD)}
	}
	route = append(route,
		l(r, "account", ForwardUser, "group", ForwardUser),
		l(r, "directory", ForwardHome),
		l(r, "directory", ForwardHome+"/.ssh"),
		l(r, "file", ForwardHome+"/.ssh/authorized_keys"),
		l(r, "file", SSHDFragment))
	if selected.SSHActive {
		route = append(route, l(r, "reload", SSHUnit))
	}
	route = append(route, l(r, "file", InstallState+"/route-account.json"))
	out = append(out, route...)
	// cp-prepare and cp-start are the M3 tool's lines (same code in G3).
	for _, j := range m3ExpectedJournal() {
		if j.Command == "cp-prepare" || j.Command == "cp-start" {
			out = append(out, j)
		}
	}
	return append(out,
		l(n, "account", NodeUser, "uid", float64(NodeUID), "group", NodeUser, "gid", float64(NodeGID)),
		l(n, "directory", InputOpt),
		l(n, "file", InputOpt+"/node-agent"),
		l(n, "directory", data+"/workspace"),
		l(n, "file", data+"/"+FirecrackerName),
		l(n, "file", data+"/"+JailerName),
		l(n, "directory", InputEtc),
		l(n, "file", InputEtc+"/server-ca.pem"),
		l(n, "file", InputEtc+"/node-ca.pem"),
		l(n, "file", InputEtc+"/ticket"),
		l(n, "removed", ticketSourceMarker),
		l(n, "file", InputEtc+"/node.json"),
		l(n, "file", InputEtc+"/preflight.json"),
		l(n, "file", InputEtc+"/runtime-trust.json"),
		l(n, "file", InputEtc+"/smoke-profile.json"),
		l(n, "file", InputEtc+"/services.json"),
		l(n, "file", InstallState+"/node-prepare.json"),
	)
}

// RetirementPolicy is the G2 helper retirement policy, declared field by
// field so a strict decoder refuses any other key.
type RetirementPolicy struct {
	Version                    int    `json:"version"`
	HistoricalHelperSHA256     string `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string `json:"historical_provenance_sha256"`
	HistoricalHelperPath       string `json:"historical_helper_path"`
	Contract                   string `json:"contract"`
}

const retirementContract = "current-qualified-helper-before-start-v1"

// expectedRetirementPolicy is what G3 writes and G2 installs: version 2,
// release A's node-agent at its content-addressed release path.
func expectedRetirementPolicy() RetirementPolicy {
	return RetirementPolicy{Version: 2, HistoricalHelperSHA256: m5().HelperA, HistoricalHelperPath: helperAExe(), Contract: retirementContract}
}

// m5DataFSReceipt is the G3 data-fs receipt, every key declared.
type m5DataFSReceipt struct {
	LoopDevice              string            `json:"loop_device"`
	MountID                 string            `json:"mount_id"`
	SuperOptions            []string          `json:"super_options"`
	Image                   string            `json:"image"`
	ImageBytes              int64             `json:"image_bytes"`
	BootID                  string            `json:"boot_id"`
	Label                   string            `json:"label"`
	Mkfs                    string            `json:"mkfs"`
	Persistent              bool              `json:"persistent"`
	FstabEntry              bool              `json:"fstab_entry"`
	DiscardMaxBytes         int               `json:"discard_max_bytes"`
	DataDir                 string            `json:"data_dir"`
	Workspace               string            `json:"workspace"`
	ProjectQuota            string            `json:"project_quota"`
	SourceCandidate         string            `json:"source_candidate"`
	CandidateManifestSHA256 string            `json:"candidate_manifest_sha256"`
	LabImages               map[string]string `json:"lab_images"`
	NeedMiB                 int64             `json:"need_mib"`
	FreeBytesAfterImages    int64             `json:"free_bytes_after_images"`
	ImageFilesystem         struct {
		MountPoint string `json:"mount_point"`
		MountID    string `json:"mount_id"`
		Device     string `json:"device"`
		Source     string `json:"source"`
		FSType     string `json:"fstype"`
	} `json:"image_filesystem"`
	DataXFSFreeBytesBefore int64  `json:"data_xfs_free_bytes_before"`
	Journal                string `json:"journal"`
}

// m5NodePrepare is the G3 node-prepare receipt's M5 keys, read strictly
// (every key the tool writes is declared; resume_retirement_policy too).
type m5NodePrepare struct {
	Account             json.RawMessage   `json:"account"`
	ReservedNodeID      string            `json:"reserved_node_id"`
	Candidate           string            `json:"candidate"`
	LabImages           string            `json:"lab_images"`
	RootSHA256          string            `json:"root_sha256"`
	DataSHA256          string            `json:"data_sha256"`
	GuestAgentSHA256    string            `json:"guest_agent_sha256"`
	NodeAgentSHA256     string            `json:"node_agent_sha256"`
	ShapeSHA256         string            `json:"shape_sha256"`
	RelayProjectPercent int               `json:"relay_project_percent"`
	ResourceEnvelope    bool              `json:"resource_envelope"`
	RetirementPolicy    *RetirementPolicy `json:"resume_retirement_policy"`
	Capacity            json.RawMessage   `json:"capacity"`
	Reserve             json.RawMessage   `json:"qualification_reserve"`
	CPNodeCapacity      json.RawMessage   `json:"cp_node_capacity"`
	CPProjectQuota      json.RawMessage   `json:"cp_project_quota"`
	CPTemplate          json.RawMessage   `json:"cp_template"`
	QualificationFit    json.RawMessage   `json:"qualification_fit_mib"`
	Chain               json.RawMessage   `json:"chain"`
	ChainPeakMiB        int               `json:"chain_peak_mib"`
	DataDir             string            `json:"data_dir"`
	Workspace           string            `json:"workspace"`
	DataFS              json.RawMessage   `json:"data_fs"`
	DataFSReceiptSHA256 string            `json:"data_fs_receipt_sha256"`
	Inputs              map[string]string `json:"inputs"`
	TicketCopied        bool              `json:"ticket_copied"`
	TicketSourceRemoved string            `json:"ticket_source_removed"`
	TicketDigest        bool              `json:"ticket_digest_recorded"`
	EnableService       bool              `json:"enable_service"`
	Next                string            `json:"next"`
	Journal             string            `json:"journal"`
}

// m5ShapeSHA256 is the minimal profile's shape digest (runbook D, 0881026e…).
const m5ShapeSHA256 = "0881026eb8e87a5595f6368f9b9a7d19bbda69e117e38999cdffbd4535ac44c1"

// m5ChainPeakMiB is G3's CHAIN_DISK_MIB for the minimal profile.
const m5ChainPeakMiB = 25472

func strictDecode(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// m5CheckReceipts binds the two M5-only receipts strictly. dataFS and node
// are the raw bytes of data-fs.json and node-prepare.json, dataFSSHA the
// former's hash (node-prepare records it).
func m5CheckReceipts(dataFS, node []byte, dataFSSHA string) (*m5DataFSReceipt, error) {
	s := m5()
	var d m5DataFSReceipt
	if err := strictDecode(dataFS, &d); err != nil {
		return nil, fmt.Errorf("data-fs receipt: %w", err)
	}
	cand := labMount() + "/" + labCandidateRel()
	wantImages := map[string]string{cand + "/root.ext4": s.RootSHA256, cand + "/data.ext4": s.DataSHA256}
	if d.LoopDevice != s.LoopDevice || d.Image != s.Image || d.ImageBytes != s.ImageBytes || d.BootID != BootID || d.Label != s.FSLabel || d.Mkfs != "-K -m reflink=1,crc=1" ||
		d.Persistent || d.FstabEntry || d.DiscardMaxBytes != 0 || d.DataDir != labMount() || d.Workspace != labMount()+"/workspace" ||
		d.SourceCandidate != m5Candidate() || !reflect.DeepEqual(d.LabImages, wantImages) || d.Journal != InstallJournal ||
		d.ImageFilesystem.MountPoint != DataRoot || d.ImageFilesystem.Source != s.SharedSource || d.ImageFilesystem.FSType != "xfs" ||
		!strings.Contains(strings.Join(d.SuperOptions, ","), "prjquota") || d.MountID != s.LabMountID ||
		d.ImageFilesystem.MountID != s.DataMountID || d.ImageFilesystem.Device != s.DataDevice {
		return nil, errors.New("data-fs receipt differs from the installation")
	}
	var n m5NodePrepare
	if err := strictDecode(node, &n); err != nil {
		return nil, fmt.Errorf("node-prepare receipt: %w", err)
	}
	if n.Candidate != s.CandidateName || n.LabImages != cand || n.RootSHA256 != s.RootSHA256 || n.DataSHA256 != s.DataSHA256 || n.NodeAgentSHA256 != s.HelperA ||
		n.ShapeSHA256 != m5ShapeSHA256 || !n.ResourceEnvelope || n.RetirementPolicy == nil || *n.RetirementPolicy != expectedRetirementPolicy() ||
		n.ChainPeakMiB != m5ChainPeakMiB || n.DataDir != labMount() || n.Workspace != labMount()+"/workspace" || n.DataFSReceiptSHA256 != dataFSSHA ||
		!n.TicketCopied || n.TicketDigest || n.EnableService || n.Journal != InstallJournal {
		return nil, errors.New("node-prepare receipt differs from the M5 installation")
	}
	return &d, nil
}

// m5Completion is the installer's complete.json (internal/serviceinstall
// completion), every key declared: G2's resume_retirement_policy included,
// so a receipt without it, or with any other key, refuses.
type m5Completion struct {
	Version     int                `json:"version"`
	PlanDigest  string             `json:"plan_sha256"`
	Files       []m5CompletionFile `json:"files"`
	State       m5CompletionFile   `json:"state"`
	MountTarget m5CompletionFile   `json:"mount_target"`
	Policy      *RetirementPolicy  `json:"resume_retirement_policy"`
}

type m5CompletionFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	Mode   uint32 `json:"mode"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

// m5HelperConfig is the installed helper.json (serviceinstall
// generatedHelperConfig for the M5 plan), every key declared.
type m5HelperConfig struct {
	SocketPath           string            `json:"socket_path"`
	AllowedUID           uint32            `json:"allowed_uid"`
	SocketGID            uint32            `json:"socket_gid"`
	PreflightConfigFile  string            `json:"preflight_config_file"`
	SmokeProfileFile     string            `json:"smoke_profile_file"`
	RuntimeTrustFile     string            `json:"runtime_trust_file"`
	RuntimeCapacity      json.RawMessage   `json:"runtime_capacity"`
	QualificationReserve json.RawMessage   `json:"qualification_reserve"`
	ResourcePolicy       json.RawMessage   `json:"resource_policy"`
	RetirementPolicy     *RetirementPolicy `json:"resume_retirement_policy"`
}

func checkM5HelperConfig(raw []byte) error {
	var h m5HelperConfig
	if err := strictDecode(raw, &h); err != nil {
		return fmt.Errorf("helper configuration: %w", err)
	}
	if h.SocketPath != HelperRuntimeDir+"/helper.sock" || h.AllowedUID != NodeUID || h.SocketGID != NodeGID || h.PreflightConfigFile != ConfigRoot+"/preflight.json" ||
		h.SmokeProfileFile != HelperSmokeProfile || h.RuntimeTrustFile != ConfigRoot+"/runtime-trust.json" || len(h.RuntimeCapacity) == 0 || len(h.QualificationReserve) == 0 ||
		len(h.ResourcePolicy) == 0 || h.RetirementPolicy == nil || *h.RetirementPolicy != expectedRetirementPolicy() {
		return errors.New("helper configuration is not the M5 installation's (envelope, capacity, reserve and v2 retirement policy)")
	}
	return nil
}
