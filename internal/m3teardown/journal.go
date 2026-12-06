package m3teardown

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// JournalLine is one intent line of the install tool's journal.jsonl. Time
// is checked separately; Extra holds every other key.
type JournalLine struct {
	Command string         `json:"command"`
	Kind    string         `json:"kind"`
	Target  string         `json:"target"`
	Extra   map[string]any `json:"extra,omitempty"`
}

// ticketSourceMarker stands for the uploaded ticket path, which the install
// report does not record; plan binds the observed value and requires it gone.
const ticketSourceMarker = "<uploaded-ticket>"

// ExpectedJournal is the exact intent sequence that the reviewed install tool
// writes for the selected installation: route-account, cp-prepare, cp-start
// and node-prepare. Every line precedes its host change. The two tool
// revisions (6754ca3c… and f18bcf15…) journal the same way; only
// route-account depends on the host: with ssh.service inactive (18 November)
// it creates /run/sshd before anything else and does not reload ssh, with
// ssh.service active (19 November) it creates no directory and journals the
// reload after writing the fragment.
func ExpectedJournal() []JournalLine {
	if m5() != nil {
		return m5ExpectedJournal()
	}
	return m3ExpectedJournal()
}

// m3ExpectedJournal is the M3 tool's sequence (r2, r3).
func m3ExpectedJournal() []JournalLine {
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
	r, c, s, n := "route-account", "cp-prepare", "cp-start", "node-prepare"
	route := []JournalLine{
		l(r, "directory", InstallState),
		l(r, "directory", RunSSHD),
		l(r, "account", ForwardUser, "group", ForwardUser),
		l(r, "directory", ForwardHome),
		l(r, "directory", ForwardHome+"/.ssh"),
		l(r, "file", ForwardHome+"/.ssh/authorized_keys"),
		l(r, "file", SSHDFragment),
		l(r, "file", InstallState+"/route-account.json"),
	}
	if selected.SSHActive {
		route = []JournalLine{
			l(r, "directory", InstallState),
			l(r, "account", ForwardUser, "group", ForwardUser),
			l(r, "directory", ForwardHome),
			l(r, "directory", ForwardHome+"/.ssh"),
			l(r, "file", ForwardHome+"/.ssh/authorized_keys"),
			l(r, "file", SSHDFragment),
			l(r, "reload", SSHUnit),
			l(r, "file", InstallState+"/route-account.json"),
		}
	}
	return append(route, []JournalLine{

		l(c, "account", CPUser, "group", CPUser),
		l(c, "directory", CPOpt),
		l(c, "directory", CPOpt+"/bin"),
		l(c, "file", ControlPlaneExe),
		l(c, "file", VMCTL),
		l(c, "directory", CPEtc),
		l(c, "directory", CPPriv),
		l(c, "postgres-role", DatabaseRole),
		l(c, "postgres-database", DatabaseName),
		l(c, "file", CPPriv+"/database-url"),
		l(c, "directory", CADir),
		l(c, "file", CADir+"/ca-key.pem", "creator", "openssl"),
		l(c, "file", CADir+"/ca.pem", "creator", "openssl"),
		l(c, "file", CADir+"/server-key.pem", "creator", "openssl"),
		l(c, "file", CADir+"/server.csr", "creator", "openssl"),
		l(c, "file", CADir+"/server.pem", "creator", "openssl"),
		l(c, "file", CADir+"/server.ext"),
		l(c, "file", CPPriv+"/server.pem"),
		l(c, "file", CPPriv+"/server-key.pem"),
		l(c, "removed", CADir+"/server-key.pem"),
		l(c, "file", CPEtc+"/server-ca.pem"),
		l(c, "directory", CPPriv+"/node-ca", "creator", "vmctl node-ca-init"),
		l(c, "file", CPPriv+"/execution.key", "creator", "vmctl execution-key-init"),
		l(c, "file", CPEtc+"/node-ca.pem"),
		l(c, "file", CPConfig),
		l(c, "file", UnitDir+"/"+CPUnit),
		l(c, "file", InstallState+"/cp-prepare.json"),

		l(s, "file", CPPriv+"/bootstrap.token", "creator", "vmctl bootstrap", "note", "also applies migrations to the fresh database"),
		l(s, "enable", CPUnit, "link", WantsDir+"/"+CPUnit),
		l(s, "start", CPUnit),
		l(s, "file", InstallState+"/cp-start.json"),

		l(n, "account", NodeUser, "uid", float64(NodeUID), "group", NodeUser, "gid", float64(NodeGID)),
		l(n, "directory", InputOpt),
		l(n, "file", InputOpt+"/node-agent"),
		l(n, "directory", RuntimeRoot),
		l(n, "directory", RuntimeRoot+"/workspace"),
		l(n, "file", RuntimeRoot+"/"+FirecrackerName),
		l(n, "file", RuntimeRoot+"/"+JailerName),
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
	}...)
}

// journalCommands is the order in which the install tool's journalling
// commands ran (preflight writes no journal line).
var journalCommands = []string{"route-account", "cp-prepare", "cp-start", "node-prepare"}

// commandWindow is the accepted time range of one command's journal lines:
// the installation window, narrowed, when the installation recorded each
// command's start (the guest clock printed just before the tool ran), to the
// command's own start up to the next command's start (the last command: up to
// the end of the window). ok is false for an unknown command.
func commandWindow(command string) (from, to time.Time, ok bool) {
	from, to = journalWindow()
	if len(selected.CommandStarts) == 0 {
		for _, c := range journalCommandsFor() {
			if c == command {
				return from, to, true
			}
		}
		return from, to, false
	}
	at := func(clock string) (time.Time, bool) {
		t, err := time.Parse("2006-01-02T15:04:05", selected.Day+"T"+clock)
		return t, err == nil
	}
	commands := journalCommandsFor()
	for i, c := range commands {
		if c != command {
			continue
		}
		start, ok1 := at(selected.CommandStarts[c])
		end, ok2 := to, true
		if i+1 < len(commands) {
			end, ok2 = at(selected.CommandStarts[commands[i+1]])
		}
		if !ok1 || !ok2 || start.Before(from) || end.After(to) || end.Before(start) {
			return to, from, false // an inconsistent record accepts nothing
		}
		return start, end, true
	}
	return to, from, false
}

// toolJournalLine is the exact byte form of one journal line as the install
// tool writes it: Python's json.dumps(entry, sort_keys=True) without the
// newline, so keys sorted, ", " and ": " separators, integers as integers and
// ASCII only (a non-ASCII or control character never round-trips, which fails
// closed). Requiring it leaves a journal no freedom beyond its timestamps: a
// reordered, re-spaced or duplicated key, or an integer written as a float,
// changes the bytes. Only string and integer values occur.
func toolJournalLine(m map[string]any) ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	str := func(s string) ([]byte, error) {
		for i := 0; i < len(s); i++ {
			if c := s[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
				return nil, errors.New("journal string needs escaping")
			}
		}
		return []byte(`"` + s + `"`), nil
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		kb, err := str(k)
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteString(": ")
		switch v := m[k].(type) {
		case string:
			vb, err := str(v)
			if err != nil {
				return nil, err
			}
			b.Write(vb)
		case json.Number:
			n, err := strconv.ParseInt(string(v), 10, 64)
			if err != nil {
				return nil, errors.New("journal number is not an integer")
			}
			b.WriteString(strconv.FormatInt(n, 10))
		case float64:
			if v != math.Trunc(v) || math.Abs(v) > 1<<53 {
				return nil, errors.New("journal number is not an integer")
			}
			b.WriteString(strconv.FormatInt(int64(v), 10))
		default:
			return nil, fmt.Errorf("journal value of type %T", v)
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// journalWindow is the accepted time range of the install journal: the
// installation day, or the recorded installation window within it.
func journalWindow() (time.Time, time.Time) {
	day, _ := time.Parse("2006-01-02", selected.Day)
	from, to := day, day.Add(24*time.Hour-time.Second)
	if selected.JournalFrom != "" {
		f, err1 := time.Parse("2006-01-02T15:04:05", selected.Day+"T"+selected.JournalFrom)
		t, err2 := time.Parse("2006-01-02T15:04:05", selected.Day+"T"+selected.JournalTo)
		if err1 != nil || err2 != nil {
			return to, from // an unparsable window accepts nothing
		}
		from, to = f, t
	}
	return from, to
}

// JournalBinding is what plan records from the install journal.
type JournalBinding struct {
	SHA256       string `json:"sha256"`
	Lines        int    `json:"lines"`
	TicketSource string `json:"ticket_source"`
	First        string `json:"first_time"`
	Last         string `json:"last_time"`
}

// checkJournal requires the raw journal to be exactly the expected sequence.
func checkJournal(raw []byte) (JournalBinding, error) {
	b := JournalBinding{SHA256: digest(raw)}
	if !strings.HasPrefix(b.SHA256, JournalPrefix) {
		return b, fmt.Errorf("install journal sha256 %s does not match the recorded %s…", b.SHA256, JournalPrefix)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return b, errors.New("install journal is not newline terminated")
	}
	want := ExpectedJournal()
	lines := bytes.Split(raw[:len(raw)-1], []byte("\n"))
	b.Lines = len(lines)
	if len(lines) != len(want) {
		return b, fmt.Errorf("install journal has %d lines, the expected plan has %d", len(lines), len(want))
	}
	from, to := journalWindow()
	var prev time.Time
	for i, line := range lines {
		var got map[string]any
		d := json.NewDecoder(bytes.NewReader(line))
		d.UseNumber()
		if err := d.Decode(&got); err != nil {
			return b, fmt.Errorf("install journal line %d: %w", i+1, err)
		}
		if canon, err := toolJournalLine(got); err != nil || !bytes.Equal(canon, line) {
			return b, fmt.Errorf("install journal line %d is not in the install tool's byte form", i+1)
		}
		ts, _ := got["time"].(string)
		at, err := time.Parse("2006-01-02T15:04:05Z", ts)
		if err != nil || at.Before(prev) || at.Format("2006-01-02") != selected.Day || at.Before(from) || at.After(to) {
			return b, fmt.Errorf("install journal line %d has an unexpected time", i+1)
		}
		if cfrom, cto, ok := commandWindow(want[i].Command); !ok || at.Before(cfrom) || at.After(cto) {
			return b, fmt.Errorf("install journal line %d is outside its command's recorded run", i+1)
		}
		prev = at
		if i == 0 {
			b.First = ts
		}
		b.Last = ts
		w := want[i]
		target, _ := got["target"].(string)
		if w.Target == ticketSourceMarker {
			// The uploaded ticket was removed by node-prepare; plan requires it
			// absent. It may have been uploaded into the tool directory.
			if !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" || (selected.TicketSource != "" && target != selected.TicketSource) {
				return b, fmt.Errorf("install journal line %d: invalid ticket source", i+1)
			}
			b.TicketSource = target
			w.Target = target
		}
		extra := map[string]any{}
		for k, v := range got {
			switch k {
			case "time", "command", "kind", "target":
				continue
			}
			if n, ok := v.(json.Number); ok {
				f, err := n.Float64()
				if err != nil {
					return b, fmt.Errorf("install journal line %d: invalid number", i+1)
				}
				v = f
			}
			extra[k] = v
		}
		if len(extra) == 0 {
			extra = nil
		}
		if got["command"] != w.Command || got["kind"] != w.Kind || target != w.Target || !reflect.DeepEqual(extra, w.Extra) {
			return b, fmt.Errorf("install journal line %d differs from the expected plan (%s %s %s)", i+1, w.Command, w.Kind, w.Target)
		}
	}
	return b, nil
}

// Receipts holds the fields of the four install receipts that bind live
// files. Unknown fields are ignored; their full hashes are recorded.
type Receipts struct {
	// dataFSLoose is the M5 data-fs receipt as read with the others; it is
	// decoded strictly by m5CheckReceipts.
	dataFSLoose map[string]any
	// DataFS is the strictly decoded M5 data-fs receipt (nil for M3).
	DataFS *m5DataFSReceipt
	Route  struct {
		Account struct {
			Name  string `json:"name"`
			UID   uint32 `json:"uid"`
			GID   uint32 `json:"gid"`
			Home  string `json:"home"`
			Shell string `json:"shell"`
		} `json:"account"`
		AuthorizedKey string `json:"authorized_key_sha256"`
		Fragment      string `json:"fragment"`
		FragmentSHA   string `json:"fragment_sha256"`
		// RunSSHD and Reloaded are required (every tool version writes
		// both): a missing key must not read as false, which is the W2‴
		// found-/run/sshd shape's value.
		RunSSHD  *bool  `json:"run_sshd_created"`
		SSHWas   string `json:"ssh_service_was"`
		Reloaded *bool  `json:"reloaded"`
	}
	CP struct {
		Account struct {
			Name string `json:"name"`
			UID  uint32 `json:"uid"`
			GID  uint32 `json:"gid"`
		} `json:"account"`
		Binaries map[string]string `json:"binaries"`
		Config   string            `json:"config_sha256"`
		Unit     string            `json:"unit_sha256"`
		Database struct {
			Role string `json:"role"`
			Name string `json:"name"`
		} `json:"database"`
		ServerCA   string `json:"server_ca_sha256"`
		ServerCert string `json:"server_cert_sha256"`
		NodeCA     string `json:"node_ca_sha256"`
		Started    bool   `json:"started"`
	}
	Start struct {
		Listener string `json:"listener"`
		Health   bool   `json:"health"`
	}
	Node struct {
		Account struct {
			Name string `json:"name"`
			UID  uint32 `json:"uid"`
			GID  uint32 `json:"gid"`
		} `json:"account"`
		ReservedNodeID string            `json:"reserved_node_id"`
		NodeAgent      string            `json:"node_agent_sha256"`
		Inputs         map[string]string `json:"inputs"`
		TicketSource   string            `json:"ticket_source_removed"`
		EnableService  bool              `json:"enable_service"`
		// RelayProjectPercent is absent (nil) in the 6754ca3c… receipts.
		RelayProjectPercent *int `json:"relay_project_percent"`
	}
}

func (r *Receipts) target(name string) any {
	switch name {
	case "data-fs":
		return &r.dataFSLoose
	case "route-account":
		return &r.Route
	case "cp-prepare":
		return &r.CP
	case "cp-start":
		return &r.Start
	case "node-prepare":
		return &r.Node
	}
	return nil
}

// checkReceipts binds the receipts to the pinned installation.
func checkReceipts(r *Receipts, ticketSource string) error {
	ro := r.Route
	if ro.Account.Name != ForwardUser || ro.Account.UID != ForwardUID || ro.Account.GID != ForwardGID || ro.Account.Home != ForwardHome || ro.Account.Shell != NoLogin {
		return errors.New("route-account receipt account differs")
	}
	if ro.Fragment != SSHDFragment || ro.FragmentSHA != FragmentSHA256 || !strings.HasPrefix(ro.AuthorizedKey, AuthorizedKeyPrefix) || !hexPin.MatchString(ro.AuthorizedKey) {
		return errors.New("route-account receipt differs from the recorded run")
	}
	// ssh.service inactive: /run/sshd created (unless RunSSHDFound: it was
	// already there), no reload; active: reloaded. RunSSHDFound with an
	// active ssh.service is no recorded shape.
	if selected.SSHActive && selected.RunSSHDFound {
		return errors.New("route-account binding is both active and found-/run/sshd: no recorded shape")
	}
	if ro.RunSSHD == nil || ro.Reloaded == nil {
		return errors.New("route-account receipt ssh handling is incomplete (run_sshd_created and reloaded are required)")
	}
	if active := selected.SSHActive; *ro.RunSSHD != selected.runSSHDCreated() || *ro.Reloaded != active || (active && ro.SSHWas != "active") || (!active && ro.SSHWas != "" && ro.SSHWas != "inactive") {
		return errors.New("route-account receipt ssh handling differs from the recorded run")
	}
	cp := r.CP
	if cp.Account.Name != CPUser || !validCPAccount(cpAccount(cp.Account.UID, cp.Account.GID)) || cp.Started {
		return errors.New("cp-prepare receipt account differs")
	}
	if cp.Database.Role != DatabaseRole || cp.Database.Name != DatabaseName {
		return errors.New("cp-prepare receipt database differs")
	}
	if !reflect.DeepEqual(cp.Binaries, map[string]string{ControlPlaneExe: ControlPlaneSHA256, VMCTL: VMCTLSHA256}) || cp.Unit != CPUnitSHA256 {
		return errors.New("cp-prepare receipt binaries or unit differ")
	}
	for _, h := range []string{cp.Config, cp.ServerCA, cp.ServerCert, cp.NodeCA} {
		if !hexPin.MatchString(h) {
			return errors.New("cp-prepare receipt hash missing")
		}
	}
	if r.Start.Listener != fmt.Sprintf("127.0.0.1:%d", CPPort) || !r.Start.Health {
		return errors.New("cp-start receipt differs")
	}
	n := r.Node
	if n.Account.Name != NodeUser || n.Account.UID != NodeUID || n.Account.GID != NodeGID || n.ReservedNodeID != ReservedNodeID || n.NodeAgent != NodeAgentSHA256 || n.EnableService {
		return errors.New("node-prepare receipt differs")
	}
	if n.TicketSource != ticketSource {
		return errors.New("node-prepare receipt ticket source differs from the journal")
	}
	if want := selected.RelayProjectPercent; (want == 0) != (n.RelayProjectPercent == nil) || (n.RelayProjectPercent != nil && *n.RelayProjectPercent != want) {
		return errors.New("node-prepare receipt relay_project_percent differs from the installation")
	}
	want := []string{"node.json", "preflight.json", "runtime-trust.json", "smoke-profile.json", "services.json", "server-ca.pem", "node-ca.pem"}
	if len(n.Inputs) != len(want) {
		return errors.New("node-prepare receipt inputs differ")
	}
	for _, k := range want {
		if !hexPin.MatchString(n.Inputs[k]) {
			return errors.New("node-prepare receipt inputs differ")
		}
	}
	return nil
}
