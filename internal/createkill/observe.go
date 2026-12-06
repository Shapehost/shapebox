package createkill

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Entry is one lstat-like observation; Exists false means absent.
type Entry struct {
	Exists, Dir, Regular bool
	Size                 int64
}

// Reader is the read-only filesystem surface of both payloads.
type Reader interface {
	Stat(path string) (Entry, error)
	ReadFile(path string, bound int64) ([]byte, error)
	List(path string) ([]string, error)
}

// State of one durable record.
type State string

const (
	Absent   State = "absent"
	Empty    State = "empty"    // zero length: the LNX-19 window
	Partial  State = "partial"  // bytes that are not one JSON object
	Complete State = "complete" // non-empty, one JSON object
	Hostile  State = "hostile"  // not a regular file, a link, or unreadable
)

// Record is one observed durable record.
type Record struct {
	Path  string `json:"path"`
	State State  `json:"state"`
	Size  int64  `json:"size"`
}

const recordBound = 1 << 20

var errHostile = errors.New("hostile path")

// ReadRecord classifies path. Only a regular, non-empty file holding exactly
// one JSON object is Complete.
func ReadRecord(fs Reader, path string) Record {
	r := Record{Path: path, State: Absent}
	if path == "" {
		return r
	}
	st, e := fs.Stat(path)
	if e != nil {
		r.State = Hostile
		return r
	}
	if !st.Exists {
		return r
	}
	r.Size = st.Size
	if !st.Regular {
		r.State = Hostile
		return r
	}
	if st.Size == 0 {
		r.State = Empty
		return r
	}
	b, e := fs.ReadFile(path, recordBound)
	if e != nil {
		r.State = Hostile
		return r
	}
	r.Size = int64(len(b))
	if len(b) == 0 {
		r.State = Empty
		return r
	}
	if !oneObject(b) {
		r.State = Partial
		return r
	}
	r.State = Complete
	return r
}

func oneObject(b []byte) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	var v map[string]json.RawMessage
	if d.Decode(&v) != nil || v == nil {
		return false
	}
	return d.Decode(&struct{}{}) == io.EOF
}

// Dir is one observed directory.
type Dir struct {
	Path    string   `json:"path"`
	Exists  bool     `json:"exists"`
	Hostile bool     `json:"hostile,omitempty"`
	Names   []string `json:"names,omitempty"`
}

func readDir(fs Reader, path string) Dir {
	d := Dir{Path: path}
	if path == "" {
		return d
	}
	st, e := fs.Stat(path)
	if e != nil || st.Exists && !st.Dir {
		d.Hostile, d.Exists = true, st.Exists
		return d
	}
	if !st.Exists {
		return d
	}
	d.Exists = true
	if d.Names, e = fs.List(path); e != nil {
		d.Hostile = true
	}
	return d
}

func exists(fs Reader, path string) (bool, bool) {
	st, e := fs.Stat(path)
	return st.Exists, e != nil
}

// Observation is the §B record set of one create at one instant.
type Observation struct {
	Route        Record   `json:"route"`
	OwnerDir     Dir      `json:"owner_dir"`
	JournalDir   Dir      `json:"journal_dir"`
	Intent       Record   `json:"intent"`
	Started      Record   `json:"started"`
	Stopped      Record   `json:"stopped"`
	DisksDir     Dir      `json:"disks_dir"`
	OwnershipDir Dir      `json:"ownership_dir"`
	Prepared     Record   `json:"prepared"`
	Launched     Record   `json:"launched"`
	Receipt      Record   `json:"receipt"`
	Claims       []Record `json:"network_claims"`
	Netns        bool     `json:"netns"`
	HostVeth     bool     `json:"host_veth"`
	Cgroup       bool     `json:"cgroup_leaf"`
	HostileNames []string `json:"hostile_names,omitempty"`
}

// routeOwner reads the owner from a complete route.
func routeOwner(fs Reader, n Names) (string, error) {
	b, e := fs.ReadFile(n.Route, recordBound)
	if e != nil {
		return "", e
	}
	var v struct {
		Owner       string `json:"owner"`
		OperationID string `json:"operation_id"`
	}
	if json.Unmarshal(b, &v) != nil || v.OperationID != n.Operation {
		return "", errors.New("route does not bind the operation")
	}
	return v.Owner, nil
}

// Observe takes the record set. names must already carry the owner when the
// route is complete; Observe never follows a link.
func Observe(fs Reader, n Names) Observation {
	o := Observation{Route: ReadRecord(fs, n.Route), OwnerDir: readDir(fs, n.OwnerDir), JournalDir: readDir(fs, n.JournalDir),
		Intent: ReadRecord(fs, n.Intent), Started: ReadRecord(fs, n.Started), Stopped: ReadRecord(fs, n.Stopped),
		DisksDir: readDir(fs, n.DisksDir), OwnershipDir: readDir(fs, n.OwnershipDir),
		Prepared: ReadRecord(fs, n.Prepared), Launched: ReadRecord(fs, n.Launched), Receipt: ReadRecord(fs, n.Receipt)}
	for _, s := range ClaimSuffixes {
		if r := ReadRecord(fs, n.Claims[s]); r.State != Absent {
			o.Claims = append(o.Claims, r)
		}
	}
	var bad bool
	if o.Netns, bad = exists(fs, n.Netns); bad {
		o.HostileNames = append(o.HostileNames, n.Netns)
	}
	if o.HostVeth, bad = exists(fs, n.HostVeth); bad {
		o.HostileNames = append(o.HostileNames, n.HostVeth)
	}
	if o.Cgroup, bad = exists(fs, n.Cgroup); bad {
		o.HostileNames = append(o.HostileNames, n.Cgroup)
	}
	for _, d := range []Dir{o.OwnerDir, o.JournalDir, o.DisksDir, o.OwnershipDir} {
		if d.Hostile {
			o.HostileNames = append(o.HostileNames, d.Path)
		}
	}
	return o
}

// records are the durable records whose zero-length or partial form is LNX-19
// (route, intent, started) or an uncommitted ownership record. A kill is
// refused when any of them is not Absent or Complete.
func (o Observation) records() []Record {
	r := []Record{o.Route, o.Intent, o.Started, o.Stopped, o.Prepared, o.Launched, o.Receipt}
	return append(r, o.Claims...)
}

// Reached is the step-map row the records prove (docs/lnx-01-interrupted-create.md):
// 3 route, 4 owner workspace, 5 journal directory, 6 start intent, 7 disks,
// 8 network namespace, 9 prepared, 10 launched, 12 started. Step 11 has no
// record and reads as 10. 0 means nothing of the operation exists on the host.
func (o Observation) Reached() int {
	switch {
	case o.Started.State != Absent:
		return 12
	case o.Launched.State != Absent:
		return 10
	case o.Prepared.State != Absent:
		return 9
	case o.Netns || o.HostVeth || o.Cgroup || len(o.Claims) > 0:
		return 8
	case o.DisksDir.Exists:
		return 7
	case o.Intent.State != Absent:
		return 6
	case o.JournalDir.Exists:
		return 5
	case o.OwnerDir.Exists:
		return 4
	case o.Route.State != Absent:
		return 3
	}
	return 0
}

// Window names the refused window the observation is in, or "" when a kill
// is safe: "W2" for any zero-length or partial record (LNX-19), "W1" for a
// kernel object of the operation without a committed prepared record
// (LNX-18), "hostile" for a link or unreadable name.
func (o Observation) Window() string {
	if len(o.HostileNames) > 0 {
		return "hostile"
	}
	for _, r := range o.records() {
		if r.State == Hostile {
			return "hostile"
		}
	}
	for _, r := range o.records() {
		if r.State != Absent && r.State != Complete {
			return "W2"
		}
	}
	if (o.Netns || o.HostVeth || o.Cgroup || len(o.Claims) > 0) && o.Prepared.State != Complete {
		return "W1"
	}
	return ""
}
