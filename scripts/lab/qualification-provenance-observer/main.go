// Read-only lab evidence. It creates no acceptance, grant or historical capture.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/scripts/lab/labidentity"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

var rejected = errors.New("qualification provenance observation refused")
var identifier = regexp.MustCompile(`^[0-9a-f]{32}$`)

type challenge struct {
	ID         string    `json:"id"`
	NodeID     string    `json:"node_id"`
	Epoch      int64     `json:"epoch"`
	Generation string    `json:"generation_sha256"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}
type accepted struct {
	ChallengeID   string    `json:"challenge_id"`
	Epoch         int64     `json:"epoch"`
	Generation    string    `json:"generation_sha256"`
	ReceiptSHA256 string    `json:"receipt_sha256"`
	AcceptedAt    time.Time `json:"accepted_at"`
	ValidUntil    time.Time `json:"valid_until"`
	Scope         string    `json:"scope"`
	Ready         bool      `json:"ready"`
}
type expected struct {
	NodeID     string              `json:"node_id"`
	Generation string              `json:"generation"`
	Challenge  challenge           `json:"challenge"`
	Accepted   accepted            `json:"accepted"`
	Receipt    hostruntime.Receipt `json:"receipt"`
}
type observation struct {
	Version                 int                                 `json:"version"`
	Scope                   string                              `json:"scope"`
	NodeID                  string                              `json:"node_id"`
	ProvenanceSHA256        string                              `json:"provenance_sha256"`
	RootToLaneBindingSHA256 string                              `json:"root_to_lane_binding_sha256"`
	Capture                 hostruntime.QualificationProvenance `json:"capture"`
	Accepted                accepted                            `json:"accepted"`
	Authority               bool                                `json:"authority"`
}

func decode(raw []byte, out any) error {
	// Reject duplicate fields recursively before typed strict decoding.
	d := json.NewDecoder(bytes.NewReader(raw))
	var value func() error
	value = func() error {
		token, e := d.Token()
		if e != nil {
			return rejected
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if delim == '{' {
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				key, ok := k.(string)
				if e != nil || !ok || seen[key] {
					return rejected
				}
				seen[key] = true
				if value() != nil {
					return rejected
				}
			}
		} else if delim == '[' {
			for d.More() {
				if value() != nil {
					return rejected
				}
			}
		} else {
			return rejected
		}
		_, e = d.Token()
		return e
	}
	if value() != nil {
		return rejected
	}
	if _, e := d.Token(); e != io.EOF {
		return rejected
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return rejected
	}
	return nil
}
func directory(path string, uid uint32) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, rejected
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, rejected
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			unix.Close(fd)
			return nil, rejected
		}
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, rejected
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || (st.Uid != 0 && st.Uid != uid) || st.Mode&0022 != 0 {
			unix.Close(fd)
			return nil, rejected
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}
func readAt(dir *os.File, name string, uid uint32) ([]byte, error) {
	if filepath.Base(name) != name {
		return nil, rejected
	}
	fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, rejected
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uid || st.Nlink != 1 || st.Size < 1 || st.Size > 65536 {
		return nil, rejected
	}
	before, e := f.Stat()
	if e != nil {
		return nil, rejected
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	after, e2 := f.Stat()
	if e != nil || e2 != nil || len(raw) != int(st.Size) || !before.ModTime().Equal(after.ModTime()) || before.Size() != after.Size() {
		return nil, rejected
	}
	var afterStat, named unix.Stat_t
	if unix.Fstat(fd, &afterStat) != nil || unix.Fstatat(int(dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Dev != afterStat.Dev || st.Ino != afterStat.Ino || st.Uid != afterStat.Uid || st.Mode != afterStat.Mode || afterStat.Nlink != 1 || st.Dev != named.Dev || st.Ino != named.Ino || named.Mode != st.Mode || named.Uid != uid || named.Nlink != 1 {
		return nil, rejected
	}
	return raw, nil
}
func workspaceIdentity(dir *os.File, g hostruntime.HostGeneration, uid uint32) bool {
	var st unix.Stat_t
	return unix.Fstat(int(dir.Fd()), &st) == nil && st.Uid == uid && st.Mode&0777 == 0700 && uint64(st.Dev) == g.WorkspaceDevice && st.Ino == g.WorkspaceInode
}
func match(p hostruntime.QualificationProvenance, x expected, now time.Time) bool {
	c, a := x.Challenge, x.Accepted
	return identifier.MatchString(x.NodeID) && identifier.MatchString(c.ID) && c.NodeID == x.NodeID && c.Epoch > 0 && c.Epoch == a.Epoch && c.ID == a.ChallengeID && c.ID == p.Receipt.OperationID && x.Generation == c.Generation && x.Generation == a.Generation && x.Generation == p.Receipt.GenerationSHA256 && a.ReceiptSHA256 == p.ReceiptSHA256 && reflect.DeepEqual(x.Receipt, p.Receipt) && a.Scope == "linux_smoke_only" && !a.Ready && !c.IssuedAt.IsZero() && c.ExpiresAt.After(c.IssuedAt) && c.ExpiresAt.Sub(c.IssuedAt) <= 6*time.Minute && !p.StartedAt.Before(c.IssuedAt) && !p.CompletedAt.After(c.ExpiresAt) && !a.AcceptedAt.Before(p.CompletedAt) && !a.AcceptedAt.After(now) && a.ValidUntil.After(now) && a.ValidUntil.Sub(a.AcceptedAt) <= 16*time.Minute
}
func observe(rootPath, expectedPath string) (observation, error) {
	var out observation
	root, e := directory(rootPath, 0)
	if e != nil {
		return out, e
	}
	defer root.Close()
	lane, e := directory(filepath.Join(rootPath, "qualification"), 0)
	if e != nil {
		return out, e
	}
	defer lane.Close()
	inputs, e := directory(filepath.Dir(expectedPath), 0)
	if e != nil {
		return out, e
	}
	defer inputs.Close()
	raw, e := readAt(inputs, filepath.Base(expectedPath), 0)
	if e != nil {
		return out, e
	}
	var x expected
	if decode(raw, &x) != nil || !identifier.MatchString(x.Challenge.ID) {
		return out, rejected
	}
	captures, e := directory(filepath.Join(rootPath, "qualification-provenance"), 0)
	if e != nil {
		return out, e
	}
	defer captures.Close()
	var captureDirectory unix.Stat_t
	if unix.Fstat(int(captures.Fd()), &captureDirectory) != nil || captureDirectory.Uid != 0 || captureDirectory.Mode&0777 != 0700 {
		return out, rejected
	}
	raw, e = readAt(captures, x.Challenge.ID+".capture.json", 0)
	if e != nil {
		return out, e
	}
	var p hostruntime.QualificationProvenance
	if decode(raw, &p) != nil || !p.Valid() || p.SHA256() == "" || !match(p, x, time.Now().UTC()) || !workspaceIdentity(root, p.Root, 0) || !workspaceIdentity(lane, p.Lane, 0) {
		return out, rejected
	}
	// Re-open named workspaces to reject rename/replacement after initial pinning.
	named, e := directory(rootPath, 0)
	if e != nil {
		return out, e
	}
	defer named.Close()
	namedLane, e := directory(filepath.Join(rootPath, "qualification"), 0)
	if e != nil {
		return out, e
	}
	defer namedLane.Close()
	if !workspaceIdentity(named, p.Root, 0) || !workspaceIdentity(namedLane, p.Lane, 0) {
		return out, rejected
	}
	return observation{1, "fresh_qualification_provenance_observation", x.NodeID, p.SHA256(), p.RootToLaneBindingSHA256(), p, x.Accepted, false}, nil
}
func main() {
	root := flag.String("workspace", "", "exact helper root workspace")
	input := flag.String("expected", "", "private accepted-qualification inputs")
	flag.Parse()
	if flag.NArg() != 0 || !labidentity.Allowed() {
		fmt.Fprintln(os.Stderr, rejected)
		os.Exit(1)
	}
	out, e := observe(*root, *input)
	if e != nil {
		fmt.Fprintln(os.Stderr, rejected)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(out) != nil {
		os.Exit(1)
	}
}
