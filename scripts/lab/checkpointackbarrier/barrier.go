package checkpointackbarrier

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

const route = "/v1/nodes/checkpoints/resume-complete"

var identifier = regexp.MustCompile("^[a-f0-9]{32}$")
var digest = regexp.MustCompile("^[a-f0-9]{64}$")

type Arm struct {
	Version        int       `json:"version"`
	Nonce          string    `json:"nonce"`
	NodeID         string    `json:"node_id"`
	CheckpointID   string    `json:"checkpoint_id"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type release struct {
	Version int    `json:"version"`
	Nonce   string `json:"nonce"`
}
type Proof struct {
	Version        int                       `json:"version"`
	Nonce          string                    `json:"nonce"`
	NodeID         string                    `json:"node_id"`
	CheckpointID   string                    `json:"checkpoint_id"`
	CommandSHA256  string                    `json:"command_sha256"`
	ManifestSHA256 string                    `json:"manifest_sha256"`
	ResponseSHA256 string                    `json:"response_sha256"`
	Committed      bool                      `json:"committed"`
	ReachedAt      time.Time                 `json:"reached_at"`
	Reason         string                    `json:"reason,omitempty"`
	ResumeReceipt  *hostruntime.ResumeResult `json:"resume_receipt,omitempty"`
}
type Barrier struct {
	next              http.Handler
	root              *os.Root
	mu                sync.Mutex
	armed             *Arm
	claimed, finished bool
	replayRecorded    bool
	commandSHA        string
	done, stop        chan struct{}
	wg                sync.WaitGroup
	hold              time.Duration
}

func New(next http.Handler, directory string) (*Barrier, error) {
	if next == nil || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errors.New("invalid lab barrier")
	}
	for p := directory; ; p = filepath.Dir(p) {
		s, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		u, ok := s.Sys().(*syscall.Stat_t)
		if !ok || !s.IsDir() || s.Mode()&os.ModeSymlink != 0 || s.Mode().Perm()&0022 != 0 || (u.Uid != 0 && u.Uid != uint32(os.Geteuid())) {
			return nil, errors.New("unsafe lab ancestry")
		}
		if p == directory && (s.Mode().Perm() != 0700 || u.Uid != uint32(os.Geteuid())) {
			return nil, errors.New("lab directory must be private")
		}
		if p == "/" {
			break
		}
	}
	r, e := os.OpenRoot(directory)
	if e != nil {
		return nil, e
	}
	for _, name := range []string{"reached.json", "dropped.json", "release.json", "replayed.json"} {
		if _, e = r.Lstat(name); !os.IsNotExist(e) {
			r.Close()
			return nil, errors.New("lab barrier already used")
		}
	}
	return &Barrier{next: next, root: r, done: make(chan struct{}), stop: make(chan struct{}), hold: 120 * time.Second}, nil
}
func (b *Barrier) Close() error { close(b.stop); b.wg.Wait(); return b.root.Close() }
func (b *Barrier) read(name string, v any) error {
	s, e := b.root.Lstat(name)
	if e != nil {
		return e
	}
	u, ok := s.Sys().(*syscall.Stat_t)
	if !ok || !s.Mode().IsRegular() || s.Mode().Perm() != 0600 || u.Uid != uint32(os.Geteuid()) || u.Nlink != 1 || s.Size() > 4096 {
		return errors.New("unsafe lab record")
	}
	f, e := b.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(s, actual) {
		return errors.New("lab record changed")
	}
	d := json.NewDecoder(io.LimitReader(f, 4097))
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing lab record")
	}
	return nil
}
func (b *Barrier) publish(name string, v any) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := b.root.OpenFile(name+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(append(raw, '\n'))
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if _, e = b.root.Lstat(name); !os.IsNotExist(e) {
		return errors.New("lab proof exists")
	}
	if e = b.root.Rename(name+".tmp", name); e != nil {
		return e
	}
	dir, e := b.root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func (b *Barrier) arm() (*Arm, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.armed != nil {
		return b.armed, nil
	}
	var a Arm
	if e := b.read("arm.json", &a); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	now := time.Now()
	if a.Version != 1 || !identifier.MatchString(a.Nonce) || !identifier.MatchString(a.NodeID) || !identifier.MatchString(a.CheckpointID) || !digest.MatchString(a.ManifestSHA256) || !a.ExpiresAt.After(now) || a.ExpiresAt.After(now.Add(5*time.Minute)) {
		return nil, errors.New("invalid lab arm")
	}
	b.armed = &a
	return b.armed, nil
}

type capture struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (c *capture) Header() http.Header { return c.header }
func (c *capture) WriteHeader(s int) {
	if c.status == 0 {
		c.status = s
	}
}
func (c *capture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = 200
	}
	if c.body.Len()+len(p) > 512<<10 {
		c.overflow = true
		return 0, errors.New("lab response bound")
	}
	return c.body.Write(p)
}
func (b *Barrier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != route {
		b.next.ServeHTTP(w, r)
		return
	}
	a, e := b.arm()
	if e != nil {
		panic(http.ErrAbortHandler)
	}
	if a == nil {
		b.next.ServeHTTP(w, r)
		return
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		b.next.ServeHTTP(w, r)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://agents-cloud/nodes/"+a.NodeID {
		b.next.ServeHTTP(w, r)
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, 65537))
	r.Body.Close()
	if e != nil || len(raw) > 65536 {
		panic(http.ErrAbortHandler)
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var input hostruntime.ResumeResult
	if json.Unmarshal(raw, &input) != nil || input.Command.Manifest.CheckpointID != a.CheckpointID {
		b.next.ServeHTTP(w, r)
		return
	}
	if input.Command.ManifestSHA256 != a.ManifestSHA256 {
		panic(http.ErrAbortHandler)
	}
	c := &capture{header: make(http.Header)}
	b.next.ServeHTTP(c, r)
	if c.overflow {
		panic(http.ErrAbortHandler)
	}
	var out struct {
		Checkpoint machines.CheckpointOperation `json:"checkpoint"`
		Replayed   bool                         `json:"replayed"`
	}
	valid := c.status == 200 && json.Unmarshal(c.body.Bytes(), &out) == nil && out.Checkpoint.ID == a.CheckpointID && out.Checkpoint.NodeID == a.NodeID && out.Checkpoint.State == "running" && out.Checkpoint.ResumeReceipt != nil && out.Checkpoint.ResumeReceipt.ValidFor(input.Command)
	if valid {
		saved, _ := json.Marshal(out.Checkpoint.ResumeReceipt)
		sent, _ := json.Marshal(input)
		valid = bytes.Equal(saved, sent)
	}
	if !valid {
		if c.status == 200 {
			panic(http.ErrAbortHandler)
		}
		for k, v := range c.header {
			w.Header()[k] = v
		}
		status := c.status
		if status == 0 {
			status = 200
		}
		w.WriteHeader(status)
		_, _ = w.Write(c.body.Bytes())
		return
	}
	b.mu.Lock()
	if b.claimed && b.commandSHA != input.Command.SHA256() {
		b.mu.Unlock()
		panic(http.ErrAbortHandler)
	}
	if b.finished {
		if !b.replayRecorded {
			p := Proof{Version: 1, Nonce: a.Nonce, NodeID: a.NodeID, CheckpointID: a.CheckpointID, CommandSHA256: input.Command.SHA256(), ManifestSHA256: a.ManifestSHA256, Committed: true, ReachedAt: time.Now().UTC(), ResumeReceipt: out.Checkpoint.ResumeReceipt, Reason: "post_release_response"}
			h := sha256.Sum256(c.body.Bytes())
			p.ResponseSHA256 = hex.EncodeToString(h[:])
			if e = b.publish("replayed.json", p); e != nil {
				b.mu.Unlock()
				panic(http.ErrAbortHandler)
			}
			b.replayRecorded = true
		}
		b.mu.Unlock()
		for k, v := range c.header {
			w.Header()[k] = v
		}
		w.WriteHeader(c.status)
		_, _ = w.Write(c.body.Bytes())
		return
	}
	if !b.claimed {
		if !a.ExpiresAt.After(time.Now()) {
			b.mu.Unlock()
			panic(http.ErrAbortHandler)
		}
		b.claimed = true
		b.commandSHA = input.Command.SHA256()
		h := sha256.Sum256(c.body.Bytes())
		p := Proof{Version: 1, Nonce: a.Nonce, NodeID: a.NodeID, CheckpointID: a.CheckpointID, CommandSHA256: input.Command.SHA256(), ManifestSHA256: a.ManifestSHA256, ResponseSHA256: hex.EncodeToString(h[:]), Committed: true, ReachedAt: time.Now().UTC(), ResumeReceipt: out.Checkpoint.ResumeReceipt}
		if e = b.publish("reached.json", p); e != nil {
			b.mu.Unlock()
			panic(http.ErrAbortHandler)
		}
		b.wg.Add(1)
		go b.wait(*a, p)
	}
	b.mu.Unlock()
	select {
	case <-b.done:
	case <-r.Context().Done():
	case <-b.stop:
	}
	panic(http.ErrAbortHandler)
}
func (b *Barrier) wait(a Arm, p Proof) {
	defer b.wg.Done()
	timer := time.NewTimer(b.hold)
	defer timer.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	reason := "timeout"
loop:
	for {
		select {
		case <-b.stop:
			reason = "shutdown"
			break loop
		case <-timer.C:
			break loop
		case <-tick.C:
			var v release
			if b.read("release.json", &v) == nil && v.Version == 1 && v.Nonce == a.Nonce {
				reason = "release"
				break loop
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	p.Reason = reason
	// Timeout never opens the gate: no later retry can silently receive an ACK.
	if b.publish("dropped.json", p) == nil && reason == "release" {
		b.finished = true
	}
	close(b.done)
}
