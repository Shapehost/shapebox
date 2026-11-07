package nodeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type QualificationFence func(context.Context, string, string) (hostruntime.FenceReceipt, error)

type QualificationLookup func(context.Context, string, string) (hostruntime.Receipt, bool, error)
type qualificationStatus struct {
	Found         bool                    `json:"found"`
	Challenge     *qualificationChallenge `json:"challenge,omitempty"`
	Accepted      *qualificationAccepted  `json:"accepted,omitempty"`
	RetiredAt     *time.Time              `json:"retired_at,omitempty"`
	RetirementKey string                  `json:"retirement_key,omitempty"`
}

func (c *Client) SetQualificationLookup(lookup QualificationLookup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qualificationLookup = lookup
}

func (c *Client) SetQualificationFence(fence QualificationFence) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qualificationFence = fence
}
func validQualificationFence(f hostruntime.FenceReceipt, id string) bool {
	return f.Valid() && f.OperationID == id
}

// RecoverQualification retires only an exact, safely completed or never-started
// attempt. It does not launch a guest or reuse historical evidence for readiness.
func (c *Client) RecoverQualification(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil {
		return errors.New("client closed")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if e := c.validateQualification(); e != nil {
		return e
	}
	p := c.state.Qualification
	if p == nil {
		return nil
	}
	if p.RetirementKey == "" {
		var b [16]byte
		if _, e := rand.Read(b[:]); e != nil {
			return e
		}
		p.RetirementKey = hex.EncodeToString(b[:])
	}
	if e := c.save(); e != nil {
		return e
	}
	var status qualificationStatus
	if e := c.post(ctx, "/v1/nodes/qualification/status", map[string]string{"key": p.Key}, &status, true); e != nil {
		return e
	}
	if !status.Found || status.Challenge == nil {
		return errors.New("qualification challenge absence is unresolved; progress retained")
	}
	q := status.Challenge
	if q.NodeID != c.state.NodeID || q.GenerationSHA256 != p.Generation {
		return errors.New("qualification status identity mismatch")
	}
	if p.Challenge != nil && !sameQualificationChallenge(*p.Challenge, *q) {
		return errors.New("qualification challenge changed")
	}
	p.Challenge = q
	if e := c.validateQualification(); e != nil {
		return e
	}
	if e := c.save(); e != nil {
		return e
	}
	if p.Fence != nil && status.Accepted != nil {
		return errors.New("accepted qualification contradicts durable absence fence")
	}
	if p.Started && p.Receipt == nil && p.Fence == nil {
		if c.qualificationLookup == nil {
			return errors.New("qualification history lookup required")
		}
		receipt, found, e := c.qualificationLookup(ctx, c.cfg.HelperSocket, q.ID)
		if e != nil {
			return e
		}
		if !found {
			if status.Accepted != nil {
				return errors.New("accepted qualification has no completed helper receipt; progress retained")
			}
			if c.qualificationFence == nil {
				return errors.New("started qualification has no authoritative completed receipt; durable fence required")
			}
			fence, e := c.qualificationFence(ctx, c.cfg.HelperSocket, q.ID)
			if e != nil {
				return e
			}
			if !validQualificationFence(fence, q.ID) {
				return errors.New("invalid helper fence proof")
			}
			p.Fence = &fence
		} else {
			p.Receipt = &receipt
		}
		if e = c.validateQualification(); e != nil {
			return e
		}
		if e = c.save(); e != nil {
			return e
		}
	}
	if status.Accepted != nil {
		if p.Accepted != nil && *p.Accepted != *status.Accepted {
			return errors.New("qualification acceptance changed")
		}
		p.Accepted = status.Accepted
		if e := c.validateQualification(); e != nil {
			return e
		}
		if e := c.save(); e != nil {
			return e
		}
	}
	if e := c.save(); e != nil {
		return e
	}
	if status.RetiredAt != nil {
		if status.RetirementKey != p.RetirementKey {
			return errors.New("qualification retired by a different recovery")
		}
	} else {
		if status.RetirementKey != "" {
			return errors.New("invalid retirement status")
		}
		request := map[string]any{"key": p.Key, "retirement_key": p.RetirementKey, "challenge_id": q.ID, "epoch": q.Epoch, "generation_sha256": p.Generation}
		if e := c.post(ctx, "/v1/nodes/qualification/retire", request, &status, true); e != nil {
			return e
		}
	}
	if !status.Found || status.Challenge == nil || !sameQualificationChallenge(*status.Challenge, *q) || status.RetiredAt == nil || status.RetiredAt.IsZero() || status.RetirementKey != p.RetirementKey {
		return errors.New("invalid retirement acknowledgement")
	}
	if status.Accepted != nil {
		if p.Accepted != nil && *p.Accepted != *status.Accepted {
			return errors.New("retirement changed acceptance")
		}
		p.Accepted = status.Accepted
	} else if p.Accepted != nil {
		return errors.New("retirement lost acceptance")
	}
	p.Retirement = &status
	if e := c.validateQualification(); e != nil {
		return e
	}
	if e := c.save(); e != nil {
		return e
	}
	if e := c.archiveQualification(p, "explicit_retirement"); e != nil {
		return e
	}
	c.state.Qualification = nil
	if e := c.save(); e != nil {
		c.state.Qualification = p
		return e
	}
	return nil
}

type qualificationArchive struct {
	Version  int                    `json:"version"`
	NodeID   string                 `json:"node_id"`
	Reason   string                 `json:"reason"`
	Progress *qualificationProgress `json:"progress"`
}

// Exclusive immutable history precedes clearing progress. A prior identical
// record is replayable; any incomplete or different record blocks advancement.
func (c *Client) archiveQualification(p *qualificationProgress, reason string) error {
	if !qualificationHex32.MatchString(p.Key) {
		return errors.New("invalid archive identity")
	}
	data, e := json.Marshal(qualificationArchive{1, c.state.NodeID, reason, p})
	if e != nil {
		return e
	}
	if len(data) > 65536 {
		return errors.New("qualification archive exceeds bound")
	}
	dir := filepath.Join(c.cfg.StateDirectory, "qualification-history")
	created := false
	if e = os.Mkdir(dir, 0700); e == nil {
		created = true
	} else if !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 || !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("unsafe qualification history directory")
	}
	if created {
		if e = syncQualificationDir(c.cfg.StateDirectory); e != nil {
			return e
		}
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	if len(entries) > 1024 {
		return errors.New("qualification history retention required")
	}
	name := filepath.Join(dir, p.Key+".json")
	if _, e := os.Lstat(name); os.IsNotExist(e) && len(entries) >= 1024 {
		return errors.New("qualification history retention required")
	}
	fd, e := syscall.Open(name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		fd, e = syscall.Open(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		st, e := f.Stat()
		if e != nil {
			return e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ok || owner.Uid != uint32(os.Geteuid()) || st.Size() > 65536 {
			return errors.New("unsafe qualification history record")
		}
		existing, e := io.ReadAll(io.LimitReader(f, 65537))
		if e != nil {
			return e
		}
		if !bytes.Equal(existing, data) {
			return errors.New("qualification history collision; retained for inspection")
		}
		if e = f.Sync(); e != nil {
			return e
		}
		return syncQualificationDir(dir)
	}
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return syncQualificationDir(dir)
}
func syncQualificationDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func sameQualificationChallenge(a, b qualificationChallenge) bool {
	return a.ID == b.ID && a.NodeID == b.NodeID && a.Epoch == b.Epoch && a.GenerationSHA256 == b.GenerationSHA256 && a.IssuedAt.Equal(b.IssuedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}
