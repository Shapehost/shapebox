package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var recoveryHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var recoveryNode = regexp.MustCompile(`^[a-f0-9]{32}$`)

type CertificateRecoveryTicket struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IssueCertificateRecovery writes the bearer token only into an explicitly
// selected new private file. The returned value is safe to print.
func (c *Client) IssueCertificateRecovery(ctx context.Context, key, node, prior, csr string, ttl int, output string) (CertificateRecoveryTicket, error) {
	var z CertificateRecoveryTicket
	if !identifier.MatchString(key) || !recoveryNode.MatchString(node) || !recoveryHash.MatchString(prior) || !recoveryHash.MatchString(csr) || ttl < 60 || ttl > 600 || !filepath.IsAbs(output) || filepath.Clean(output) != output {
		return z, errors.New("invalid recovery ticket request")
	}
	store, e := openStorage(filepath.Dir(output))
	if e != nil {
		return z, e
	}
	defer store.close()
	name := filepath.Base(output)
	if name == ".lock" || name == "." || name == ".." {
		return z, errors.New("invalid ticket output")
	}
	var existing json.RawMessage
	if e = store.read(name, &existing); !os.IsNotExist(e) {
		return z, errors.New("ticket output already exists or is unsafe")
	}
	request := struct {
		Key   string `json:"key"`
		Prior string `json:"prior_fingerprint"`
		CSR   string `json:"csr_sha256"`
		TTL   int    `json:"ttl_seconds"`
	}{key, prior, csr, ttl}
	raw, _ := json.Marshal(request)
	response, _, e := c.request(ctx, "/v1/nodes/"+node+"/certificate-recovery", "POST", raw, true)
	if e != nil {
		return z, e
	}
	var result struct {
		ID        string    `json:"id"`
		NodeID    string    `json:"node_id"`
		ExpiresAt time.Time `json:"expires_at"`
		Token     string    `json:"token"`
		Available bool      `json:"token_available"`
	}
	if json.Unmarshal(response, &result) != nil || result.NodeID != node || result.ID == "" || !result.ExpiresAt.After(time.Now()) || !result.Available || len(result.Token) < 16 || len(result.Token) > 4096 {
		if result.NodeID == node && recoveryNode.MatchString(result.ID) && !result.Available {
			return z, errors.New("recovery ticket " + result.ID + " token unavailable (first reply lost?); cancel it with `shapebox user certificate-recovery-cancel --node " + node + " --ticket " + result.ID + " --reason issuance_reply_lost`, then use an explicit fresh request")
		}
		return z, errors.New("recovery ticket unavailable; use an explicit fresh request if its reply was lost")
	}
	if e = writeCertificateTicket(store, name, struct {
		Version int    `json:"version"`
		Token   string `json:"token"`
	}{1, result.Token}); e != nil {
		return z, e
	}
	return CertificateRecoveryTicket{result.ID, result.NodeID, result.ExpiresAt}, nil
}

func writeCertificateTicket(s *storage, name string, value any) error {
	raw, e := json.Marshal(value)
	if e != nil {
		return e
	}
	return writePrivateTicketBytes(s, name, raw)
}

func writePrivateTicketBytes(s *storage, name string, raw []byte) error {
	fd, e := unix.Openat(s.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return errors.New("ticket output unavailable")
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	ok := false
	defer func() {
		if !ok {
			unix.Unlinkat(s.dir, name, 0)
		}
	}()
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	if e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = unix.Fsync(s.dir); e != nil {
		return e
	}
	ok = true
	return nil
}
