// Package bootstrapfile durably records a bootstrap token before database issue.
package bootstrapfile

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/shapehost/shapebox/internal/config"
)

// Prepare returns a persisted token, creating it exclusively when absent.
// Failed database issuance must retain this file so retry uses the same token.
func Prepare(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("bootstrap token file must be absolute")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		data, err := config.ReadSecret(path)
		if err != nil {
			return "", err
		}
		token = strings.TrimSuffix(string(data), "\n")
		decoded, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token {
			return "", errors.New("invalid persisted bootstrap token")
		}
		// Retry also establishes durability if a previous process died around fsync.
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", err
		}
		existing := os.NewFile(uintptr(fd), path)
		if existing == nil {
			syscall.Close(fd)
			return "", errors.New("invalid token descriptor")
		}
		info, err := existing.Stat()
		if err != nil {
			existing.Close()
			return "", err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !ok || owner.Uid != uint32(os.Geteuid()) {
			existing.Close()
			return "", errors.New("unsafe token descriptor")
		}
		current, err := io.ReadAll(io.LimitReader(existing, 16385))
		if err != nil || string(current) != string(data) {
			existing.Close()
			return "", errors.New("token changed before sync")
		}
		err = existing.Sync()
		closeErr := existing.Close()
		if err != nil {
			return "", err
		}
		if closeErr != nil {
			return "", closeErr
		}
		if err = syncDirectory(filepath.Dir(path)); err != nil {
			return "", err
		}
		return token, nil
	}
	if err != nil {
		return "", err
	}
	if _, err = io.WriteString(f, token+"\n"); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	if err = syncDirectory(filepath.Dir(path)); err != nil {
		return "", err
	}
	return token, nil
}
func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
