package nodeclient

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CertificateNotAfter returns the expiry of the installed node certificate.
// It exposes no identity material.
func (c *Client) CertificateNotAfter() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil {
		return time.Time{}, errors.New("client closed")
	}
	block, _ := pem.Decode(c.state.CertificatePEM)
	if block == nil {
		return time.Time{}, errors.New("node not enrolled")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// CommandInboxRecords counts this client's durable command and receipt records.
func (c *Client) CommandInboxRecords() (commands, receipts int, err error) {
	return CommandInboxRecords(c.cfg.StateDirectory)
}

// CommandInboxRecords counts command-inbox records by file name only. It never
// opens or parses records, so it is safe beside a running agent and reveals no
// operation content. A missing inbox counts as empty.
func CommandInboxRecords(stateDirectory string) (commands, receipts int, err error) {
	// The inbox is listed by descriptor beneath the pinned state directory
	// (SEC-90).
	dir, e := openCommandJournal(filepath.Join(stateDirectory, "command-inbox"))
	if os.IsNotExist(e) {
		return 0, 0, nil
	} else if e != nil {
		return 0, 0, e
	}
	defer dir.Close()
	entries, err := dir.ReadDir(2049)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, 0, err
	}
	if len(entries) > 2048 {
		return 0, 0, errors.New("command inbox exceeds bound")
	}
	for _, entry := range entries {
		switch name := entry.Name(); {
		case strings.HasSuffix(name, ".command.json"):
			commands++
		case strings.HasSuffix(name, ".receipt.json"):
			receipts++
		}
	}
	return commands, receipts, nil
}
