package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/diagnostics"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// nodeBundle is read-only: it does not open the node identity, take the node
// lock, contact the control plane or read command contents.
type nodeBundle struct {
	diagnostics.Header
	Kernel       map[string]string `json:"kernel"`
	Config       any               `json:"config"`
	Host         nodeHostFacts     `json:"host"`
	CommandInbox nodeInboxFacts    `json:"command_inbox"`
	Excluded     []string          `json:"excluded"`
}

type nodeHostFacts struct {
	KVMDevicePresent      bool `json:"kvm_device_present"`
	HelperSocketPresent   bool `json:"helper_socket_present"`
	StateDirectoryPresent bool `json:"state_directory_present"`
}

type nodeInboxFacts struct {
	Status   string `json:"status"`
	Commands int    `json:"commands"`
	Receipts int    `json:"receipts"`
}

func nodeDiagnosticsCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("diagnostics", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "protected node configuration")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" {
		return errors.New("usage: node-agent diagnostics --config FILE")
	}
	cfg, err := nodeclient.LoadConfig(*path)
	if err != nil {
		return errors.New("invalid node configuration")
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(buildNodeBundle(cfg, time.Now(), "/proc/sys", "/dev/kvm"))
}

func buildNodeBundle(cfg nodeclient.Config, now time.Time, sysctlRoot, kvmDevice string) nodeBundle {
	b := nodeBundle{
		Header: diagnostics.NewHeader("node-agent", now),
		Kernel: diagnostics.KernelSettings(sysctlRoot),
		Config: diagnostics.Redact(cfg, diagnostics.NodeConfigAllow),
		Excluded: []string{
			"node identity keys, certificates, enrollment tickets and server URLs",
			"configuration paths and identities not on the allow-list",
			"command, receipt and guest content; only record counts are reported",
		},
	}
	if info, err := os.Stat(kvmDevice); err == nil && info.Mode()&os.ModeDevice != 0 {
		b.Host.KVMDevicePresent = true
	}
	if cfg.HelperSocket != "" {
		if info, err := os.Lstat(cfg.HelperSocket); err == nil && info.Mode()&os.ModeSocket != 0 {
			b.Host.HelperSocketPresent = true
		}
	}
	if info, err := os.Lstat(cfg.StateDirectory); err == nil && info.IsDir() {
		b.Host.StateDirectoryPresent = true
	}
	b.CommandInbox.Status = "unreadable"
	if commands, receipts, err := nodeclient.CommandInboxRecords(cfg.StateDirectory); err == nil {
		b.CommandInbox = nodeInboxFacts{Status: "ok", Commands: commands, Receipts: receipts}
	}
	return b
}
