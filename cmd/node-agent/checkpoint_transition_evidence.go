package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"time"
)

func checkpointTransitionEvidenceCommand(command string, args []string, out io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	config := f.String("config", "", "protected installed node config")
	input := f.String("input-file", "", "typed protected-record selectors")
	preparation := f.String("preparation", "", "exact CP preparation ID")
	hash := f.String("evidence-sha256", "", "exact assembled evidence hash")
	if f.Parse(args) != nil || f.NArg() != 0 || *config == "" {
		return errors.New("installed configuration required")
	}
	evidence := command == "checkpoint-transition-evidence"
	if evidence && (*input == "" || *preparation != "" || *hash != "") || !evidence && (*input != "" || *preparation == "" || *hash == "") {
		return errors.New("evidence requires --input-file; accept requires --preparation and --evidence-sha256")
	}
	cfg, err := nodeclient.LoadConfig(*config)
	if err != nil {
		return errors.New("invalid installed node configuration")
	}
	if cfg.ExpectedNodeID == "" || cfg.HelperSocket == "" {
		return errors.New("installed helper and node identity required")
	}
	c, err := nodeclient.Open(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !evidence {
		p, err := c.AcceptTransitionPreparation(ctx, *preparation, *hash)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"version": 1, "preparation": p, "execution_authorized": false})
	}
	fd, err := unix.Open(*input, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "transition evidence selectors")
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > hostruntime.CheckpointPrelaunchMaxBytes {
		return errors.New("bounded regular evidence input required")
	}
	d := json.NewDecoder(io.LimitReader(file, hostruntime.CheckpointPrelaunchMaxBytes+1))
	d.DisallowUnknownFields()
	var q hostruntime.TransitionEvidenceRequest
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || !q.Valid() {
		return errors.New("invalid evidence selectors")
	}
	result, err := c.AssembleTransitionEvidence(ctx, q, localhelper.AssembleTransitionEvidence)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"version": 1, "evidence": result, "evidence_sha256": result.SHA256(), "policy_sha256": result.PolicySHA256, "execution_authorized": false})
}
