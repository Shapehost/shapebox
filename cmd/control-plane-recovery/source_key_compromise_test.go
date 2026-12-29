package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/cprecovery"
)

func TestPrepareSourceKeyCompromiseArguments(t *testing.T) {
	dir := privateTemp(t)
	server := filepath.Join(dir, "private-config-name")
	output := filepath.Join(dir, "candidate.json")
	if err := os.WriteFile(server, []byte(`{"private-field-name":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"missing config":   {"--output", output},
		"missing output":   {"--config", server},
		"empty config":     {"--config=", "--output", output},
		"empty output":     {"--config", server, "--output="},
		"duplicate config": {"--config", server, "--config=" + server, "--output", output},
		"duplicate output": {"--config", server, "--output", output, "--output=" + output},
		"disposition":      {"--config", server, "--output", output, "--source-execution-key", "retained"},
		"backup":           {"--config", server, "--output", output, "--backup", "private-backup"},
		"positional":       {"--config", server, "--output", output, "private-argument"},
		"malformed":        {"--config", server, "--output", output, "--private-flag"},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := run(t.Context(), "prepare-source-key-compromise", args)
			if result != nil || err == nil || err.Error() != "prepare-source-key-compromise requires exactly one --config and one --output" {
				t.Fatal("expected fixed argument refusal before loading configuration")
			}
		})
	}
	result, err := run(t.Context(), "prepare-source-key-compromise", []string{"--output=" + output, "--config", server})
	if result != nil || err == nil || err.Error() != "invalid control-plane configuration" {
		t.Fatal("expected sanitized configuration refusal")
	}
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected candidate after refusal")
	}
}

func TestPrepareSourceKeyCompromiseClosedOutput(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_CLOSED_CANDIDATE_OUTPUT") == "1" {
		emitSuccess("prepare-source-key-compromise", cprecovery.SourceKeyChange{})
		os.Exit(0)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPrepareSourceKeyCompromiseClosedOutput$")
	cmd.Env = append(os.Environ(), "SHAPEBOX_TEST_CLOSED_CANDIDATE_OUTPUT=1")
	var stderr bytes.Buffer
	cmd.Stdout = w
	cmd.Stderr = &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(stderr.String(), "candidate receipt written but summary output failed") {
		t.Fatal("missing post-write warning or wrong exit status")
	}
}
