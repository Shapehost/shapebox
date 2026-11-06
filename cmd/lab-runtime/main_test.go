package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestRejectAmbiguousOrUnboundedInvocation(t *testing.T) {
	for _, args := range [][]string{
		{"--socket", "relative", "--action", "inspect"},
		{"--socket", "/api", "--action", "load", "--memory-path", "/memory"},
		{"--socket", "/api", "--action", "pause", "--state-path", "/state"},
		{"--socket", "/api", "--action", "inspect", "--timeout", "0s"},
		{"--socket", "/api", "--action", "inspect", "--timeout", "6m"},
		{"--socket", "/api", "--action", "destroy"},
		{"--socket", "/api", "--action", "inspect", "unexpected"},
	} {
		if _, err := parse(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestLoadAcknowledgementDoesNotResume(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fc-cli-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan map[string]any, 2)
	var loaded atomic.Bool
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/" {
			state := "Not started"
			if loaded.Load() {
				state = "Paused"
			}
			json.NewEncoder(w).Encode(map[string]string{"app_name": "Firecracker", "id": "test", "vmm_version": "1.16.0", "state": state})
			return
		}
		if r.Method != "PUT" || r.URL.Path != "/snapshot/load" {
			t.Errorf("unexpected mutation %s %s", r.Method, r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		loaded.Store(true)
		requests <- body
		w.WriteHeader(http.StatusNoContent)
	})}
	go server.Serve(listener)
	defer server.Close()
	var output bytes.Buffer
	err = execute(context.Background(), []string{"--socket", socket, "--action", "load", "--memory-path", "/memory", "--state-path", "/state"}, &output)
	if err != nil {
		t.Fatal(err)
	}
	got := <-requests
	if got["resume_vm"] != false {
		t.Fatalf("load did not remain paused: %+v", got)
	}
	if len(requests) != 0 {
		t.Fatal("unexpected extra mutation")
	}
	var result struct {
		Action       string `json:"action"`
		Acknowledged bool   `json:"acknowledged"`
	}
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Action != "load" || !result.Acknowledged {
		t.Fatalf("wrong result %+v", result)
	}
}
