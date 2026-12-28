//go:build integration && unix

package machines

import (
	"context"
	"database/sql"
	"net"
	"os"
	"os/exec"
	"testing"
)

// Give the child a bounded number of one-use witness streams. The
// supervisor retains only the server endpoints after starting the child.
type restartStreams struct {
	clients []*os.File
	servers []*net.UnixConn
}

func restartWitnessStreams(t *testing.T, cmd *exec.Cmd, count int) *restartStreams {
	t.Helper()
	s := new(restartStreams)
	for range count {
		client, server := coldStreamPair(t)
		f, err := client.File()
		client.Close()
		if err != nil {
			s.close()
			t.Fatal(err)
		}
		s.clients = append(s.clients, f)
		s.servers = append(s.servers, server)
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, s.clients...)
	return s
}

func (s *restartStreams) started() {
	for _, f := range s.clients {
		f.Close()
	}
	s.clients = nil
}
func (s *restartStreams) close() {
	s.started()
	for _, c := range s.servers {
		c.Close()
	}
}
func (s *restartStreams) serve(t *testing.T, ctx context.Context, fetch func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error), before func()) {
	t.Helper()
	if len(s.servers) == 0 {
		t.Fatal("unexpected witness request")
	}
	server := s.servers[0]
	s.servers = s.servers[1:]
	err := serveAssignmentWitness(ctx, server, func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		if before != nil {
			before()
		}
		return fetch(step, node, nonce)
	})
	if err != nil {
		t.Fatal("restart witness exchange", err)
	}
}

func restartWitnessAuthority(t *testing.T, tip teardownAssignmentAnchor, key [32]byte, firstFD, count int, owner, reader *sql.DB) teardownAssignmentAuthority {
	t.Helper()
	return streamAssignmentAuthority(tip, key, func(_ context.Context, use func(net.Conn) error) error {
		if count == 0 || owner.Stats().InUse != 0 || reader.Stats().InUse != 0 {
			t.Fatal("unexpected witness request or active SQL checkout")
		}
		f := os.NewFile(uintptr(firstFD), "restart witness")
		firstFD++
		count--
		return use(coldFixtureConn(t, f))
	})
}
