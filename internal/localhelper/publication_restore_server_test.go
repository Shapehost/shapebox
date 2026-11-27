package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestbootstrap"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

type publicationImportFake struct {
	runtimeFake
	writes atomic.Int64
}

func (f *publicationImportFake) BeginPublicationRestore(_ context.Context, s hostruntime.PublicationRestoreSpec) (hostruntime.PublicationImportStatus, error) {
	return hostruntime.PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}, nil
}
func (f *publicationImportFake) LookupPublicationRestore(ctx context.Context, s hostruntime.PublicationRestoreSpec) (hostruntime.PublicationImportStatus, bool, error) {
	v, e := f.BeginPublicationRestore(ctx, s)
	return v, true, e
}
func (f *publicationImportFake) WritePublicationRestoreChunk(context.Context, hostruntime.PublicationRestoreSpec, string, int64, []byte) error {
	f.writes.Add(1)
	return nil
}
func (f *publicationImportFake) SealPublicationRestore(ctx context.Context, s hostruntime.PublicationRestoreSpec) (hostruntime.PublicationImportStatus, error) {
	v, e := f.BeginPublicationRestore(ctx, s)
	v.State = "prepared"
	return v, e
}
func (f *publicationImportFake) StartPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (hostruntime.PersistentStatus, error) {
	return hostruntime.PersistentStatus{}, hostruntime.ErrRecoveryRequired
}

func publicationImportFixture(t testing.TB) (machines.Command, hostruntime.GenerationObservation) {
	t.Helper()
	g := runtimeObservation()
	g.Generation.Artifacts.Initrd = strings.Repeat("9", 64)
	raw, _ := json.Marshal(g.Generation)
	sum := sha256.Sum256(raw)
	g.SHA256 = hex.EncodeToString(sum[:])
	a, _ := json.Marshal(g.Generation.Artifacts)
	c := machines.Command{Version: 4, Action: "machine.restore.publication", MachineID: strings.Repeat("f", 32), OperationID: strings.Repeat("e", 32), AssignmentID: strings.Repeat("d", 32), NodeID: "node-a", NodeGeneration: g.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: "policy", VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: a, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
	sc := snapshotFixtureCommand(g)
	sc.InitrdSHA256 = g.Generation.Artifacts.Initrd
	m := hostruntime.SnapshotManifest{Version: 1, Command: sc, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("b", 64)}, CreatedAt: time.Now().UTC()}
	c.SnapshotID = sc.SnapshotID
	c.SnapshotManifestSHA256 = m.SHA256()
	c.RestoreProjectID = sc.ProjectID
	c.RestoreIdentity = &guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: c.SnapshotID, MachineID: c.MachineID, OperationID: c.OperationID, Nonce: strings.Repeat("8", 64)}
	c.PublicationRestore = &hostruntime.PublicationRestoreSource{PublicationID: strings.Repeat("7", 32), PublicationManifestSHA256: strings.Repeat("6", 64), BackendID: "test-store", BackendConfigSHA256: strings.Repeat("5", 64), BackendScope: "local", Snapshot: m}
	if !c.Valid() || !g.Valid() {
		t.Fatal("invalid import fixture")
	}
	return c, g
}

func TestPublicationImportFramingAuthorityAndIntegrityBeforeWrite(t *testing.T) {
	for _, mode := range []string{"valid", "scope", "digest", "role", "index", "short", "extra", "node", "generation", "unknown-metadata", "oversized-metadata"} {
		t.Run(mode, func(t *testing.T) {
			c, g := publicationImportFixture(t)
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			grant, e := signer.SignPublicationRestore(executiongrant.PublicationRestoreWriteScope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
			if e != nil {
				t.Fatal(e)
			}
			payload := bytes.Repeat([]byte{3}, 4096)
			sum := sha256.Sum256(payload)
			in := RuntimePublicationRestoreWriteRequest{Command: c, Grant: grant, Role: "root", Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}
			switch mode {
			case "scope":
				in.Grant, _ = signer.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
			case "digest":
				in.SHA256 = strings.Repeat("0", 64)
			case "role":
				in.Role = "../root"
			case "index":
				in.Index = 1
			case "node":
				in.Command.NodeID = "other"
			}
			metadata, _ := json.Marshal(in)
			if mode == "unknown-metadata" {
				metadata = append(metadata[:len(metadata)-1], []byte(`,"unknown":true}`)...)
			}
			var frame [4]byte
			binary.BigEndian.PutUint32(frame[:], uint32(len(metadata)))
			if mode == "oversized-metadata" {
				binary.BigEndian.PutUint32(frame[:], 65537)
			}
			body := append(append(append([]byte{}, frame[:]...), metadata...), payload...)
			if mode == "short" {
				body = body[:len(body)-1]
			}
			if mode == "extra" {
				body = append(body, 1)
			}
			f := &publicationImportFake{}
			h := &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				if mode == "generation" {
					return hostruntime.GenerationObservation{}, nil
				}
				return g, nil
			}}
			server := httptest.NewServer(h)
			defer server.Close()
			response, e := server.Client().Post(server.URL+publicationRestorePrefix+"write", "application/octet-stream", bytes.NewReader(body))
			if e != nil {
				t.Fatal(e)
			}
			defer response.Body.Close()
			if mode == "valid" {
				var ack RuntimePublicationRestoreWriteAck
				if response.StatusCode != 200 || json.NewDecoder(response.Body).Decode(&ack) != nil || ack.CommandSHA256 != c.SHA256() || ack.SHA256 != in.SHA256 || ack.Bytes != 4096 || ack.Role != "root" || ack.Index != 0 || f.writes.Load() != 1 {
					t.Fatal("valid write/ack", response.StatusCode, ack)
				}
			} else if response.StatusCode < 400 || f.writes.Load() != 0 {
				t.Fatal("invalid write reached manager", response.StatusCode, f.writes.Load())
			}
		})
	}
}

func TestPublicationImportLookupWireDoesNotRequireExecutionGrant(t *testing.T) {
	c, g := publicationImportFixture(t)
	f := &publicationImportFake{}
	h := &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
		t.Fatal("lookup observed execution generation")
		return g, nil
	}}
	raw, _ := json.Marshal(struct {
		Command machines.Command `json:"command"`
	}{c})
	r := httptest.NewRequest(http.MethodPost, publicationRestorePrefix+"lookup", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var reply struct {
		Version       int                                  `json:"version"`
		OperationID   string                               `json:"operation_id"`
		CommandSHA256 string                               `json:"command_sha256"`
		Found         bool                                 `json:"found"`
		Status        *hostruntime.PublicationImportStatus `json:"status"`
	}
	spec, _ := c.PublicationRestoreSpec()
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || !reply.Found || reply.Status == nil || !reply.Status.ValidFor(spec) || reply.OperationID != c.OperationID || reply.CommandSHA256 != c.SHA256() {
		t.Fatal("lookup binding", w.Code, w.Body.String())
	}
	if f.writes.Load() != 0 {
		t.Fatal("lookup wrote source")
	}
}

func TestPublicationImportUnixWriterMatchesFramedServer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-authenticated Unix peer fixture")
	}
	c, g := publicationImportFixture(t)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	f := &publicationImportFake{}
	handler := &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
	dir, err := os.MkdirTemp("", "ac-import-wire-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, MaxHeaderBytes: 4096, ReadHeaderTimeout: time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 30 * time.Second}
	defer server.Close()
	go server.Serve(listener)
	refresh := func(context.Context) (executiongrant.Grant, error) {
		return signer.SignPublicationRestore(executiongrant.PublicationRestoreWriteScope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
	}
	writer, err := NewPublicationRestoreWriter(context.Background(), socket, c, "root", refresh)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{7}, 4096)
	if n, err := writer.WriteAt(payload, 0); err != nil || n != len(payload) || f.writes.Load() != 1 {
		t.Fatal("Unix import", n, err, f.writes.Load())
	}
	if _, err = writer.WriteAt(payload, 1); err == nil || f.writes.Load() != 1 {
		t.Fatal("unaligned Unix write accepted")
	}
	status, found, err := RuntimePublicationRestoreLookup(context.Background(), socket, c)
	spec, _ := c.PublicationRestoreSpec()
	if err != nil || !found || !status.ValidFor(spec) {
		t.Fatal("Unix import lookup", found, err)
	}
}

// The publication restore and abort routes refuse an undecodable body with
// their own message (it read "snapshot export" before SEC-14 part 2).
func TestPublicationRestoreDecodeRefusalMessage(t *testing.T) {
	trust := fuzzHelperTrust(t)
	for _, p := range []string{"lookup", "begin", "seal", "abort", "abort-lookup"} {
		rt := helperRoute{path: publicationRestorePrefix + p, limit: 65536, in: newOf[struct{}]()}
		got := decodeRefusal(rt, trust)
		if got.status != 400 || got.body != "invalid publication restore request\n" {
			t.Errorf("%s: %d %q", rt.path, got.status, got.body)
		}
	}
	got := decodeRefusal(helperRoute{path: snapshotExportPrefix + "begin", limit: 65536, in: newOf[struct{}]()}, trust)
	if got.status != 400 || got.body != "invalid snapshot export request\n" {
		t.Errorf("snapshot export: %d %q", got.status, got.body)
	}
}
