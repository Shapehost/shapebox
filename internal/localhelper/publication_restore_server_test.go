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

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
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
	for _, mode := range []string{"valid", "captured", "scope", "digest", "role", "index", "short", "extra", "node", "generation", "unknown-metadata", "oversized-metadata"} {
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
			var endpoint http.Handler = h
			if mode == "captured" {
				endpoint = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					rec := &publicationAckRecorder{httptest.NewRecorder(), w}
					h.ServeHTTP(rec, r)
					w.WriteHeader(rec.Code)
					_, _ = w.Write(rec.Body.Bytes())
				})
			}
			server := httptest.NewServer(endpoint)
			defer server.Close()
			response, e := server.Client().Post(server.URL+publicationRestorePrefix+"write", "application/octet-stream", bytes.NewReader(body))
			if e != nil {
				t.Fatal(e)
			}
			defer response.Body.Close()
			if mode == "valid" || mode == "captured" {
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

// Buffer only the reply. The handler still needs the live request
// connection to install its body read deadline before consuming a frame.
type publicationAckRecorder struct {
	*httptest.ResponseRecorder
	live http.ResponseWriter
}

func (w *publicationAckRecorder) Unwrap() http.ResponseWriter { return w.live }

type publicationAckTee struct {
	http.ResponseWriter
	raw []byte
}

// Preserve the server's read deadline through http.ResponseController.
func (w *publicationAckTee) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *publicationAckTee) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.raw = append(w.raw, p[:min(n, 65537-len(w.raw))]...)
	return n, err
}

func TestPublicationImportUnixWriterMatchesFramedServer(t *testing.T) {
	for _, version := range []string{"legacy", "v2"} {
		t.Run(version, func(t *testing.T) { testPublicationImportUnixWriter(t, version) })
	}
}

func testPublicationImportUnixWriter(t *testing.T, version string) {
	c, g := publicationImportFixture(t)
	if version == "v2" {
		c.PublicationRestore.PublicationFormat = &hostruntime.PublicationFormat{Version: 2, Format: snapshotexport.FormatV2, EncoderProfile: snapshotexport.EncoderProfileV2}
	}
	disks := []struct {
		role    string
		payload []byte
		hash    string
	}{
		{role: "root", payload: bytes.Repeat([]byte{7}, 4096)},
		{role: "data", payload: bytes.Repeat([]byte{8}, 4096)},
	}
	for i := range disks {
		sum := sha256.Sum256(disks[i].payload)
		disks[i].hash = hex.EncodeToString(sum[:])
	}
	c.PublicationRestore.Snapshot.Root.SHA256 = disks[0].hash
	c.PublicationRestore.Snapshot.Data.SHA256 = disks[1].hash
	c.SnapshotManifestSHA256 = c.PublicationRestore.Snapshot.SHA256()
	spec, err := c.PublicationRestoreSpec()
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		t.Skip("root-authenticated Unix peer fixture")
	}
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
	acks := make(chan []byte, len(disks))
	var fault atomic.Int32
	capture := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != publicationRestorePrefix+"write" {
			handler.ServeHTTP(w, r)
			return
		}
		if mode := fault.Load(); mode != 0 {
			rec := &publicationAckRecorder{httptest.NewRecorder(), w}
			handler.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK {
				w.WriteHeader(rec.Code)
				return
			}
			var fields map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &fields) != nil {
				w.WriteHeader(500)
				return
			}
			switch mode {
			case 1:
				delete(fields, "index")
			case 2:
				fields["sha256"] = strings.Repeat("0", 64)
			}
			_ = json.NewEncoder(w).Encode(fields)
			return
		}
		tee := &publicationAckTee{ResponseWriter: w}
		handler.ServeHTTP(tee, r)
		acks <- tee.raw
	})
	server := &http.Server{Handler: capture, MaxHeaderBytes: 4096, ReadHeaderTimeout: time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 30 * time.Second}
	defer server.Close()
	go server.Serve(listener)
	sign := func(scope string) (executiongrant.Grant, error) {
		return signer.SignPublicationRestore(scope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
	}
	request := func(scope string) RuntimePublicationRestoreRequest {
		t.Helper()
		grant, err := sign(scope)
		if err != nil {
			t.Fatal(err)
		}
		return RuntimePublicationRestoreRequest{Command: c, Grant: grant}
	}
	ctx := t.Context()
	status, err := RuntimePublicationRestoreBegin(ctx, socket, request(executiongrant.PublicationRestoreBeginScope))
	if err != nil || !status.ValidFor(spec) || status.State != "receiving" {
		t.Fatal("Unix import begin", err)
	}
	refresh := func(context.Context) (executiongrant.Grant, error) {
		return sign(executiongrant.PublicationRestoreWriteScope)
	}
	for _, disk := range disks {
		writer, err := NewPublicationRestoreWriter(ctx, socket, c, disk.role, refresh)
		if err != nil {
			t.Fatal(err)
		}
		before := f.writes.Load()
		n, ack, err := writer.WriteAtWithAck(disk.payload, 0)
		if err != nil || n != len(disk.payload) || f.writes.Load() != before+1 {
			t.Fatal("Unix import", disk.role, n, err, f.writes.Load())
		}
		// Check the actual encoding so a missing zero-valued index cannot pass decoding.
		want, err := json.Marshal(map[string]any{
			"command_sha256": c.SHA256(), "role": disk.role, "index": 0,
			"bytes": len(disk.payload), "sha256": disk.hash,
		})
		if err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-acks:
			var wire RuntimePublicationRestoreWriteAck
			if !bytes.Equal(got, append(want, '\n')) || json.Unmarshal(got, &wire) != nil || ack != wire {
				t.Fatal("unexpected Unix import acknowledgment", disk.role)
			}
		case <-time.After(time.Second):
			t.Fatal("missing Unix import acknowledgment", disk.role)
		}
		if _, err = writer.WriteAt(disk.payload, 1); err == nil || f.writes.Load() != before+1 {
			t.Fatal("unaligned Unix write accepted", disk.role)
		}
		// After a successful write, damage only the return path. Neither
		// failure may expose a previous or reconstructed receipt.
		for _, mode := range []int32{1, 2} {
			fault.Store(mode)
			n, ack, err := writer.WriteAtWithAck(disk.payload, 0)
			fault.Store(0)
			if err == nil || err.Error() != "publication restore acknowledgement differs" || n != 0 || ack != (RuntimePublicationRestoreWriteAck{}) || f.writes.Load() != before+1+int64(mode) {
				t.Fatal("damaged receipt", disk.role, mode, err)
			}
		}
	}
	status, found, err := RuntimePublicationRestoreLookup(ctx, socket, c)
	if err != nil || !found || !status.ValidFor(spec) || status.State != "receiving" {
		t.Fatal("Unix import lookup", found, err)
	}
	status, err = RuntimePublicationRestoreSeal(ctx, socket, request(executiongrant.PublicationRestoreSealScope))
	if err != nil || !status.ValidFor(spec) || status.State != "prepared" {
		t.Fatal("Unix import seal", err)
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
