//go:build linux

package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func exportTransportCommand() hostruntime.ExportCommand {
	g := runtimeObservation()
	c := hostruntime.ExportCommand{Version: 1, PublicationID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), ProjectID: "project", SnapshotID: strings.Repeat("3", 32), SnapshotManifestSHA256: strings.Repeat("4", 64), NodeID: "node-a", NodeGenerationSHA256: g.SHA256, QualifiedProfileSHA256: g.Generation.ProfileSHA256, BackendID: "local-store", BackendConfigSHA256: strings.Repeat("5", 64), BackendScope: "local", StagingMiB: 40, RemoteMiB: 1}
	c.Source = snapshotexport.SourceSpec{ProjectID: c.ProjectID, SnapshotID: c.SnapshotID, SourceManifestSHA256: c.SnapshotManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: 4, SHA256: publicationBytesHash([]byte("root"))}, Data: snapshotexport.DiskSpec{Bytes: 4, SHA256: publicationBytesHash([]byte("data"))}}
	return c
}
func TestSnapshotExportBinaryRejectsFramingIdentityAndCorruption(t *testing.T) {
	c := exportTransportCommand()
	headers := snapshotExportHeaders(c, "root", 0)
	for _, kind := range []string{"valid", "length", "truncated", "chunked", "mime", "identity", "duplicate", "checksum", "redirect", "status", "oversized-headers"} {
		t.Run(kind, func(t *testing.T) {
			socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != snapshotExportPrefix+"read" {
					t.Error("wrong request")
				}
				for k, v := range headers {
					w.Header().Set(k, v)
				}
				w.Header().Set("X-Agents-Chunk-Sha256", publicationBytesHash([]byte("root")))
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", "4")
				switch kind {
				case "length":
					w.Header().Set("Content-Length", "5")
				case "truncated":
					w.WriteHeader(200)
					w.Write([]byte("roo"))
					return
				case "chunked":
					w.Header().Del("Content-Length")
					w.(http.Flusher).Flush()
				case "mime":
					w.Header().Set("Content-Type", "application/json")
				case "identity":
					w.Header().Set("X-Agents-Operation-Id", strings.Repeat("f", 32))
				case "duplicate":
					w.Header().Add("X-Agents-Role", "root")
				case "checksum":
					w.Header().Set("X-Agents-Chunk-Sha256", strings.Repeat("0", 64))
				case "redirect":
					w.Header().Set("Location", "http://127.0.0.1:1/")
					w.WriteHeader(302)
					return
				case "oversized-headers":
					w.Header().Set("X-Oversized", strings.Repeat("x", 20<<10))
				case "status":
					w.WriteHeader(409)
					return
				}
				w.Write([]byte("root"))
			}))
			b := make([]byte, 4)
			err := snapshotExportBinaryRequest(context.Background(), socket, uint32(os.Getuid()), time.Second, []byte("{}"), headers, b)
			if (err == nil) != (kind == "valid") {
				t.Fatalf("%s: %v", kind, err)
			}
		})
	}
}
func TestSnapshotExportBinaryAuthenticatesPeerBeforeRequestAndBoundsDeadline(t *testing.T) {
	var calls atomic.Int64
	socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); <-r.Context().Done() }))
	c := exportTransportCommand()
	headers := snapshotExportHeaders(c, "root", 0)
	if err := snapshotExportBinaryRequest(context.Background(), socket, uint32(os.Getuid())+1, time.Second, []byte("{}"), headers, make([]byte, 4)); err == nil {
		t.Fatal("wrong peer accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("request sent before peer authentication")
	}
	start := time.Now()
	if err := snapshotExportBinaryRequest(context.Background(), socket, uint32(os.Getuid()), 50*time.Millisecond, []byte("{}"), headers, make([]byte, 4)); err == nil {
		t.Fatal("unbounded response accepted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("deadline not enforced")
	}
}
func TestSnapshotExportReaderRejectsRangesWithoutAuthorityOrIO(t *testing.T) {
	c := exportTransportCommand()
	calls := 0
	refresh := func(context.Context) (executiongrant.Grant, error) {
		calls++
		return executiongrant.Grant{}, io.ErrClosedPipe
	}
	r, err := newSnapshotExportReader(context.Background(), "/nonexistent/export.sock", c, "root", refresh, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		size int
		off  int64
	}{{4, -1}, {4, math.MaxInt64}, {3, 0}, {1, 1}, {5, 0}} {
		if _, err := r.ReadAt(make([]byte, tc.size), tc.off); err == nil {
			t.Fatal("range accepted", tc)
		}
	}
	if n, err := r.ReadAt(make([]byte, 1), 4); n != 0 || err != io.EOF {
		t.Fatal("trusted EOF", n, err)
	}
	if calls != 0 {
		t.Fatal("invalid range requested authority")
	}
	if _, err := r.ReadAt(make([]byte, 4), 0); err == nil || calls != 1 {
		t.Fatal("authority failure ignored")
	}
	if _, err := snapshotExportChunkLength(c, "root", math.MaxInt64); err == nil {
		t.Fatal("overflow index accepted")
	}
}

type exportDeadlineRecorder struct{ *httptest.ResponseRecorder }

func (*exportDeadlineRecorder) SetWriteDeadline(time.Time) error { return nil }
func TestSnapshotExportHelperRejectsAuthorityBeforeReading(t *testing.T) {
	c := exportTransportCommand()
	g := runtimeObservation()
	raw, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"valid", "start-scope", "release-scope", "expired", "changed-generation", "unknown-field", "invalid-index"} {
		t.Run(kind, func(t *testing.T) {
			scope := executiongrant.SnapshotExportReadScope
			now := time.Now()
			if kind == "release-scope" {
				scope = executiongrant.SnapshotExportReleaseScope
			}
			if kind == "expired" {
				now = now.Add(-2 * time.Minute)
			}
			grant, e := signer.SignSnapshotExport(scope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "start-scope" {
				grant, e = signer.Sign(c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, now)
				if e != nil {
					t.Fatal(e)
				}
			}
			source := &publicationWireSource{command: c, root: []byte("root"), data: []byte("data")}
			h := &runtimeHandler{manager: source, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				if kind == "changed-generation" {
					return hostruntime.GenerationObservation{}, nil
				}
				return g, nil
			}}
			in := RuntimeSnapshotExportReadRequest{Command: c, Grant: grant, Role: "root"}
			if kind == "invalid-index" {
				in.Index = math.MaxInt64
			}
			body, _ := json.Marshal(in)
			if kind == "unknown-field" {
				body = append(body[:len(body)-1], []byte(`,"extra":true}`)...)
			}
			req := httptest.NewRequest("POST", snapshotExportPrefix+"read", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := &exportDeadlineRecorder{httptest.NewRecorder()}
			h.ServeHTTP(w, req)
			if kind == "valid" {
				if w.Code != 200 || w.Body.String() != "root" || w.Header().Get("Content-Length") != strconv.Itoa(4) || source.reads.Load() != 1 {
					t.Fatal("valid read", w.Code, w.Body.String())
				}
			} else if w.Code == 200 || source.reads.Load() != 0 {
				t.Fatal("denied authority read bytes", kind, w.Code)
			}
		})
	}
}

type exportTerminalFake struct {
	runtimeFake
	command           hostruntime.ExportCommand
	lookups, releases int
}

func (f *exportTerminalFake) BeginSnapshotExport(context.Context, hostruntime.ExportCommand) (hostruntime.ExportStatus, error) {
	panic("lookup must not begin")
}
func (f *exportTerminalFake) AcquireSnapshotExportChunk(context.Context, hostruntime.ExportCommand, string, int64) (*hostruntime.ExportChunk, error) {
	panic("lookup must not read")
}
func (f *exportTerminalFake) LookupSnapshotExport(context.Context, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
	f.lookups++
	return hostruntime.ExportStatus{Version: 1, Command: f.command, CommandSHA256: f.command.SHA256(), State: "prepared"}, true, nil
}
func (f *exportTerminalFake) ReleaseSnapshotExport(_ context.Context, c hostruntime.ExportCommand, d hostruntime.ExportDecision) (hostruntime.ExportStatus, error) {
	f.releases++
	return hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}, nil
}
func TestSnapshotExportLookupCannotGrantBytesAndReleaseBindsDecision(t *testing.T) {
	c := exportTransportCommand()
	raw, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	source := &exportTerminalFake{command: c}
	h := &runtimeHandler{manager: source, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
		t.Error("historical path required fresh qualification")
		return hostruntime.GenerationObservation{}, nil
	}}
	request := func(action string, in any) int {
		t.Helper()
		body, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", snapshotExportPrefix+action, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if code := request("lookup", c); code != 200 || source.lookups != 1 {
		t.Fatal("lookup", code)
	}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	grant, e := signer.SignSnapshotExport(executiongrant.SnapshotExportReleaseScope, decision.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	changed := decision
	changed.Outcome = "verified"
	changed.ManifestSHA256 = strings.Repeat("a", 64)
	if code := request("release", RuntimeSnapshotExportReleaseRequest{Command: c, Decision: changed, Grant: grant}); code != 403 || source.releases != 0 {
		t.Fatal("decision substituted", code)
	}
	read, e := signer.SignSnapshotExport(executiongrant.SnapshotExportReadScope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if code := request("release", RuntimeSnapshotExportReleaseRequest{Command: c, Decision: decision, Grant: read}); code != 403 || source.releases != 0 {
		t.Fatal("read grant released reference", code)
	}
	if code := request("release", RuntimeSnapshotExportReleaseRequest{Command: c, Decision: decision, Grant: grant}); code != 200 || source.releases != 1 {
		t.Fatal("exact decision release", code)
	}
}
