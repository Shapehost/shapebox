//go:build linux

package localhelper

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type refusingRecovery struct{ calls int }

func (f *refusingRecovery) RecoverStopped(context.Context, hostruntime.RecoveryRequest) (hostruntime.RecoveryReceipt, error) {
	f.calls++
	return hostruntime.RecoveryReceipt{}, errors.New("unsafe dead-owner proof")
}
func recoveryBody() string {
	return `{"operation_id":"` + strings.Repeat("a", 32) + `","command_sha256":"` + strings.Repeat("b", 64) + `","recovery_id":"` + strings.Repeat("c", 32) + `"}`
}
func TestOperatorRecoveryStrictInputAndNoRetry(t *testing.T) {
	for _, tc := range []struct {
		method, path, body string
		status, calls      int
	}{
		{"GET", "/v1/operator/runtime-recover", recoveryBody(), 400, 0},
		{"POST", "/v1/operator/runtime-recover?x=1", recoveryBody(), 400, 0},
		{"POST", "/v1/operator/runtime-recover?", recoveryBody(), 400, 0},
		{"POST", "/v1/operator/runtime-recover", `{}`, 400, 0},
		{"POST", "/v1/operator/runtime-recover", recoveryBody() + `{}`, 400, 0},
		{"POST", "/v1/operator/runtime-recover", strings.Replace(recoveryBody(), `"operation_id"`, `"other"`, 1), 400, 0},
		{"POST", "/v1/operator/runtime-recover", recoveryBody(), 409, 1},
	} {
		fake := &refusingRecovery{}
		request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		serveOperatorRecovery(response, request, fake)
		if response.Code != tc.status || fake.calls != tc.calls {
			t.Fatalf("%s: status%d calls%d", tc.path, response.Code, fake.calls)
		}
		if strings.Contains(response.Body.String(), "unsafe dead-owner proof") {
			t.Fatal("internal error exposed")
		}
	}
}

// operatorSocketDir returns a private directory with a short name for the
// operator socket tests. startOperatorRecovery refuses a recovery.sock path
// longer than 100 bytes (sun_path), and t.TempDir() names its directory after
// the test: under TMPDIR=/root/tmp the 63-byte name of
// TestOperatorRecoverySocketRefusesExistingLeafAndClosedAdmission put the path
// at up to 101 bytes, so the test failed on the runner's TMPDIR, not on the
// code.
func operatorSocketDir(t *testing.T) string {
	t.Helper()
	d, e := os.MkdirTemp("", "ors")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}
func TestOperatorRecoverySocketPrivateAndReplacementPreserved(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership")
	}
	config := Config{SocketPath: filepath.Join(operatorSocketDir(t), "helper.sock")}
	fake := &refusingRecovery{}
	stop, e := startOperatorRecovery(context.Background(), config, fake, func() (func(), bool) { return func() {}, true })
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	path := OperatorRecoverySocket(config)
	st, e := os.Lstat(path)
	if e != nil || st.Mode().Perm() != 0600 || st.Mode()&os.ModeSocket == 0 {
		t.Fatal("operator socket mode", e)
	}
	response, e := unixHTTP(path).Post("http://helper/v1/operator/runtime-recover", "application/json", strings.NewReader(recoveryBody()))
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatal(response.StatusCode)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	stop()
	raw, e := os.ReadFile(path)
	if e != nil || string(raw) != "foreign" {
		t.Fatal("replacement was removed", e)
	}
}
func TestOperatorRecoverySocketRefusesExistingLeafAndClosedAdmission(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership")
	}
	config := Config{SocketPath: filepath.Join(operatorSocketDir(t), "helper.sock")}
	path := OperatorRecoverySocket(config)
	if e := os.WriteFile(path, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if stop, e := startOperatorRecovery(context.Background(), config, &refusingRecovery{}, func() (func(), bool) { return nil, false }); e == nil {
		stop()
		t.Fatal("existing operator socket adopted")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	fake := &refusingRecovery{}
	stop, e := startOperatorRecovery(context.Background(), config, fake, func() (func(), bool) { return nil, false })
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	response, e := unixHTTP(path).Post("http://helper/v1/operator/runtime-recover", "application/json", strings.NewReader(recoveryBody()))
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 503 || fake.calls != 0 {
		t.Fatal("closed recovery admitted")
	}
}
