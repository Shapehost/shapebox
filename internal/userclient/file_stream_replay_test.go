package userclient

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifyPinnedFileTransferUniqueReadOnly(t *testing.T) {
	dir := privateDir(t)
	c := openTest(t, "http://127.0.0.1:8080", dir)
	c.session = session{Cookie: "cookie", CSRF: "csrf", UserID: "user", ExpiresAt: time.Now().Add(time.Hour)}
	record := streamRecord("get", []byte("original"))
	id := record.ID
	dh, _ := record.Descriptor.SHA256()
	saved := streamRequestIdentity{
		fileRequestIdentity: fileRequestIdentity{1, "file_stream", c.cfg.Origin, c.session.UserID, id, id, strings.Repeat("c", 64), streamInputHash(record.Input)},
		TransferID:          id, CommandSHA256: record.Descriptor.CommandSHA256, DescriptorSHA256: dh,
	}
	verify := func(want bool) {
		t.Helper()
		if err := c.VerifyPinnedFileTransfer(id, id, record); (err == nil) != want {
			t.Fatalf("want valid=%v, got %v", want, err)
		}
	}
	const file = "request-stream-fixture.json"
	write := func(name string, v any) {
		t.Helper()
		if err := c.store.write(name, v); err != nil {
			t.Fatal(err)
		}
	}
	write("request-stream-unrelated.json", pendingRequest{Version: 1, Action: "create"})
	write("request-stream-legacy.json", saved.fileRequestIdentity)
	verify(false)
	for _, change := range []func(*streamRequestIdentity){
		func(x *streamRequestIdentity) { x.CommandSHA256 = "" },
		func(x *streamRequestIdentity) { x.DescriptorSHA256 = "" },
		func(x *streamRequestIdentity) { x.InputSHA256 = strings.Repeat("d", 64) },
		func(x *streamRequestIdentity) { x.UserID = "other" },
		func(x *streamRequestIdentity) { x.Project = "other" },
		func(x *streamRequestIdentity) { x.Machine = "other" },
		func(x *streamRequestIdentity) { x.Origin = "https://other.invalid" },
	} {
		bad := saved
		change(&bad)
		write(file, bad)
		verify(false)
		var unchanged streamRequestIdentity
		if err := c.store.read(file, &unchanged); err != nil || unchanged != bad {
			t.Fatal("verification changed saved state", err)
		}
	}
	write(file, saved)
	verify(true)
	const duplicate = "request-stream-second.json"
	write(duplicate, saved)
	verify(false)
	other := saved
	other.TransferID = strings.Repeat("e", 32)
	write(duplicate, other)
	verify(true)
	path := filepath.Join(dir, file)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, bytes.Replace(raw, []byte("{"), []byte(`{"transfer_id":"other",`), 1), 0600); err != nil {
		t.Fatal(err)
	}
	verify(false)
	write(file, saved)
	if err = os.Symlink(path, filepath.Join(dir, "request-stream-linked.json")); err != nil {
		t.Fatal(err)
	}
	verify(false)
}
