package main

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestCommitWritesAuthenticatedRequestWithoutReadingReply(t *testing.T) {
	var b bytes.Buffer
	s := session{Cookie: "private-cookie", CSRF: "private-csrf"}
	if e := sendCommit(&b, "https://127.0.0.1:8443", "/v1/projects/owned/commit", s); e != nil {
		t.Fatal(e)
	}
	r, e := http.ReadRequest(bufio.NewReader(&b))
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(r.Body)
	if r.Method != "POST" || r.URL.Path != "/v1/projects/owned/commit" || string(body) != "{}" || r.Header.Get("X-CSRF-Token") != s.CSRF || r.Header.Get("Origin") != "https://127.0.0.1:8443" {
		t.Fatal("request binding differs")
	}
	c, e := r.Cookie("__Host-agents-cloud")
	if e != nil || c.Value != s.Cookie {
		t.Fatal("cookie binding differs")
	}
}
func TestProtectedRejectsLinksAndPublicFiles(t *testing.T) {
	base, e := os.MkdirTemp(os.Getenv("HOME"), ".file-fault-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	path := filepath.Join(base, "input")
	if e = os.WriteFile(path, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(path, 32); e != nil {
		t.Skip("trusted private ancestor unavailable")
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(path, 32); e == nil {
		t.Fatal("public accepted")
	}
	os.Chmod(path, 0600)
	if _, e = protected(path, 2); e == nil {
		t.Fatal("oversize accepted")
	}
	link := filepath.Join(base, "alias")
	if e = os.Link(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(path, 32); e == nil {
		t.Fatal("hardlink accepted")
	}
	os.Remove(link)
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = protected(link, 32); e == nil {
		t.Fatal("symlink accepted")
	}
}

func TestAwaitCloseRequiresExactBoundedSignal(t *testing.T) {
	for _, input := range []string{"", "close", "close\r\n", "closed\n", "close \n", "secret-long-unbounded-input"} {
		if e := awaitClose(bytes.NewBufferString(input)); e == nil {
			t.Fatal("malformed close accepted")
		}
	}
	if e := awaitClose(bytes.NewBufferString("close\n")); e != nil {
		t.Fatal(e)
	}
}
