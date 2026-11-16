//go:build linux

package guestfilestream

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestConsumeCommittedSealsVerifiedBytes(t *testing.T) {
	e, root := engineFixture(t)
	data := []byte("signed apk fixture")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	r, err := e.Commit(context.Background(), c, d)
	if err != nil {
		t.Fatal(err)
	}
	err = e.ConsumeCommitted(context.Background(), c, d, r, func(f *os.File) error {
		if _, err := f.WriteAt([]byte("x"), 0); err == nil {
			t.Fatal("sealed bytes writable")
		}
		if err := os.WriteFile(filepath.Join(root, "workspace", c.Name), []byte("changed tenant file"), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(f)
		if err != nil || string(got) != string(data) {
			t.Fatal("verified snapshot changed", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	err = e.ConsumeCommitted(context.Background(), c, d, r, func(*os.File) error { called = true; return nil })
	if err == nil || called {
		t.Fatal("changed content consumed")
	}
}
func TestConsumeRejectsUncommittedAndReplacement(t *testing.T) {
	e, root := engineFixture(t)
	data := []byte("apk")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	r := receipt(c, &d, "committed")
	called := false
	consume := func(*os.File) error { called = true; return nil }
	if err := e.ConsumeCommitted(context.Background(), c, d, r, consume); err == nil || called {
		t.Fatal("uncommitted consumed")
	}
	r, err := e.Commit(context.Background(), c, d)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "workspace", c.Name)
	if err = os.Rename(name, name+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.ConsumeCommitted(context.Background(), c, d, r, consume); err == nil || called {
		t.Fatal("replacement inode consumed")
	}
}
