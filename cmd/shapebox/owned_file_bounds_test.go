package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestWithOwnedFileBoundsConsumption(t *testing.T) {
	fail := errors.New("input refused")
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		n    int
		err  error
		want error
	}{
		{"unread", 0, nil, fail},
		{"partial", 2, nil, fail},
		{"exact", 3, nil, nil},
		{"consumer error", 3, errors.New("private detail"), fail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := withOwnedFileBounds(path, 1, 3, 0077, fail, func(r io.Reader) error {
				if _, err := io.ReadFull(r, make([]byte, tc.n)); err != nil {
					t.Fatal(err)
				}
				return tc.err
			})
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if raw, err := readOwnedFileBounds(path, 0, 3, 0077, fail); err != nil || len(raw) != 0 {
		t.Fatalf("empty input: %q, %v", raw, err)
	}
}

func TestWithOwnedFileBoundsDescriptorChanges(t *testing.T) {
	fail := errors.New("input refused")
	for _, tc := range []struct {
		name   string
		change func(string) error
		want   string
	}{
		{"growth", func(p string) error { return os.WriteFile(p, []byte("abcdef"), 0600) }, "abcd"},
		{"truncation", func(p string) error { return os.Truncate(p, 1) }, "a"},
		{"mode", func(p string) error { return os.Chmod(p, 0400) }, "abc"},
		{"link added", func(p string) error { return os.Link(p, p+".link") }, "abc"},
		{"replacement", func(p string) error {
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.WriteFile(p, []byte("xyz"), 0600)
		}, "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input")
			if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			var data []byte
			got := withOwnedFileBounds(path, 1, 64, 0077, fail, func(r io.Reader) error {
				if err := tc.change(path); err != nil {
					t.Fatal(err)
				}
				var err error
				data, err = io.ReadAll(r)
				return err
			})
			if got != fail || string(data) != tc.want {
				t.Fatalf("read %q, got %v, want %q and refusal", data, got, tc.want)
			}
		})
	}
}
