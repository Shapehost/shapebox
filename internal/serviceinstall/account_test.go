package serviceinstall

import (
	"bytes"
	"io"
	"testing"
)

func TestCommandOutputLimit(t *testing.T) {
	// Hide WriterTo so io.Copy also exercises the destination's method set.
	copyOutput := func(dst io.Writer, n int) (int64, error) {
		return io.Copy(dst, struct{ io.Reader }{bytes.NewReader(make([]byte, n))})
	}
	var out boundedOutput
	if n, err := copyOutput(&out, 16384); err != nil || n != 16384 {
		t.Fatal("exact limit refused", n, err)
	}
	if n, err := copyOutput(&out, 1); err == nil || n != 0 {
		t.Fatal("extra byte accepted", n, err)
	}
	var large boundedOutput
	if n, err := copyOutput(&large, 16385); err == nil || n > 16384 {
		t.Fatal("oversized copy accepted", n, err)
	}
}
