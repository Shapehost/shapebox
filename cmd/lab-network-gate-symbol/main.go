// lab-network-gate-symbol resolves one fixed lab observation boundary. It never
// attaches to a process or modifies an executable.
package main

import (
	"crypto/sha256"
	"debug/elf"
	"debug/gosym"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
)

const boundary = "github.com/shapehost/shapebox/internal/hostruntime.(*persistentSession).activateCheckpointNetwork"

func run() error {
	path := flag.String("binary", "", "pinned helper ELF")
	pin := flag.String("sha256", "", "expected helper digest")
	flag.Parse()
	if flag.NArg() != 0 || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(*pin) {
		return fmt.Errorf("invalid symbol request")
	}
	before, e := os.Lstat(*path)
	if e != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > 128<<20 {
		return fmt.Errorf("unsafe helper image")
	}
	f, e := os.Open(*path)
	if e != nil {
		return e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(before, opened) {
		return fmt.Errorf("helper image changed")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 128<<20+1))
	if e != nil || n != before.Size() || hex.EncodeToString(h.Sum(nil)) != *pin {
		return fmt.Errorf("helper image digest differs")
	}
	image, e := elf.NewFile(f)
	if e != nil {
		return e
	}
	defer image.Close()
	if image.Type != elf.ET_EXEC || image.Machine != elf.EM_X86_64 {
		return fmt.Errorf("lab gate currently requires non-PIE Linux amd64 helper")
	}
	text, pcln := image.Section(".text"), image.Section(".gopclntab")
	if text == nil || pcln == nil || pcln.Size > 64<<20 {
		return fmt.Errorf("bounded Go symbol table required")
	}
	data, e := pcln.Data()
	if e != nil {
		return e
	}
	table, e := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if e != nil {
		return e
	}
	function := table.LookupFunc(boundary)
	if function == nil || function.Entry < text.Addr || function.End > text.Addr+text.Size || function.End <= function.Entry {
		return fmt.Errorf("exact non-inlined observation boundary absent")
	}
	after, e := os.Lstat(*path)
	if e != nil || !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return fmt.Errorf("helper image changed")
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Version      int    `json:"version"`
		Symbol       string `json:"symbol"`
		Entry        uint64 `json:"entry"`
		End          uint64 `json:"end"`
		SHA256       string `json:"sha256"`
		Architecture string `json:"architecture"`
	}{1, boundary, function.Entry, function.End, *pin, "amd64"})
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "lab gate symbol resolution refused:", e)
		os.Exit(1)
	}
}
