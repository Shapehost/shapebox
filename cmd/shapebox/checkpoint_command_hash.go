package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"

	"github.com/shapehost/shapebox/internal/userclient"
)

// admissionResponseLimit is the user client's response bound plus the newline
// that `shapebox user ...` appends when it prints a response.
const admissionResponseLimit = 2<<20 + 1

// checkpointCommandHashCommand prints the operation and typed command hash
// that an installed node-agent delivery needs (--operation/--checkpoint and
// --command-sha256), from a response already saved by an authenticated
// `shapebox user` admission or status call. It is offline: it opens no profile,
// sends no request, and reads no credential; it grants nothing, because the
// node re-fetches the command over mTLS and refuses any other hash.
func checkpointCommandHashCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("checkpoint command-hash", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	kind := f.String("kind", "", strings.Join(userclient.CheckpointCommandHashKinds(), ", "))
	path := f.String("input-file", "", "absolute saved admission response")
	if f.Parse(args) != nil || f.NArg() != 0 || *kind == "" || *path == "" {
		return errors.New("usage: shapebox checkpoint command-hash --kind " + strings.Join(userclient.CheckpointCommandHashKinds(), "|") + " --input-file FILE")
	}
	raw, e := readOwnedFile(*path, admissionResponseLimit, errors.New("admission response must be an owned regular single-link absolute file, not writable by other users, at most 2097153 bytes"))
	if e != nil {
		return e
	}
	result, e := userclient.CheckpointCommandHash(*kind, raw)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
