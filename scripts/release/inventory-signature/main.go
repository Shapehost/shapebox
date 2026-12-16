//go:build linux || darwin

// Command inventory-signature prepares or verifies a detached Ed25519
// signature over a reviewed set of offline SPDX records. It never loads a
// private key or changes the release manifest's trust boundary.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const domain = "shapebox/inventory-evidence/v1\x00"
const dec15 = "4b4fd2469c6d896c8b33319b070bdc7647214b33"

const dec16 = "099cfea86a52a515d07a9c2e60eaacddbbc9894c"

type record struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type inventory struct {
	GuestSource string   `json:"guest_source"`
	Records     []record `json:"records"`
}

func reviewed(source string) ([]record, error) {
	var docs []record
	switch source {
	case dec16:
		docs = []record{
			{"rel12-minimal-099cfea86-2026-12-16.spdx.json", "c4152bca8c01c7a803d2d3505cb9d5ba7f5344758464e5de09eee3d91f53df16"},
			{"rel12-desktop-099cfea86-2026-12-16.spdx.json", "c3eef963385af97c404afe4b3666db47f4a3f368bd621112ec25e3580faac4a0"},
			{"rel12-disks-099cfea86-2026-12-16.spdx.json", "5b7d1a675fb403c971904108750406a3b6f9f49448d9f0177cda8270169237d5"},
			{"rel12-runtime-2026-12-16.spdx.json", "7436295c57bc6527092d8f38d7edf769de832330251228f63ddd94bac7741c44"},
			{"rel12-compose-postgres-amd64-2026-12-16.spdx.json", "39e15db8eb7b1f22ef2d5c7c80cca64f46d23b4755e0ef24247356b3f8165d6f"},
		}
	case dec15:
		docs = []record{
			{"rel12-minimal-4b4fd2469-2026-12-15.spdx.json", "a9bc0a58114f59d532e75fdabf55ec39666ad5079bbb897ec6dec856102b83ec"},
			{"rel12-desktop-4b4fd2469-2026-12-15.spdx.json", "3c9cb1f32701d9bcc07381a61ec240f7aa9843221d03115e52b40cf77de7ab2b"},
			{"rel12-runtime-2026-12-15.spdx.json", "210cbeb845e535bccd07f987bcd900ca374f5baa636510beaeb0e46cebd7abec"},
		}
	default:
		return nil, errors.New("unknown guest source")
	}
	// This is a separate ARM64 development image, not a Linux guest dependency.
	return append(docs, record{"rel12-compose-postgres-2026-12-14.spdx.json", "d0dff0bbcccba4ce2c03f958d3c2466644753867010bd146623851f8af6cee32"}), nil
}

func check(root *os.Root, doc record) error {
	const limit = 1 << 20
	expected, err := root.Lstat(doc.Name)
	if err != nil || !expected.Mode().IsRegular() {
		return errors.New("expected a regular file")
	}
	f, err := root.OpenFile(doc.Name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(expected, st) || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit {
		return errors.New("invalid document")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil || n != st.Size() || hex.EncodeToString(h.Sum(nil)) != doc.SHA256 {
		return errors.New("unexpected document bytes")
	}
	return nil
}

func message(directory, source string) ([]byte, error) {
	docs, err := reviewed(source)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	for _, doc := range docs {
		if err := check(root, doc); err != nil {
			return nil, fmt.Errorf("cannot verify %s: %w", doc.Name, err)
		}
	}
	data, err := json.Marshal(inventory{source, docs})
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), data...), nil
}

func run(args []string, out io.Writer) error {
	if !(len(args) == 3 && args[0] == "prepare" || len(args) == 5 && args[0] == "verify") {
		return errors.New("usage: inventory-signature prepare DIRECTORY GUEST_COMMIT | verify DIRECTORY GUEST_COMMIT PUBLIC_KEY_HEX SIGNATURE_HEX")
	}
	msg, err := message(args[1], args[2])
	if err != nil {
		return err
	}
	if args[0] == "prepare" {
		_, err = out.Write(msg)
		return err
	}
	pub, err := hex.DecodeString(args[3])
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("expected trusted raw Ed25519 public key")
	}
	sig, err := hex.DecodeString(args[4])
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return errors.New("inventory signature refused")
	}
	_, err = fmt.Fprintf(out, "Verified offline SPDX records for guest source %s. No artifact or installation verified.\n", args[2])
	return err
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
