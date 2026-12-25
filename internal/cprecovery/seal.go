package cprecovery

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// A sealed backup is the four files of a verified backup directory in one
// USTAR stream, encrypted with AES-256-GCM in 1 MiB frames. The key is a
// 32-byte hex key file of the same form as the key-bundle wrapping key
// (generate-wrapping-key); use a separate key for backups. Each frame's nonce
// is a random 7-byte prefix, a 32-bit frame counter and a final-frame flag,
// and every frame authenticates the header, so frames cannot be reordered,
// dropped, truncated or moved to another file without detection.
const (
	sealedFile   = "backup.sealed"
	sealedFormat = "agents-cloud-control-plane-backup-sealed-v1"
	sealedCipher = "AES-256-GCM-STREAM-1MiB"
	sealFrame    = 1 << 20
	maxHeader    = 4 << 10
)

// sealWritten runs between writing and re-reading a sealed file; tests use
// it to damage the file the way a faulty disk would.
var sealWritten = func(string) {}

// sealOrder is the fixed member order inside a sealed backup.
var sealOrder = []string{manifestFile, inventoryFile, artifactsFile, dumpFile}

type sealHeader struct {
	Format      string    `json:"format"`
	Cipher      string    `json:"cipher"`
	KeyID       string    `json:"key_id"`
	NoncePrefix string    `json:"nonce_prefix"`
	CreatedAt   time.Time `json:"created_at"`
}

func sealNonce(prefix []byte, counter uint32, last bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[7:11], counter)
	if last {
		n[11] = 1
	}
	return n
}

func gcmFor(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealWriter encrypts a stream into frames. Close writes the final frame.
type sealWriter struct {
	w       io.Writer
	aead    cipher.AEAD
	prefix  []byte
	aad     []byte
	buf     []byte
	counter uint32
}

func (s *sealWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		room := sealFrame - len(s.buf)
		if room > len(p) {
			room = len(p)
		}
		s.buf = append(s.buf, p[:room]...)
		p = p[room:]
		// A full frame is written only once more data follows, so the
		// final frame is never empty unless the whole stream is.
		if len(s.buf) == sealFrame && len(p) > 0 {
			if err := s.frame(false); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (s *sealWriter) frame(last bool) error {
	if s.counter == ^uint32(0) {
		return errors.New("sealed backup exceeds frame limit")
	}
	ct := s.aead.Seal(nil, sealNonce(s.prefix, s.counter, last), s.buf, s.aad)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(ct)))
	if _, err := s.w.Write(size[:]); err != nil {
		return err
	}
	if _, err := s.w.Write(ct); err != nil {
		return err
	}
	s.counter++
	s.buf = s.buf[:0]
	return nil
}

func (s *sealWriter) Close() error { return s.frame(true) }

// sealReader authenticates frames in order and yields plaintext only from
// frames that verified. Data after the final frame is refused.
type sealReader struct {
	r       *bufio.Reader
	aead    cipher.AEAD
	prefix  []byte
	aad     []byte
	plain   []byte
	counter uint32
	done    bool
}

func (s *sealReader) Read(p []byte) (int, error) {
	for len(s.plain) == 0 {
		if s.done {
			return 0, io.EOF
		}
		if err := s.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.plain)
	s.plain = s.plain[n:]
	return n, nil
}

var errSealed = errors.New("sealed backup is damaged, truncated or sealed with another key")

func (s *sealReader) next() error {
	var size [4]byte
	if _, err := io.ReadFull(s.r, size[:]); err != nil {
		return errSealed
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < uint32(s.aead.Overhead()) || n > sealFrame+uint32(s.aead.Overhead()) {
		return errSealed
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(s.r, ct); err != nil {
		return errSealed
	}
	// The final flag is not stored: try it as an inner frame first, and as
	// the final frame only when that fails, so either way it authenticates.
	plain, err := s.aead.Open(nil, sealNonce(s.prefix, s.counter, false), ct, s.aad)
	if err != nil {
		if plain, err = s.aead.Open(nil, sealNonce(s.prefix, s.counter, true), ct, s.aad); err != nil {
			return errSealed
		}
		s.done = true
		if _, err := s.r.ReadByte(); err != io.EOF {
			return errSealed
		}
	}
	s.counter++
	s.plain = plain
	return nil
}

// sealMemberHeader leaves the tar format to archive/tar: USTAR while the
// size fits its 8 GiB field, PAX for a larger dump. tar.Reader reads both.
func sealMemberHeader(name string, size int64) *tar.Header {
	return &tar.Header{Name: name, Mode: 0o600, Size: size, Typeflag: tar.TypeReg}
}

// SealBackup writes dir/backup.sealed from the four protected files of a
// backup that VerifyBackup accepts, then re-reads the sealed file and checks
// every member against the manifest. It returns the sealed file's digest and
// the key identifier. The plaintext files are left for the caller to remove.
func SealBackup(dir, keyPath, wantManifest string) (FileDigest, string, error) {
	v, err := VerifyBackup(dir)
	if err != nil {
		return FileDigest{}, "", err
	}
	if v.ManifestSHA256 != wantManifest {
		return FileDigest{}, "", refuse("seal", "manifest changed after scratch restore")
	}
	key, keyID, err := readWrappingKey(keyPath)
	if err != nil {
		return FileDigest{}, "", refuse("seal", "backup encryption key must be a protected file of 32 hex-encoded bytes")
	}
	defer clear(key)
	aead, err := gcmFor(key)
	if err != nil {
		return FileDigest{}, "", refuse("seal", "cipher unavailable")
	}
	prefix := make([]byte, 7)
	if _, err = rand.Read(prefix); err != nil {
		return FileDigest{}, "", refuse("seal", "random nonce unavailable")
	}
	header, _ := json.Marshal(sealHeader{Format: sealedFormat, Cipher: sealedCipher, KeyID: keyID, NoncePrefix: hex.EncodeToString(prefix), CreatedAt: time.Now().UTC()})
	aad := sha256.Sum256(header)
	path := filepath.Join(dir, sealedFile)
	// Bind the digest to this writer, even if a different valid seal of
	// the same plaintext is substituted before the readback.
	written := sha256.New()
	err = writePrivateStream(path, func(w io.Writer) error {
		w = io.MultiWriter(w, written)
		if _, err := w.Write(append(header, '\n')); err != nil {
			return err
		}
		sw := &sealWriter{w: w, aead: aead, prefix: prefix, aad: aad[:], buf: make([]byte, 0, sealFrame)}
		tw := tar.NewWriter(sw)
		for _, name := range sealOrder {
			f, st, err := openProtected(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			if err = tw.WriteHeader(sealMemberHeader(name, st.Size())); err == nil {
				var n int64
				n, err = io.Copy(tw, f)
				if err == nil && n != st.Size() {
					err = errors.New("backup file changed while sealing")
				}
			}
			f.Close()
			if err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return sw.Close()
	})
	if err != nil {
		return FileDigest{}, "", refuse("seal", "sealed backup could not be written")
	}
	sealWritten(path)
	if _, err = OpenSealed(path, keyPath, v.ManifestSHA256, ""); err != nil {
		return FileDigest{}, "", err
	}
	sum, n, err := hashProtected(path)
	if err != nil {
		return FileDigest{}, "", refuse("seal", err.Error())
	}
	if sum != hex.EncodeToString(written.Sum(nil)) {
		return FileDigest{}, "", refuse("seal", "sealed bytes changed after writing")
	}
	return FileDigest{SHA256: sum, Bytes: n}, keyID, nil
}

// OpenSealed authenticates a sealed backup and checks that it holds exactly
// the four backup files, each equal to the digest the sealed manifest
// records. When wantManifest is set, the sealed manifest must have that
// SHA-256. When out is set, out must not exist; it is created as a private
// directory holding the plaintext backup, usable by verify-backup, restore
// and verify-restore. It returns the sealed manifest's SHA-256.
func OpenSealed(path, keyPath, wantManifest, out string) (string, error) {
	if wantManifest != "" && !hex64.MatchString(wantManifest) {
		return "", refuse("unseal", "invalid backup manifest SHA-256")
	}
	key, keyID, err := readWrappingKey(keyPath)
	if err != nil {
		return "", refuse("unseal", "backup encryption key must be a protected file of 32 hex-encoded bytes")
	}
	defer clear(key)
	f, _, err := openProtected(path)
	if err != nil {
		return "", refuse("unseal", err.Error())
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	line, err := br.ReadSlice('\n')
	if err != nil || len(line) > maxHeader {
		return "", refuse("unseal", "sealed backup header is malformed")
	}
	header := bytes.TrimSuffix(line, []byte("\n"))
	var h sealHeader
	if strictJSON(header, &h) != nil || h.Format != sealedFormat || h.Cipher != sealedCipher {
		return "", refuse("unseal", "sealed backup header is malformed")
	}
	if h.KeyID != keyID {
		return "", refuse("unseal", "sealed backup was sealed with another key")
	}
	prefix, err := hex.DecodeString(h.NoncePrefix)
	if err != nil || len(prefix) != 7 {
		return "", refuse("unseal", "sealed backup header is malformed")
	}
	aead, err := gcmFor(key)
	if err != nil {
		return "", refuse("unseal", "cipher unavailable")
	}
	aad := sha256.Sum256(header)
	sr := &sealReader{r: br, aead: aead, prefix: prefix, aad: aad[:]}
	tr := tar.NewReader(sr)
	var manifest BackupManifest
	var raw bytes.Buffer
	var manifestSHA string
	got := map[string]FileDigest{}
	for i, name := range sealOrder {
		hdr, err := tr.Next()
		if err != nil {
			return "", refuse("unseal", errSealed.Error())
		}
		if hdr.Name != name || hdr.Typeflag != tar.TypeReg || hdr.Size < 0 {
			return "", refuse("unseal", "sealed backup members are malformed")
		}
		if limit := sealedMemberLimit(name); i < 3 && hdr.Size > limit {
			return "", refuseErr("unseal", &DocumentTooLargeError{Name: "sealed " + name, Bytes: hdr.Size, Limit: limit})
		}
		h := sha256.New()
		var sink io.Writer = h
		if name == manifestFile {
			sink = io.MultiWriter(h, &raw)
		}
		if out != "" && name != manifestFile {
			err = writePrivateStream(filepath.Join(out, name), func(w io.Writer) error {
				_, err := io.Copy(io.MultiWriter(sink, w), tr)
				return err
			})
		} else {
			_, err = io.Copy(sink, tr)
		}
		if err != nil {
			return "", refuse("unseal", errSealed.Error())
		}
		sum := hex.EncodeToString(h.Sum(nil))
		got[name] = FileDigest{SHA256: sum, Bytes: hdr.Size}
		if name == manifestFile {
			// The manifest is the first member. Check the recovery point
			// before creating output or writing any plaintext.
			manifestSHA = sum
			if wantManifest != "" && manifestSHA != wantManifest {
				return "", refuse("unseal", "sealed backup holds a different manifest")
			}
			if strictJSON(raw.Bytes(), &manifest) != nil || manifest.Format != backupFormat {
				return "", refuse("unseal", "sealed manifest is malformed")
			}
			if out != "" {
				if err = createPrivateDir(out); err != nil {
					return "", refuse("unseal", err.Error())
				}
			}
		}
	}
	if _, err = tr.Next(); err != io.EOF {
		return "", refuse("unseal", "sealed backup members are malformed")
	}
	// Drain the tar padding so the final frame and trailing data are checked.
	if _, err = io.Copy(io.Discard, sr); err != nil || !sr.done {
		return "", refuse("unseal", errSealed.Error())
	}
	for _, name := range []string{dumpFile, inventoryFile, artifactsFile} {
		if want, ok := manifest.Files[name]; !ok || want != got[name] {
			return "", refuse("unseal", name+" does not match the sealed manifest")
		}
	}
	// A frame containing only the tar end blocks can be lost after all
	// four members were read. VerifyBackup cannot see the sealed envelope,
	// so withhold its required manifest until every check above succeeds.
	if out != "" {
		if err := writePrivateStream(filepath.Join(out, manifestFile), func(w io.Writer) error {
			_, err := raw.WriteTo(w)
			return err
		}); err != nil {
			return "", refuse("unseal", "sealed manifest could not be written")
		}
	}
	return manifestSHA, nil
}

// writePrivateStream exclusively creates a 0600 file under a protected parent,
// fills it from fill, and fsyncs the file and its directory. A failed write
// removes the partial file.
func writePrivateStream(path string, fill func(io.Writer) error) error {
	if err := guardOutputParent(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return errors.New("output already exists or cannot be created")
	}
	bw := bufio.NewWriterSize(f, 256<<10)
	err = f.Chmod(0o600)
	if err == nil {
		err = fill(bw)
	}
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// sealedMemberLimit is the size bound of a sealed document member; it matches
// the bound VerifyBackup applies to the unsealed file.
func sealedMemberLimit(name string) int64 {
	if name == artifactsFile {
		return maxArtifactsDocumentBytes
	}
	return maxDocumentBytes
}
