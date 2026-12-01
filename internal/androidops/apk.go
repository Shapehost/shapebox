package androidops

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxManifest = 1 << 20

// SupportedNativeABI is the only native ABI the pinned Android template runs
// (androidruntime.TemplateLimitations().NativeABIs; a test binds the two).
const SupportedNativeABI = "x86_64"

// RefusalNativeABI is the typed install refusal for an APK that ships native
// libraries but none for SupportedNativeABI. The guest returns it before
// anything is sent to the package manager.
const RefusalNativeABI = "apk_native_abi_unsupported"

// OtherABI reports a native-library directory that is not a known Android ABI
// name (for example a nested or misspelled directory). The package manager
// never matches it, so it counts as native code without an x86_64 build.
const OtherABI = "other"

// knownABIs are the Android ABI directory names reported by name, sorted.
var knownABIs = []string{"arm64-v8a", "armeabi", "armeabi-v7a", "mips", "mips64", "riscv64", "x86", "x86_64"}

// APK is what the guest reads from a sealed APK before it installs anything.
type APK struct {
	Package string
	// NativeABIs lists, sorted and unique, the ABI of every native library the
	// package manager would consider (see nativeABI): a known ABI name or
	// OtherABI. Empty means the APK is ABI-neutral (no native code).
	NativeABIs []string
}

// Installable reports whether the package manager can select an ABI the
// template runs: the APK has no native libraries, or it has an x86_64 build.
func (a APK) Installable() bool {
	return len(a.NativeABIs) == 0 || slices.Contains(a.NativeABIs, SupportedNativeABI)
}

// ValidRefusedABIs reports whether abis is a typed refusal's ABI list: one to
// all reportable names, strictly sorted, and without the supported ABI.
func ValidRefusedABIs(abis []string) bool {
	if len(abis) == 0 || len(abis) > len(knownABIs)+1 {
		return false
	}
	for i, abi := range abis {
		if abi == SupportedNativeABI || (abi != OtherABI && !slices.Contains(knownABIs, abi)) || (i > 0 && abis[i-1] >= abi) {
			return false
		}
	}
	return true
}

// nativeABI applies the package manager's native-library rule
// (NativeLibraryHelper's iterator, non-debuggable form) to one archive entry
// name: an entry under lib/, at least 14 bytes, whose last path element is a
// safe file name starting with "lib" and ending in ".so". The ABI is the text
// between "lib/" and the last slash, and is reported as a known ABI name or
// OtherABI. Directories, other files and entries outside lib/ are not native
// libraries and make no ABI claim.
func nativeABI(name string) (string, bool) {
	if !strings.HasPrefix(name, "lib/") || len(name) < 14 {
		return "", false
	}
	slash := strings.LastIndexByte(name, '/')
	base := name[slash+1:]
	if base == "" || !safeLibraryName(base) || !strings.HasPrefix(base, "lib") || !strings.HasSuffix(base, ".so") {
		return "", false
	}
	if slash < len("lib/") {
		return OtherABI, true
	}
	if abi := name[len("lib/"):slash]; slices.Contains(knownABIs, abi) {
		return abi, true
	}
	return OtherABI, true
}

// safeLibraryName is the package manager's isFilenameSafe character set.
func safeLibraryName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("+,-./=_", c) >= 0) {
			return false
		}
	}
	return true
}

// APKPackage reads only a bounded binary AndroidManifest.xml from the verified
// APK. Resource references, duplicate manifests and ambiguous package attributes
// are rejected; no external parser, executable or caller path is involved.
func APKPackage(r io.ReaderAt, size int64) (string, error) {
	a, e := InspectAPK(r, size)
	return a.Package, e
}

// InspectAPK reads the package name (as APKPackage) and the native-library
// ABIs named by the archive's central directory. It never decompresses a
// library; on any error the returned APK is empty.
func InspectAPK(r io.ReaderAt, size int64) (APK, error) {
	if size < 22 || size > 64<<20 {
		return APK{}, ErrInvalid
	}
	tail := make([]byte, min(size, 65557))
	if _, e := r.ReadAt(tail, size-int64(len(tail))); e != nil {
		return APK{}, ErrInvalid
	}
	end := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if bytes.Equal(tail[i:i+4], []byte{'P', 'K', 5, 6}) && i+22+int(binary.LittleEndian.Uint16(tail[i+20:])) == len(tail) {
			end = i
			break
		}
	}
	if end < 0 {
		return APK{}, ErrInvalid
	}
	eocd := tail[end:]
	count := binary.LittleEndian.Uint16(eocd[10:])
	cdSize := int64(binary.LittleEndian.Uint32(eocd[12:]))
	cdOffset := int64(binary.LittleEndian.Uint32(eocd[16:]))
	if binary.LittleEndian.Uint32(eocd[4:]) != 0 || binary.LittleEndian.Uint16(eocd[8:]) != count || count < 1 || count > 4096 || cdSize > 4<<20 || cdOffset+cdSize > size-int64(len(tail))+int64(end) {
		return APK{}, ErrInvalid
	}
	archive, e := zip.NewReader(r, size)
	if e != nil || len(archive.File) != int(count) {
		return APK{}, ErrInvalid
	}
	var manifest *zip.File
	var abis []string
	for _, file := range archive.File {
		if file.Name == "AndroidManifest.xml" {
			if manifest != nil {
				return APK{}, ErrInvalid
			}
			manifest = file
		}
		if abi, ok := nativeABI(file.Name); ok && !slices.Contains(abis, abi) {
			abis = append(abis, abi)
		}
	}
	slices.Sort(abis)
	if manifest == nil || manifest.UncompressedSize64 == 0 || manifest.UncompressedSize64 > maxManifest {
		return APK{}, ErrInvalid
	}
	stream, e := manifest.Open()
	if e != nil {
		return APK{}, ErrInvalid
	}
	defer stream.Close()
	raw, e := io.ReadAll(io.LimitReader(stream, maxManifest+1))
	if e != nil || len(raw) > maxManifest || uint64(len(raw)) != manifest.UncompressedSize64 {
		return APK{}, ErrInvalid
	}
	p, e := manifestPackage(raw)
	if e != nil {
		return APK{}, e
	}
	return APK{Package: p, NativeABIs: abis}, nil
}
func manifestPackage(raw []byte) (string, error) {
	u16 := func(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
	u32 := func(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
	if len(raw) < 8 || u16(raw) != 3 || u16(raw[2:]) != 8 || int(u32(raw[4:])) != len(raw) {
		return "", ErrInvalid
	}
	var pool []string
	root := false
	packageName := ""
	depth := 0
	chunks := 0
	for off := 8; off < len(raw); {
		if len(raw)-off < 8 || chunks >= 4096 {
			return "", ErrInvalid
		}
		chunks++
		header := int(u16(raw[off+2:]))
		size := int(u32(raw[off+4:]))
		kind := u16(raw[off:])
		if header < 8 || size < header || size > len(raw)-off {
			return "", ErrInvalid
		}
		chunk := raw[off : off+size]
		off += size
		switch kind {
		case 1:
			if pool != nil || root {
				return "", ErrInvalid
			}
			var e error
			pool, e = manifestStrings(chunk)
			if e != nil {
				return "", e
			}
		case 0x102:
			if pool == nil || header != 16 || size < 36 {
				return "", ErrInvalid
			}
			ns, name := u32(chunk[16:]), u32(chunk[20:])
			start, step, count := int(u16(chunk[24:])), int(u16(chunk[26:])), int(u16(chunk[28:]))
			if start < 20 || step != 20 || count > 1024 || 16+start+count*step > size {
				return "", ErrInvalid
			}
			if !root {
				if depth != 0 || ns != 0xffffffff || int(name) >= len(pool) || pool[name] != "manifest" {
					return "", ErrInvalid
				}
				root = true
				for i := 0; i < count; i++ {
					a := chunk[16+start+i*step:]
					name := u32(a[4:])
					if int(name) >= len(pool) {
						return "", ErrInvalid
					}
					if pool[name] != "package" {
						continue
					}
					if packageName != "" || u32(a) != 0xffffffff || u16(a[12:]) != 8 || a[14] != 0 || a[15] != 3 {
						return "", ErrInvalid
					}
					value := u32(a[16:])
					rawValue := u32(a[8:])
					if int(value) >= len(pool) || (rawValue != 0xffffffff && (int(rawValue) >= len(pool) || pool[rawValue] != pool[value])) {
						return "", ErrInvalid
					}
					packageName = pool[value]
					if !ValidPackage(packageName) {
						return "", ErrInvalid
					}
				}
			} else if depth == 0 {
				return "", ErrInvalid
			}
			depth++
		case 0x103:
			if header != 16 || size < 24 || depth <= 0 {
				return "", ErrInvalid
			}
			depth--
		case 0x100, 0x101, 0x180:
			// Namespace and resource-map chunks do not define the package attribute.
		default:
			return "", ErrInvalid
		}
	}
	if !root || depth != 0 || packageName == "" {
		return "", ErrInvalid
	}
	return packageName, nil
}
func manifestStrings(c []byte) ([]string, error) {
	if len(c) < 28 || binary.LittleEndian.Uint16(c[2:]) < 28 {
		return nil, ErrInvalid
	}
	count := int(binary.LittleEndian.Uint32(c[8:]))
	styles := int(binary.LittleEndian.Uint32(c[12:]))
	flags := binary.LittleEndian.Uint32(c[16:])
	start := int(binary.LittleEndian.Uint32(c[20:]))
	styleStart := int(binary.LittleEndian.Uint32(c[24:]))
	header := int(binary.LittleEndian.Uint16(c[2:]))
	end := len(c)
	if styleStart != 0 {
		end = styleStart
	}
	if count < 1 || count > 16384 || styles > 16384 || header+(count+styles)*4 > start || start > end || end > len(c) {
		return nil, ErrInvalid
	}
	out := make([]string, count)
	decodedBudget := maxManifest
	for i := range out {
		offset := int(binary.LittleEndian.Uint32(c[header+i*4:]))
		if offset < 0 || offset >= end-start {
			return nil, ErrInvalid
		}
		b := c[start+offset : end]
		if flags&0x100 != 0 {
			units, n, ok := length8(b)
			if !ok {
				return nil, ErrInvalid
			}
			b = b[n:]
			length, n, ok := length8(b)
			if !ok || length > 65535 || n+length >= len(b) || b[n+length] != 0 {
				return nil, ErrInvalid
			}
			// Charge every decoded copy, including repeated/overlapping pool offsets,
			// before allocating a Go string. Validate UTF16 length without a
			// temporary rune slice or UTF16 encoding allocation.
			if length > decodedBudget {
				return nil, ErrInvalid
			}
			decodedBudget -= length
			encoded := b[n : n+length]
			if !utf8.Valid(encoded) {
				return nil, ErrInvalid
			}
			actualUnits := 0
			for rest := encoded; len(rest) > 0; {
				r, size := utf8.DecodeRune(rest)
				actualUnits++
				if r > 0xffff {
					actualUnits++
				}
				rest = rest[size:]
			}
			if actualUnits != units {
				return nil, ErrInvalid
			}
			out[i] = string(encoded)
		} else {
			units, n, ok := length16(b)
			if !ok || units > 65535 || n+units*2+2 > len(b) || binary.LittleEndian.Uint16(b[n+units*2:]) != 0 {
				return nil, ErrInvalid
			}
			// At most 2 bytes/code unit for the input slice, 4 for decoded
			// runes and 3 for UTF8 output. Charge before any allocation.
			cost := units * 9
			if cost > decodedBudget {
				return nil, ErrInvalid
			}
			decodedBudget -= cost
			v := make([]uint16, units)
			for j := range v {
				v[j] = binary.LittleEndian.Uint16(b[n+j*2:])
			}
			for j := 0; j < len(v); j++ {
				if v[j] >= 0xd800 && v[j] <= 0xdbff {
					if j+1 >= len(v) || v[j+1] < 0xdc00 || v[j+1] > 0xdfff {
						return nil, ErrInvalid
					}
					j++
				} else if v[j] >= 0xdc00 && v[j] <= 0xdfff {
					return nil, ErrInvalid
				}
			}
			out[i] = string(utf16.Decode(v))
		}
	}
	return out, nil
}
func length8(b []byte) (int, int, bool) {
	if len(b) < 1 {
		return 0, 0, false
	}
	if b[0]&0x80 == 0 {
		return int(b[0]), 1, true
	}
	if len(b) < 2 {
		return 0, 0, false
	}
	return int(b[0]&0x7f)<<8 | int(b[1]), 2, true
}
func length16(b []byte) (int, int, bool) {
	if len(b) < 2 {
		return 0, 0, false
	}
	v := binary.LittleEndian.Uint16(b)
	if v&0x8000 == 0 {
		return int(v), 2, true
	}
	if len(b) < 4 {
		return 0, 0, false
	}
	return int(v&0x7fff)<<16 | int(binary.LittleEndian.Uint16(b[2:])), 4, true
}
func encodeUTF16(s string) []byte {
	v := utf16.Encode([]rune(s))
	out := make([]byte, len(v)*2)
	for i, c := range v {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}
