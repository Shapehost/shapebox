//go:build linux

package guestbootstrap

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type Instance struct {
	Restore     RestoreIdentity `json:"restore"`
	OSMachineID string          `json:"os_machine_id"`
	Hostname    string          `json:"hostname"`
}

func directory(parent int, name string) (int, error) {
	if e := unix.Mkdirat(parent, name, 0755); e != nil && e != unix.EEXIST {
		return -1, e
	}
	fd, e := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return -1, e
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		unix.Close(fd)
		return -1, errors.New("unsafe identity directory")
	}
	return fd, nil
}
func readAt(dir int, name string) ([]byte, error) {
	fd, e := unix.Openat2(dir, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 8192 {
		return nil, errors.New("invalid instance marker")
	}
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	if len(b) > 8192 {
		return nil, errors.New("oversized instance marker")
	}
	return b, e
}
func writeAt(dir int, name string, data []byte, mode uint32) error {
	var existing unix.Stat_t
	e := unix.Fstatat(dir, name, &existing, unix.AT_SYMLINK_NOFOLLOW)
	if e != nil && e != unix.ENOENT {
		return e
	}
	if e == nil && (existing.Mode&unix.S_IFMT != unix.S_IFREG || existing.Nlink != 1) {
		return errors.New("unsafe identity destination")
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	tmp := ".ac-identity-" + hex.EncodeToString(nonce[:])
	fd, e := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() { f.Close(); unix.Unlinkat(dir, tmp, 0) }()
	// The PID 1 bootstrap uses umask 0077; apply the intended published
	// mode explicitly to this newly created, exclusively owned inode.
	if e = f.Chmod(os.FileMode(mode)); e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = unix.Renameat(dir, tmp, dir, name); e != nil {
		return e
	}
	return unix.Fsync(dir)
}
func removeAt(dir int, name string) error {
	e := unix.Unlinkat(dir, name, 0)
	if e != nil && e != unix.ENOENT {
		return e
	}
	return unix.Fsync(dir)
}

// ResetIdentity executes before tenant init in the pinned initramfs. root must
// identify the mounted writable root filesystem, not an arbitrary guest path.
// Repeated identical authority preserves identities. An interrupted reset may
// generate different identities, but tenant code never runs before its marker.
func ResetIdentity(root string, authority RestoreIdentity) (Instance, error) {
	var zero Instance
	if e := authority.Validate(); e != nil {
		return zero, e
	}
	rootFD, e := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return zero, e
	}
	defer unix.Close(rootFD)
	etc, e := directory(rootFD, "etc")
	if e != nil {
		return zero, e
	}
	defer unix.Close(etc)
	platform, e := directory(etc, "agents-cloud")
	if e != nil {
		return zero, e
	}
	defer unix.Close(platform)
	marker, e := readAt(platform, "instance.json")
	if e == nil {
		var old Instance
		d := json.NewDecoder(strings.NewReader(string(marker)))
		d.DisallowUnknownFields()
		if d.Decode(&old) != nil {
			return zero, errors.New("invalid existing instance marker")
		}
		raw, _ := json.Marshal(old)
		if string(raw) != string(marker) || old.Restore.Validate() != nil || !identifier.MatchString(old.OSMachineID) || old.Hostname != "ac-"+old.Restore.MachineID {
			return zero, errors.New("invalid existing instance marker")
		}
		if old.Restore == authority {
			return old, nil
		}
	} else if !errors.Is(e, unix.ENOENT) {
		return zero, e
	}
	var machine [16]byte
	if _, e = rand.Read(machine[:]); e != nil {
		return zero, e
	}
	instance := Instance{Restore: authority, OSMachineID: hex.EncodeToString(machine[:]), Hostname: "ac-" + authority.MachineID}
	if e = writeAt(etc, "machine-id", []byte(instance.OSMachineID+"\n"), 0444); e != nil {
		return zero, e
	}
	if e = writeAt(etc, "hostname", []byte(instance.Hostname+"\n"), 0644); e != nil {
		return zero, e
	}
	varDir, e := directory(rootFD, "var")
	if e != nil {
		return zero, e
	}
	defer unix.Close(varDir)
	lib, e := directory(varDir, "lib")
	if e != nil {
		return zero, e
	}
	defer unix.Close(lib)
	dbus, e := directory(lib, "dbus")
	if e != nil {
		return zero, e
	}
	defer unix.Close(dbus)
	if e = removeAt(dbus, "machine-id"); e != nil {
		return zero, e
	}
	if e = unix.Symlinkat("/etc/machine-id", dbus, "machine-id"); e != nil {
		return zero, e
	}
	if e = unix.Fsync(dbus); e != nil {
		return zero, e
	}
	systemd, e := directory(lib, "systemd")
	if e != nil {
		return zero, e
	}
	defer unix.Close(systemd)
	if e = removeAt(systemd, "random-seed"); e != nil {
		return zero, e
	}
	sshDir, e := directory(etc, "ssh")
	if e != nil {
		return zero, e
	}
	defer unix.Close(sshDir)
	for _, kind := range []string{"rsa", "dsa", "ecdsa", "ed25519"} {
		for _, suffix := range []string{"", ".pub", "-cert.pub"} {
			if e = removeAt(sshDir, "ssh_host_"+kind+"_key"+suffix); e != nil {
				return zero, e
			}
		}
	}
	pub, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return zero, e
	}
	block, e := ssh.MarshalPrivateKey(private, "")
	if e != nil {
		return zero, e
	}
	public, e := ssh.NewPublicKey(pub)
	if e != nil {
		return zero, e
	}
	if e = writeAt(sshDir, "ssh_host_ed25519_key", pem.EncodeToMemory(block), 0600); e != nil {
		return zero, e
	}
	if e = writeAt(sshDir, "ssh_host_ed25519_key.pub", ssh.MarshalAuthorizedKey(public), 0644); e != nil {
		return zero, e
	}
	if e = unix.Syncfs(rootFD); e != nil {
		return zero, e
	}
	encoded, e := json.Marshal(instance)
	if e != nil {
		return zero, e
	}
	if e = writeAt(platform, "instance.json", encoded, 0600); e != nil {
		return zero, e
	}
	if e = unix.Syncfs(rootFD); e != nil {
		return zero, fmt.Errorf("persist instance completion: %w", e)
	}
	return instance, nil
}
