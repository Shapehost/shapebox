//go:build linux

package serviceinstall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"
)

type procForwarding struct{}

func newForwardingIO() (forwardingIO, error) {
	if runtime.GOARCH != "amd64" {
		return nil, errors.New("forwarding requires qualified Linux amd64")
	}
	return procForwarding{}, nil
}
func smallText(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	b := make([]byte, 4097)
	n, e := f.Read(b)
	if e != nil {
		return "", e
	}
	if n > 4096 {
		return "", errors.New("oversized kernel value")
	}
	return strings.TrimSpace(string(b[:n])), nil
}
func integer(path string) (int, error) {
	s, e := smallText(path)
	if e != nil {
		return 0, e
	}
	return strconv.Atoi(s)
}
func (procForwarding) Observe(ctx context.Context) (ForwardingSnapshot, error) {
	out := ForwardingSnapshot{Interfaces: map[string]int{}, Values: map[string]int{}}
	var e error
	out.BootID, e = smallText("/proc/sys/kernel/random/boot_id")
	if e != nil || !bootPattern.MatchString(out.BootID) {
		return out, errors.New("invalid boot identity")
	}
	out.Kernel, e = smallText("/proc/sys/kernel/osrelease")
	if e != nil || !strings.HasPrefix(out.Kernel, "6.8.") {
		return out, errors.New("only reviewed Linux 6.8 forwarding behavior supported")
	}
	out.Namespace, e = os.Readlink("/proc/self/ns/net")
	if e != nil {
		return out, e
	}
	host, e := os.Readlink("/proc/1/ns/net")
	if e != nil || host != out.Namespace {
		return out, errors.New("initial network namespace required")
	}
	out.Values["ip_forward"], e = integer("/proc/sys/net/ipv4/ip_forward")
	if e != nil || out.Values["ip_forward"] < 0 || out.Values["ip_forward"] > 1 {
		return out, errors.New("invalid forwarding value")
	}
	dirs, e := os.ReadDir("/proc/sys/net/ipv4/conf")
	if e != nil {
		return out, e
	}
	if len(dirs) < 2 || len(dirs) > 258 {
		return out, errors.New("interface bound exceeded")
	}
	allowed := map[string]bool{}
	for _, k := range confKeys {
		allowed[k] = true
	}
	for _, d := range dirs {
		if e = ctx.Err(); e != nil {
			return out, e
		}
		name := d.Name()
		if !d.IsDir() || !interfaceName.MatchString(name) {
			return out, errors.New("unsafe interface")
		}
		if name != "all" && name != "default" {
			index, e := integer("/sys/class/net/" + name + "/ifindex")
			if e != nil || index <= 0 {
				return out, errors.New("interface identity unavailable")
			}
			out.Interfaces[name] = index
		}
		entries, e := os.ReadDir("/proc/sys/net/ipv4/conf/" + name)
		if e != nil {
			return out, e
		}
		for _, v := range entries {
			if !allowed[v.Name()] || v.IsDir() || v.Type()&os.ModeSymlink != 0 {
				return out, errors.New("unknown IPv4 configuration key")
			}
			value, e := integer("/proc/sys/net/ipv4/conf/" + name + "/" + v.Name())
			if e != nil {
				return out, e
			}
			out.Values[name+"/"+v.Name()] = value
		}
		for _, required := range []string{"forwarding", "accept_redirects"} {
			if _, ok := out.Values[name+"/"+required]; !ok {
				return out, errors.New("missing required IPv4 key")
			}
		}
	}
	if out.Values["all/forwarding"] != out.Values["ip_forward"] {
		return out, errors.New("forwarding alias mismatch")
	}
	// All netdevs, including those without IPv4, participate in disable_lro.
	devices, e := os.ReadDir("/sys/class/net")
	if e != nil || len(devices) > 256 {
		return out, errors.New("netdev inventory unavailable")
	}
	for _, device := range devices {
		name := device.Name()
		if !interfaceName.MatchString(name) {
			return out, errors.New("invalid netdev")
		}
		index, e := integer("/sys/class/net/" + name + "/ifindex")
		if e != nil || index <= 0 {
			return out, errors.New("netdev identity unavailable")
		}
		out.Interfaces[name] = index
		if e = rejectLRO(name); e != nil {
			return out, e
		}
	}
	if !validForwardingSnapshot(out) {
		return out, errors.New("invalid forwarding snapshot")
	}
	return out, nil
}
func (procForwarding) Write(key string, value int) error {
	allowed := key == "ip_forward" || key == "all/accept_redirects"
	if strings.HasSuffix(key, "/forwarding") {
		name := strings.TrimSuffix(key, "/forwarding")
		allowed = interfaceName.MatchString(name) && name != "all"
	}
	if !allowed || value < 0 || value > 1 {
		return errors.New("unsupported forwarding write")
	}
	path := "/proc/sys/net/ipv4/" + key
	if key != "ip_forward" {
		path = "/proc/sys/net/ipv4/conf/" + key
	}
	fd, e := unix.Open(filepath.Clean(path), unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	b := []byte(strconv.Itoa(value) + "\n")
	n, e := unix.Write(fd, b)
	if e != nil {
		return e
	}
	if n != len(b) {
		return errors.New("short sysctl write")
	}
	return nil
}

// Linux amd64 ifreq ABI and bounded ETHTOOL feature discovery. No ethtool binary.
func featureIoctl(name string, buf []byte) error {
	fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var req struct {
		Name    [16]byte
		Data    uintptr
		Padding [16]byte
	}
	copy(req.Name[:], name)
	req.Data = uintptr(unsafe.Pointer(&buf[0]))
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(0x8946), uintptr(unsafe.Pointer(&req)))
	runtime.KeepAlive(buf)
	if errno != 0 {
		return fmt.Errorf("bounded feature query for %s: %w", name, errno)
	}
	return nil
}
func rejectLRO(name string) error {
	// ETH_SS_FEATURES=4, ETHTOOL_GSSET_INFO=0x37.
	info := make([]byte, 20)
	binary.NativeEndian.PutUint32(info, 0x37)
	binary.NativeEndian.PutUint64(info[8:], 1<<4)
	if e := featureIoctl(name, info); e != nil {
		return e
	}
	if binary.NativeEndian.Uint64(info[8:])&(1<<4) == 0 {
		return errors.New("feature set unavailable")
	}
	count := binary.NativeEndian.Uint32(info[16:])
	if count == 0 || count > 256 {
		return errors.New("feature count unsupported")
	}
	names := make([]byte, 12+int(count)*32)
	binary.NativeEndian.PutUint32(names, 0x1b)
	binary.NativeEndian.PutUint32(names[4:], 4)
	binary.NativeEndian.PutUint32(names[8:], count)
	if e := featureIoctl(name, names); e != nil {
		return e
	}
	if binary.NativeEndian.Uint32(names[8:]) != count {
		return errors.New("feature names changed")
	}
	blocks := (count + 31) / 32
	features := make([]byte, 8+16*int(blocks))
	binary.NativeEndian.PutUint32(features, 0x3a)
	binary.NativeEndian.PutUint32(features[4:], blocks)
	if e := featureIoctl(name, features); e != nil {
		return e
	}
	if binary.NativeEndian.Uint32(features[4:]) != blocks {
		return errors.New("feature blocks changed")
	}
	return validateLROFeatures(names[12:], features[8:], count)
}
