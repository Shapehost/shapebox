package androidtext

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
)

func TestLiteralUnicodeFrame(t *testing.T) {
	op := strings.Repeat("a", 32)
	for _, text := range []string{"100% %s Română 中文 😀\n\t; $(id)", "\uFEFF" + strings.Repeat("a", 4093)} {
		raw, e := Frame(op, text)
		if e != nil || len(raw) != 40+len(text) || binary.BigEndian.Uint32(raw[:4]) != 0x41435431 || string(raw[4:36]) != op || int(binary.BigEndian.Uint32(raw[36:40])) != len(text) || !bytes.Equal(raw[40:], []byte(text)) {
			t.Fatal("changed frame", e)
		}
	}
	for _, bad := range []string{"", strings.Repeat("a", 4097), "\x00", string([]byte{255})} {
		if _, e := Frame(op, bad); e == nil {
			t.Fatal("invalid text accepted")
		}
	}
	if _, e := Frame("bad", "valid text"); e == nil {
		t.Fatal("bad operation accepted")
	}
}
func helperRunner(failure string) Runner {
	return func(_ context.Context, bin string, args ...string) ([]byte, error) {
		if bin != "/usr/bin/docker" || len(args) < 5 || args[0] != "exec" || args[1] != "--user" || args[2] != "0" || args[3] != strings.Repeat("c", 64) {
			return nil, ErrUnconfirmed
		}
		path := "/data/app/~~abc/com.agentscloud.textime-xyz/base.apk"
		switch strings.Join(args[4:], " ") {
		case "/system/bin/toybox stat -c %F:%u:%a /data/agents-cloud-managed":
			return []byte("directory:0:700"), nil
		case "/system/bin/toybox stat -c %F:%u:%h " + ContainerAPK:
			return []byte("regular file:0:1"), nil
		case "/system/bin/toybox sha256sum " + ContainerAPK:
			if failure == "staged" {
				return []byte(strings.Repeat("f", 64) + "  " + ContainerAPK + "\n"), nil
			}
			return []byte(APKHash + "  " + ContainerAPK + "\n"), nil
		case "/system/bin/pm path --user 0 " + Package:
			if failure == "path" {
				path = "/system/app/other/base.apk"
			}
			return []byte("package:" + path + "\n"), nil
		case "/system/bin/toybox sha256sum " + path:
			if failure == "installed" {
				return []byte(strings.Repeat("f", 64) + "  " + path + "\n"), nil
			}
			return []byte(APKHash + "  " + path + "\n"), nil
		case "/system/bin/pm list packages -U --user 0 " + Package:
			if failure == "uid" {
				return []byte("package:" + Package + " uid:0\n"), nil
			}
			if failure == "newuid" {
				return []byte("package:" + Package + " uid:10124\n"), nil
			}
			return []byte("package:" + Package + " uid:10123\n"), nil
		case "/system/bin/settings --user 0 get secure default_input_method":
			if failure == "ime" {
				return []byte("com.other/.IME\n"), nil
			}
			return []byte(Component + "\n"), nil
		}
		return nil, ErrUnconfirmed
	}
}
func TestHelperIdentityAndDefaultIME(t *testing.T) {
	for _, failure := range []string{"", "staged", "path", "installed", "uid", "ime"} {
		t.Run(failure, func(t *testing.T) {
			uid, e := Verify(context.Background(), helperRunner(failure), strings.Repeat("c", 64))
			if (e == nil) != (failure == "") {
				t.Fatal(uid, e)
			}
			if failure == "" && uid != "10123" {
				t.Fatal(uid)
			}
		})
	}
}
