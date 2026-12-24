//go:build unix

package machines

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQualifiedSelectorFile(t *testing.T) {
	selector, _ := qualifiedSelectorFixture(t)
	raw, pin, err := selector.encode()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	setup := func(t *testing.T) (string, string) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "issuer")
		path := filepath.Join(dir, "selector")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return dir, path
	}

	t.Run("refuse", func(t *testing.T) {
		_, path := setup(t)
		refuse := func(c context.Context, digest [32]byte) {
			t.Helper()
			file, err := openQualifiedSelector(c, path, digest)
			if file != nil {
				file.close()
			}
			if file != nil || err != ErrConflict {
				t.Fatal("accepted invalid selector custody")
			}
		}
		refuse(nil, pin)
		refuse(context.Background(), pin)
		stopped, stop := context.WithCancel(ctx)
		stop()
		refuse(stopped, pin)
		refuse(ctx, [32]byte{})
		wrong := pin
		wrong[0] ^= 1
		refuse(ctx, wrong)
		if err := os.Truncate(path, maxQualifiedSelectorSize+1); err != nil {
			t.Fatal(err)
		}
		refuse(ctx, pin)
	})

	for _, change := range []string{"close", "replace file", "replace directory", "remove"} {
		t.Run(change, func(t *testing.T) {
			dir, path := setup(t)
			file, err := openQualifiedSelector(ctx, path, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer file.close()
			if !file.intact() || file.selector != selector {
				t.Fatal("lost original selector")
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "close":
				file.close()
			case "replace file":
				must(os.Rename(path, path+".held"))
				must(os.WriteFile(path, raw, 0600))
			case "replace directory":
				must(os.Rename(dir, dir+".held"))
				must(os.Mkdir(dir, 0700))
				must(os.WriteFile(path, raw, 0600))
			case "remove":
				must(os.Remove(path))
			}
			if file.intact() {
				t.Fatal("selector remained intact after custody ended")
			}
		})
	}
}
