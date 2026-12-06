//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// BRW-83: a PUT whose publish definitively did not happen (renameat2
// RENAME_NOREPLACE returned EEXIST and the staged payload is still the
// recorded inode) is released with the typed failure target_exists. Its
// staging and the machine's allowance are freed and the workspace is left as
// it was, whatever the existing name is.

// refusedTargets plants an existing workspace entry of each kind at name.
var refusedTargets = []struct {
	kind  string
	plant func(t *testing.T, root, name string)
}{
	{"file", func(t *testing.T, root, name string) {
		write(t, filepath.Join(root, "workspace", name), "tenant file")
	}},
	{"empty-file", func(t *testing.T, root, name string) {
		write(t, filepath.Join(root, "workspace", name), "")
	}},
	{"directory", func(t *testing.T, root, name string) {
		dir := filepath.Join(root, "workspace", name)
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "inside"), "kept")
	}},
	{"empty-directory", func(t *testing.T, root, name string) {
		if err := os.Mkdir(filepath.Join(root, "workspace", name), 0755); err != nil {
			t.Fatal(err)
		}
	}},
	{"symlink-out", func(t *testing.T, root, name string) {
		outside := filepath.Join(filepath.Dir(root), filepath.Base(root)+"-outside")
		if err := os.Mkdir(outside, 0700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(outside) })
		write(t, filepath.Join(outside, "victim"), "outside")
		if err := os.Symlink(filepath.Join(outside, "victim"), filepath.Join(root, "workspace", name)); err != nil {
			t.Fatal(err)
		}
	}},
	{"symlink-dangling", func(t *testing.T, root, name string) {
		if err := os.Symlink("/nonexistent/target", filepath.Join(root, "workspace", name)); err != nil {
			t.Fatal(err)
		}
	}},
	{"symlink-to-staging", func(t *testing.T, root, name string) {
		if err := os.Symlink("../.agents-cloud-file-stream", filepath.Join(root, "workspace", name)); err != nil {
			t.Fatal(err)
		}
	}},
	{"fifo", func(t *testing.T, root, name string) {
		if err := unix.Mkfifo(filepath.Join(root, "workspace", name), 0644); err != nil {
			t.Fatal(err)
		}
	}},
	{"socket", func(t *testing.T, root, name string) {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(root, "workspace", name), Net: "unix"})
		if err != nil {
			t.Skip("unix socket", err)
		}
		l.SetUnlinkOnClose(false)
		l.Close()
	}},
	{"hardlink", func(t *testing.T, root, name string) {
		write(t, filepath.Join(root, "workspace", "original"), "linked")
		if err := os.Link(filepath.Join(root, "workspace", "original"), filepath.Join(root, "workspace", name)); err != nil {
			t.Fatal(err)
		}
	}},
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

// lstree records every entry under root, following no link: regular files by
// content and inode, links by target, the rest by mode and inode.
func lstree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		st := info.Sys().(*syscall.Stat_t)
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			l, _ := os.Readlink(p)
			out[rel] = "link:" + l
		case info.Mode().IsRegular():
			raw, _ := os.ReadFile(p)
			out[rel] = fmt.Sprint(string(raw), "|", info.Mode(), "|", st.Nlink)
		default:
			out[rel] = info.Mode().String()
		}
		out[rel] += fmt.Sprint("|", st.Ino)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// refusedReceipt checks the typed released receipt of a refused publish.
func refusedReceipt(t *testing.T, c Command, d Descriptor, r Receipt) {
	t.Helper()
	dh, _ := d.SHA256()
	if !r.ValidFor(c) || r.State != "released" || r.Failure != FailureTargetExists || r.DescriptorSHA256 != dh {
		t.Fatal("refused receipt", r)
	}
}

func TestPublishRefusedTargetExistsFreesMachine(t *testing.T) {
	for _, tc := range refusedTargets {
		t.Run(tc.kind, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			data := bytes.Repeat([]byte("x"), 5000)
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			tc.plant(t, root, c.Name)
			outside := filepath.Join(filepath.Dir(root), filepath.Base(root)+"-outside")
			before, beforeOutside := lstree(t, filepath.Join(root, "workspace")), map[string]string{}
			if exists(outside) {
				beforeOutside = lstree(t, outside)
			}
			// The live, staged transfer holds the allowance before its commit.
			if _, err := e.Prepare(ctx, commandAt("2", "other.bin", c.AgentEpoch, []byte("o"))); !errors.Is(err, ErrCapacity) {
				t.Fatal("staged transfer lost its hold", err)
			}
			r, err := e.Commit(ctx, c, d)
			if !errors.Is(err, ErrTargetExists) || errors.Is(err, ErrUncertain) {
				t.Fatal("commit to an existing name", err)
			}
			refusedReceipt(t, c, d, r)
			if after := lstree(t, filepath.Join(root, "workspace")); !reflect.DeepEqual(before, after) {
				t.Fatal("workspace changed", before, after)
			}
			if exists(outside) && !reflect.DeepEqual(beforeOutside, lstree(t, outside)) {
				t.Fatal("outside changed")
			}
			dir := journalDir(root, c.TransferID)
			if got := names(t, dir); !reflect.DeepEqual(got, []string{"allocated.json", "commit.json", "intent.json", "prepared.json", "refused.json", "released.json"}) {
				t.Fatal("journal after refusal", got)
			}
			// The tenant reads the typed failure; a repeated commit gets the
			// same answer and publishes nothing.
			st, err := e.Lookup(ctx, c)
			if err != nil || st.State != "released" || st.Receipt == nil || *st.Receipt != r || !st.ValidFor(c) {
				t.Fatal("lookup of refused transfer", st, err)
			}
			if again, err := e.Commit(ctx, c, d); !errors.Is(err, ErrTargetExists) || again != r {
				t.Fatal("commit replay", again, err)
			}
			if rel, err := e.Release(ctx, c); err != nil || rel != r {
				t.Fatal("release of refused transfer", rel, err)
			}
			if _, err := e.Write(ctx, c, io.NopCloser(bytes.NewReader(data))); err == nil {
				t.Fatal("refused transfer took bytes again")
			}
			// A second PUT to a new name succeeds: the machine is free.
			next := commandAt("2", "fresh.bin", c.AgentEpoch, []byte("fresh"))
			nd := preparedPut(t, e, next, []byte("fresh"))
			if _, err := e.Commit(ctx, next, nd); err != nil {
				t.Fatal("second PUT to a new name", err)
			}
			if got, _ := os.ReadFile(filepath.Join(root, "workspace", "fresh.bin")); string(got) != "fresh" {
				t.Fatal("second PUT content", string(got))
			}
			// The sweep and the prune keep the settled transfer settled.
			if err := e.Sweep(ctx, c.ExpiresAt.Add(Retention)); err != nil {
				t.Fatal("sweep", err)
			}
			if after := lstree(t, filepath.Join(root, "workspace")); after[c.Name] != before[c.Name] {
				t.Fatal("existing entry changed after sweep")
			}
		})
	}
}

// A crash at each step between the refusal and the settled release.
// Before refused.json is durable the publish is not proved refused: the
// transfer stays uncertain with its payload staged and keeps holding the
// machine, across a restart. Once refused.json is durable the next session
// (any Prepare's capacity check, or Lookup) replays the settle.
func TestPublishRefusedCrashReplay(t *testing.T) {
	steps := []struct {
		step    string
		durable bool
	}{
		{"refused.json:create", false},
		{"refused.json:write", false},
		{"refused.json:sync", false},
		{"refused.json:rename", false},
		{"refused.json:dirsync", true},
		{"refused:unlink", true},
		{"released.json:create", true},
		{"released.json:write", true},
		{"released.json:sync", true},
		{"released.json:rename", true},
		{"released.json:dirsync", true},
	}
	for _, sc := range steps {
		for _, cr := range crashesAt(sc.step) {
			for _, via := range []string{"prepare", "lookup"} {
				t.Run(sc.step+"/"+cr.label+"/"+via, func(t *testing.T) {
					e, root := engineFixture(t)
					ctx := context.Background()
					data := bytes.Repeat([]byte("c"), 3000)
					c := engineCommand("1", data)
					d := preparedPut(t, e, c, data)
					write(t, filepath.Join(root, "workspace", c.Name), "tenant")
					hit := false
					setFault(t, func(s string, n int) (int, error) {
						if s != sc.step || hit {
							return -1, nil
						}
						hit = true
						if cr.keep != nil {
							return cr.keep(n), cr.err
						}
						return -1, cr.err
					})
					if _, err := e.Commit(ctx, c, d); !hit || err == nil || errors.Is(err, ErrTargetExists) {
						t.Fatal("crash not reached", hit, err)
					}
					fault = nil
					after := reopen(t, root, epochB)
					dir := journalDir(root, c.TransferID)
					next := commandAt("2", "next.bin", epochB, []byte("next"))
					if !sc.durable {
						if !exists(filepath.Join(dir, "payload")) || exists(filepath.Join(dir, "refused.json")) {
							t.Fatal("fixture", names(t, dir))
						}
						// Not proved: the uncertain, staged transfer keeps
						// the machine's allowance and is never released.
						if _, err := after.Prepare(ctx, next); !errors.Is(err, ErrCapacity) {
							t.Fatal("unproved refusal freed the machine", err)
						}
						if _, err := after.Release(ctx, c); !errors.Is(err, ErrUncertain) {
							t.Fatal("unproved refusal released", err)
						}
						if err := after.Sweep(ctx, c.ExpiresAt.Add(Retention)); !errors.Is(err, ErrUncertain) {
							t.Fatal("sweep released an unproved refusal", err)
						}
						if _, err := after.Prepare(ctx, next); !errors.Is(err, ErrCapacity) {
							t.Fatal("unproved refusal freed the machine after sweep", err)
						}
						if !exists(filepath.Join(dir, "payload")) || exists(filepath.Join(dir, "released.json")) {
							t.Fatal("uncertain transfer settled", names(t, dir))
						}
						if got, _ := os.ReadFile(filepath.Join(root, "workspace", c.Name)); string(got) != "tenant" {
							t.Fatal("tenant file changed")
						}
						return
					}
					if via == "lookup" {
						st, err := after.Lookup(ctx, c)
						if err != nil || st.State != "released" || st.Receipt == nil {
							t.Fatal("replay through lookup", st, err)
						}
						refusedReceipt(t, c, d, *st.Receipt)
					}
					if _, err := after.Prepare(ctx, next); err != nil {
						t.Fatal("durable refusal still holds the machine", err)
					}
					if exists(filepath.Join(dir, "payload")) || !exists(filepath.Join(dir, "released.json")) {
						t.Fatal("refusal not settled on replay", names(t, dir))
					}
					st, err := after.Lookup(ctx, c)
					if err != nil || st.State != "released" || st.Receipt == nil {
						t.Fatal("lookup after replay", st, err)
					}
					refusedReceipt(t, c, d, *st.Receipt)
					if got, _ := os.ReadFile(filepath.Join(root, "workspace", c.Name)); string(got) != "tenant" {
						t.Fatal("tenant file changed")
					}
					if _, err = after.Write(ctx, next, io.NopCloser(bytes.NewReader([]byte("next")))); err != nil {
						t.Fatal(err)
					}
					if _, err = after.Prepare(ctx, commandAt("3", "third.bin", epochB, []byte("t"))); !errors.Is(err, ErrCapacity) {
						t.Fatal("live transfer lost its hold", err)
					}
				})
			}
		}
	}
}

// A refusal that cannot be proved stays uncertain: the staged payload was
// swapped for another inode while the publish was refused (a guest-root
// race). Nothing settles and the machine stays held.
func TestPublishRefusedPayloadSwappedStaysUncertain(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("swap")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	dir := journalDir(root, c.TransferID)
	setFault(t, func(s string, n int) (int, error) {
		if s == "commit:publish" {
			write(t, filepath.Join(root, "workspace", c.Name), "planted")
			if err := os.Rename(filepath.Join(dir, "payload"), filepath.Join(root, "moved")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "payload"), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return -1, nil
	})
	if _, err := e.Commit(ctx, c, d); !errors.Is(err, ErrUncertain) || errors.Is(err, ErrTargetExists) {
		t.Fatal("swapped payload refusal", err)
	}
	fault = nil
	if exists(filepath.Join(dir, "refused.json")) || exists(filepath.Join(dir, "released.json")) {
		t.Fatal("unproved refusal recorded", names(t, dir))
	}
	if _, err := e.Prepare(ctx, commandAt("2", "next.bin", c.AgentEpoch, []byte("n"))); err == nil {
		t.Fatal("unproved refusal freed the machine")
	}
	if got, _ := os.ReadFile(filepath.Join(root, "workspace", c.Name)); string(got) != "planted" {
		t.Fatal("workspace entry changed")
	}
}

// A publish failure other than EEXIST is not a proved refusal. A vanished
// payload (ENOENT) and a fault before the rename keep the transfer uncertain.
func TestPublishOtherFailuresStayUncertain(t *testing.T) {
	for _, tc := range []struct {
		name string
		act  func(t *testing.T, root, dir string, c Command) error
	}{
		{"fault-eio", func(*testing.T, string, string, Command) error { return unix.EIO }},
		{"fault-enospc", func(*testing.T, string, string, Command) error { return unix.ENOSPC }},
		// The workspace directory is gone under its open descriptor: the
		// rename fails ENOENT with the payload still staged and recorded.
		{"workspace-removed", func(t *testing.T, root, dir string, c Command) error {
			if err := os.Remove(filepath.Join(root, "workspace")); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"payload-vanished", func(t *testing.T, root, dir string, c Command) error {
			if err := os.Rename(filepath.Join(dir, "payload"), filepath.Join(root, "moved")); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			data := []byte("other")
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			dir := journalDir(root, c.TransferID)
			setFault(t, func(s string, n int) (int, error) {
				if s == "commit:publish" {
					return -1, tc.act(t, root, dir, c)
				}
				return -1, nil
			})
			if _, err := e.Commit(ctx, c, d); err == nil || errors.Is(err, ErrTargetExists) {
				t.Fatal("publish failure", err)
			}
			fault = nil
			if exists(filepath.Join(dir, "refused.json")) || exists(filepath.Join(dir, "released.json")) {
				t.Fatal("unproved failure settled", names(t, dir))
			}
			if _, err := e.Release(ctx, c); !errors.Is(err, ErrUncertain) {
				t.Fatal("unproved failure released", err)
			}
		})
	}
}

// A refused.json or released.json that does not match the refusal it claims
// is a record chain the engine never writes: the transfer is not settled from
// it and stays refused typed.
func TestPublishRefusedForgedRecordsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		forge func(r *diskRecord)
	}{
		{"no-failure", func(r *diskRecord) { r.Receipt.Failure = "" }},
		{"other-failure", func(r *diskRecord) { r.Receipt.Failure = "other" }},
		{"committed-state", func(r *diskRecord) { r.Receipt.State = "committed" }},
		{"other-identity", func(r *diskRecord) { r.Identity.Inode++ }},
		{"other-descriptor", func(r *diskRecord) { r.Descriptor.Size++ }},
		{"no-receipt", func(r *diskRecord) { r.Receipt = nil }},
		{"no-identity", func(r *diskRecord) { r.Identity = nil }},
		{"descriptor-digest", func(r *diskRecord) { r.Receipt.DescriptorSHA256 = r.Receipt.CommandSHA256 }},
		// A receipt for another command: valid shape, wrong binding.
		{"command-digest", func(r *diskRecord) { r.Receipt.CommandSHA256 = r.Receipt.DescriptorSHA256 }},
	} {
		// Forged before the payload left staging, and after (when only the
		// record chain, not the payload, can refuse it).
		for _, at := range []string{"refused:unlink", "released.json:create"} {
			t.Run(tc.name+"/"+at, func(t *testing.T) {
				e, root := engineFixture(t)
				ctx := context.Background()
				data := []byte("forged")
				c := engineCommand("1", data)
				d := preparedPut(t, e, c, data)
				write(t, filepath.Join(root, "workspace", c.Name), "tenant")
				setFault(t, func(s string, n int) (int, error) {
					if s == at {
						return -1, errStop
					}
					return -1, nil
				})
				if _, err := e.Commit(ctx, c, d); err == nil {
					t.Fatal("crash not reached")
				}
				fault = nil
				dir := journalDir(root, c.TransferID)
				fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(fd)
				r, err := readRecord(fd, "refused.json")
				if err != nil {
					t.Fatal(err)
				}
				tc.forge(&r)
				os.Remove(filepath.Join(dir, "refused.json"))
				if err = writeRecord(fd, "refused.json", r); err != nil {
					t.Fatal(err)
				}
				if st, err := e.Lookup(ctx, c); err == nil {
					t.Fatal("forged refusal read as", st.State)
				}
				if exists(filepath.Join(dir, "payload")) != (at == "refused:unlink") || exists(filepath.Join(dir, "released.json")) {
					t.Fatal("forged refusal settled", names(t, dir))
				}
			})
		}
	}
	// A refused.json beside a committed.json claims both outcomes of one
	// publish: it settles nothing, before or after the payload left staging.
	for _, at := range []string{"refused:unlink", "released.json:create"} {
		t.Run("beside-committed/"+at, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			data := []byte("forged")
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			write(t, filepath.Join(root, "workspace", c.Name), "tenant")
			setFault(t, func(s string, n int) (int, error) {
				if s == at {
					return -1, errStop
				}
				return -1, nil
			})
			if _, err := e.Commit(ctx, c, d); err == nil {
				t.Fatal("crash not reached")
			}
			fault = nil
			dir := journalDir(root, c.TransferID)
			fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			rc := receipt(c, &d, "committed")
			if err = writeRecord(fd, "committed.json", diskRecord{Command: c, Descriptor: &d, Receipt: &rc}); err != nil {
				t.Fatal(err)
			}
			if st, err := e.Lookup(ctx, c); err == nil {
				t.Fatal("refusal beside committed.json read as", st.State)
			}
			if exists(filepath.Join(dir, "payload")) != (at == "refused:unlink") || exists(filepath.Join(dir, "released.json")) {
				t.Fatal("refusal beside committed.json settled", names(t, dir))
			}
		})
	}
	// A released.json with a failure but no refused.json, with a receipt
	// other than the refusal's, or with neither release.json nor
	// refused.json behind it, is refused too.
	for _, tc := range []string{"failure-without-refusal", "receipt-differs", "release-without-cause"} {
		t.Run(tc, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			data := []byte("forged")
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			write(t, filepath.Join(root, "workspace", c.Name), "tenant")
			if _, err := e.Commit(ctx, c, d); !errors.Is(err, ErrTargetExists) {
				t.Fatal(err)
			}
			dir := journalDir(root, c.TransferID)
			fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			r, err := readRecord(fd, "released.json")
			if err != nil {
				t.Fatal(err)
			}
			if tc == "failure-without-refusal" {
				os.Remove(filepath.Join(dir, "refused.json"))
				os.Remove(filepath.Join(dir, "commit.json"))
				if err = writeRecord(fd, "release.json", diskRecord{Command: c}); err != nil {
					t.Fatal(err)
				}
			} else if tc == "release-without-cause" {
				// A plain released record of the committed-intent transfer,
				// with no release.json and no refusal behind it.
				r.Receipt.Failure = ""
				os.Remove(filepath.Join(dir, "refused.json"))
				os.Remove(filepath.Join(dir, "released.json"))
				if err = writeRecord(fd, "released.json", r); err != nil {
					t.Fatal(err)
				}
			} else {
				r.Receipt.CompletedAt = r.Receipt.CompletedAt.Add(1)
				os.Remove(filepath.Join(dir, "released.json"))
				if err = writeRecord(fd, "released.json", r); err != nil {
					t.Fatal(err)
				}
			}
			if st, err := e.Lookup(ctx, c); err == nil {
				t.Fatal("forged release read as", st.State)
			}
		})
	}
}

// The refusal already happened when the kernel answered EEXIST, so a request
// context that ends at that moment still records and settles it: the commit
// answers target_exists and the machine is free.
func TestPublishRefusedSettlesAfterContextEnd(t *testing.T) {
	e, root := engineFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	data := []byte("canceled")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	write(t, filepath.Join(root, "workspace", c.Name), "tenant")
	setFault(t, func(s string, n int) (int, error) {
		if s == "commit:publish" {
			cancel()
		}
		return -1, nil
	})
	r, err := e.Commit(ctx, c, d)
	if !errors.Is(err, ErrTargetExists) {
		t.Fatal("refusal after context end", err)
	}
	fault = nil
	refusedReceipt(t, c, d, r)
	dir := journalDir(root, c.TransferID)
	if exists(filepath.Join(dir, "payload")) || !exists(filepath.Join(dir, "released.json")) {
		t.Fatal("refusal after context end not settled", names(t, dir))
	}
	if _, err := e.Prepare(context.Background(), commandAt("2", "next.bin", c.AgentEpoch, []byte("n"))); err != nil {
		t.Fatal("machine held after a settled refusal", err)
	}
}

// Concurrent commits of the refused transfer and Prepares of others under
// -race: exactly one settle, every commit answers target_exists, and the
// machine admits the others.
func TestPublishRefusedConcurrent(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("race")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	write(t, filepath.Join(root, "workspace", c.Name), "tenant")
	var wg sync.WaitGroup
	receipts := make([]Receipt, 8)
	errs := make([]error, 8)
	for i := range receipts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			receipts[i], errs[i] = e.Commit(ctx, c, d)
		}(i)
	}
	wg.Wait()
	for i := range receipts {
		if !errors.Is(errs[i], ErrTargetExists) || receipts[i] != receipts[0] {
			t.Fatal("concurrent commit", i, errs[i])
		}
	}
	refusedReceipt(t, c, d, receipts[0])
	if _, err := e.Prepare(ctx, commandAt("2", "next.bin", c.AgentEpoch, []byte("n"))); err != nil {
		t.Fatal(err)
	}
}
