package cprecovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A named-schema restore keeps the exact invocation it had before OPS-38.
func TestPgRestoreArgsUnchangedWithoutList(t *testing.T) {
	want := []string{"--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges", "--no-password", "--dbname=db", "/b/metadata.dump"}
	if got := pgRestoreArgs("db", "/b/metadata.dump", ""); !reflect.DeepEqual(got, want) {
		t.Fatalf("invocation changed: %q", got)
	}
	got := pgRestoreArgs("db", "/b/metadata.dump", "/tmp/x/toc.list")
	want = append(append(append([]string{}, want[:6]...), "--use-list=/tmp/x/toc.list"), want[6])
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("list invocation: %q", got)
	}
}

const tocHead = ";\n; Archive created at 2026-11-27 10:00:00 UTC\n;\n"

func TestFilterPublicSchemaSkipsOnlyCreateSchemaPublic(t *testing.T) {
	toc := tocHead + "3699; 2615 2200 SCHEMA - public pg_database_owner\n" +
		"3700; 0 0 COMMENT - SCHEMA public pg_database_owner\n" +
		"215; 1259 16390 TABLE public projects postgres\n" +
		"3601; 0 16390 TABLE DATA public projects postgres\n"
	got, skip, err := filterPublicSchema(toc)
	if err != nil || !skip {
		t.Fatal(skip, err)
	}
	want := strings.Replace(toc, "3699; 2615", ";3699; 2615", 1)
	if got != want {
		t.Fatalf("filtered list:\n%s", got)
	}
	// A schema of another name, a table named public or an owner-less line
	// is not the entry.
	for _, line := range []string{
		"3699; 2615 2200 SCHEMA - publicx postgres",
		"3699; 2615 2200 SCHEMA - cp postgres",
		"215; 1259 16390 TABLE public public postgres",
		"3699; 2615 2200 SCHEMA - public",
		"x3699; 2615 2200 SCHEMA - public postgres",
	} {
		if out, skip, err := filterPublicSchema(tocHead + line + "\n"); err != nil || skip || out != tocHead+line+"\n" {
			t.Fatal("matched", line, skip, err)
		}
	}
	if _, _, err := filterPublicSchema(toc + "3701; 2615 2200 SCHEMA - public postgres\n"); err == nil {
		t.Fatal("two public schema entries accepted")
	}
}

func TestPrivilegeErrorIsATypedRefusal(t *testing.T) {
	var err error = &PrivilegeError{"target_preflight", `"cp"`, "CREATE", `database "cp"`, `CREATE SCHEMA "cp" needs`, `ALTER DATABASE "cp" OWNER TO "cp"`}
	var p *PrivilegeError
	if !errors.Is(err, ErrRefused) || !errors.As(err, &p) || p.Privilege != "CREATE" {
		t.Fatal("not a typed refusal")
	}
	want := `control-plane recovery refused: target_preflight: role "cp" lacks CREATE on database "cp", which CREATE SCHEMA "cp" needs; as an administrator run: ALTER DATABASE "cp" OWNER TO "cp"`
	if err.Error() != want {
		t.Fatalf("message: %s", err)
	}
}

// restoreList hands pg_restore a private, complete --use-list and removes it:
// the list is read from pg_restore's --file (a table of contents over
// runTool's 1 MiB stdout bound is not cut), the file is 0600 in a 0700
// directory, cleanup removes the directory, and a named-schema backup or a
// list without the entry runs no extra step and leaves nothing behind.
func TestRestoreListIsPrivateCompleteAndRemoved(t *testing.T) {
	tmp := privateDir(t)
	t.Setenv("TMPDIR", tmp)
	dir := privateDir(t)
	var b strings.Builder
	b.WriteString(tocHead + "3699; 2615 2200 SCHEMA - public pg_database_owner\n")
	for i := 0; i < 30000; i++ {
		fmt.Fprintf(&b, "%d; 1259 %d TABLE public t%d postgres\n", 4000+i, 20000+i, i)
	}
	toc := b.String()
	if len(toc) <= 1<<20 {
		t.Fatal("table of contents not over the stdout bound")
	}
	writeSecret(t, filepath.Join(dir, dumpFile), []byte(toc))
	calls := filepath.Join(dir, "calls")
	fake := filepath.Join(dir, "pg_restore")
	script := "#!/bin/sh\necho x >> " + calls + "\nout=\nfor a; do case \"$a\" in --file=*) out=${a#--file=};; esac; dump=$a; done\n" +
		"if [ -n \"$out\" ]; then cat \"$dump\" > \"$out\"; else cat \"$dump\"; fi\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	v := VerifiedBackup{Dir: dir}
	v.Manifest.Source.Schema = "public"
	path, cleanup, err := restoreList(context.Background(), tools{restore: fake}, v)
	if err != nil || path == "" {
		t.Fatal(path, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != strings.Replace(toc, "\n3699; 2615", "\n;3699; 2615", 1) {
		t.Fatal("list not complete or not filtered", len(got), err)
	}
	for p, mode := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700 | os.ModeDir} {
		if st, err := os.Lstat(p); err != nil || st.Mode() != mode || filepath.Dir(filepath.Dir(path)) != filepath.Clean(tmp) {
			t.Fatalf("%s: %v %v", p, st.Mode(), err)
		}
	}
	cleanup()
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatal("list directory left behind", left)
	}

	// No entry: no list, nothing left behind.
	writeSecret(t, filepath.Join(dir, dumpFile), []byte(tocHead+"215; 1259 16390 TABLE public projects postgres\n"))
	if path, _, err = restoreList(context.Background(), tools{restore: fake}, v); err != nil || path != "" {
		t.Fatal(path, err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatal("list directory left behind", left)
	}
	// A named schema never runs pg_restore --list.
	before, _ := os.ReadFile(calls)
	v.Manifest.Source.Schema = "cp"
	if path, _, err = restoreList(context.Background(), tools{restore: fake}, v); err != nil || path != "" {
		t.Fatal(path, err)
	}
	if after, _ := os.ReadFile(calls); !bytes.Equal(before, after) {
		t.Fatal("named-schema restore listed the archive")
	}
}
