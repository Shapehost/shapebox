package cprecovery

import (
	"errors"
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
