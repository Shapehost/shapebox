package hoststack

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testStack() Stack {
	return Stack{Version: 1, Architecture: "amd64", HostIDSHA256: strings.Repeat("a", 64), Kernel: "6.8.0-1 #1 SMP", CPUFingerprintSHA256: strings.Repeat("b", 64), FirecrackerSHA256: strings.Repeat("c", 64), JailerSHA256: strings.Repeat("d", 64)}
}

func TestStackValidityDigestAndChangedFields(t *testing.T) {
	s := testStack()
	if !s.Valid() {
		t.Fatal("valid stack refused")
	}
	for name, edit := range map[string]func(*Stack){
		"version":     func(s *Stack) { s.Version = 2 },
		"arch":        func(s *Stack) { s.Architecture = "riscv64" },
		"host":        func(s *Stack) { s.HostIDSHA256 = "x" },
		"kernel":      func(s *Stack) { s.Kernel = "" },
		"kernel-ws":   func(s *Stack) { s.Kernel = " 6.8" },
		"kernel-ctl":  func(s *Stack) { s.Kernel = "6.8\n" },
		"kernel-long": func(s *Stack) { s.Kernel = strings.Repeat("k", 513) },
		"cpu":         func(s *Stack) { s.CPUFingerprintSHA256 = strings.Repeat("B", 64) },
		"firecracker": func(s *Stack) { s.FirecrackerSHA256 = "" },
		"jailer":      func(s *Stack) { s.JailerSHA256 = strings.Repeat("d", 63) },
	} {
		bad := testStack()
		edit(&bad)
		if bad.Valid() {
			t.Fatal("invalid stack accepted", name)
		}
	}
	// The digest is domain separated and covers every field.
	plain, _ := json.Marshal(s)
	if len(s.SHA256()) != 64 || s.SHA256() == strings.Repeat("0", 64) || strings.Contains(string(plain), s.SHA256()) {
		t.Fatal("digest form")
	}
	edits := map[string]func(*Stack){
		FieldArchitecture: func(s *Stack) { s.Architecture = "arm64" },
		FieldHostID:       func(s *Stack) { s.HostIDSHA256 = strings.Repeat("1", 64) },
		FieldKernel:       func(s *Stack) { s.Kernel = "6.9.0" },
		FieldCPU:          func(s *Stack) { s.CPUFingerprintSHA256 = strings.Repeat("2", 64) },
		FieldFirecracker:  func(s *Stack) { s.FirecrackerSHA256 = strings.Repeat("3", 64) },
		FieldJailer:       func(s *Stack) { s.JailerSHA256 = strings.Repeat("4", 64) },
	}
	all := testStack()
	for field, edit := range edits {
		o := testStack()
		edit(&o)
		edit(&all)
		if o.SHA256() == s.SHA256() {
			t.Fatal("digest ignores", field)
		}
		if got := s.ChangedFields(o); !slices.Equal(got, []string{field}) {
			t.Fatal("changed fields", field, got)
		}
	}
	if got := s.ChangedFields(all); !slices.Equal(got, allFields) || !slices.IsSorted(got) {
		t.Fatal("all changed fields", got)
	}
	if got := s.ChangedFields(s); got == nil || len(got) != 0 {
		t.Fatal("unchanged stack reported changes", got)
	}
}

func TestEvaluateStates(t *testing.T) {
	s := testStack()
	b, e := NewBaseline(s, time.Date(2026, 11, 25, 10, 0, 0, 500, time.FixedZone("x", 3600)))
	if e != nil {
		t.Fatal(e)
	}
	if b.SanctionedAt.Location() != time.UTC || b.SanctionedAt.Nanosecond() != 0 {
		t.Fatal("baseline time not normalized", b.SanctionedAt)
	}
	changed := s
	changed.Kernel = "6.9.0"
	invalid := s
	invalid.Version = 0
	forged := b
	forged.StackSHA256 = strings.Repeat("f", 64)
	for name, c := range map[string]struct {
		baseline *Baseline
		err      error
		current  *Stack
		state    string
		reason   string
		fields   []string
		current_ bool
	}{
		"unbaselined":             {nil, nil, &s, StateUnbaselined, "", nil, true},
		"unbaselined-unobserved":  {nil, nil, nil, StateUnbaselined, "", nil, false},
		"sanctioned":              {&b, nil, &s, StateSanctioned, "", nil, true},
		"changed":                 {&b, nil, &changed, StateChanged, ReasonChanged, []string{FieldKernel}, true},
		"unobserved":              {&b, nil, nil, StateUnverified, ReasonUnverified, nil, false},
		"invalid-observation":     {&b, nil, &invalid, StateUnverified, ReasonUnverified, nil, false},
		"unreadable-baseline":     {nil, errors.New("unsafe"), &s, StateUnverified, ReasonUnverified, nil, true},
		"forged-baseline":         {&forged, nil, &s, StateUnverified, ReasonUnverified, nil, true},
		"unreadable-and-observed": {&b, errors.New("io"), &s, StateUnverified, ReasonUnverified, nil, true},
	} {
		st := Evaluate(c.baseline, c.err, c.current)
		if st.State != c.state || st.RefusalReason() != c.reason || !slices.Equal(st.ChangedFields, c.fields) || (st.CurrentSHA256 != "") != c.current_ {
			t.Fatal(name, st)
		}
		if !st.Valid() {
			t.Fatal("evaluation produced an invalid status", name, st)
		}
		raw, _ := json.Marshal(st)
		back, e := ParseStatus(raw)
		if e != nil || back.State != st.State || !slices.Equal(back.ChangedFields, st.ChangedFields) {
			t.Fatal("status round trip", name, string(raw), e)
		}
	}
}

func TestParseStatusIsStrict(t *testing.T) {
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	for _, raw := range []string{
		`{"version":1,"state":"unbaselined"}`,
		`{"version":1,"state":"unbaselined","current_sha256":"` + h1 + `"}`,
		`{"version":1,"state":"sanctioned","baseline_sha256":"` + h1 + `","current_sha256":"` + h1 + `"}`,
		`{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `","changed_fields":["cpu","kernel"]}`,
		`{"version":1,"state":"unverified"}`,
		`{"version":1,"state":"unverified","baseline_sha256":"` + h1 + `"}`,
	} {
		if _, e := ParseStatus([]byte(raw)); e != nil {
			t.Fatal("valid status refused", raw, e)
		}
	}
	for _, raw := range []string{
		``, `null`, `[]`, `"changed"`,
		`{"version":2,"state":"unbaselined"}`,
		`{"version":1,"state":"other"}`,
		`{"version":1,"state":"unbaselined","extra":1}`,
		`{"version":1,"state":"unbaselined"} {}`,
		`{"version":1,"state":"unbaselined","baseline_sha256":"` + h1 + `"}`,
		`{"version":1,"state":"sanctioned","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `"}`,
		`{"version":1,"state":"sanctioned","baseline_sha256":"` + h1 + `","current_sha256":"` + h1 + `","changed_fields":["cpu"]}`,
		`{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h1 + `","changed_fields":["cpu"]}`,
		`{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `"}`,
		`{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `","changed_fields":["kernel","cpu"]}`,
		`{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `","changed_fields":["cpu","cpu"]}`,
		`{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `","changed_fields":["boot_id"]}`,
		`{"version":1,"state":"changed","baseline_sha256":"X","current_sha256":"` + h2 + `","changed_fields":["cpu"]}`,
		`{"version":1,"state":"unverified","changed_fields":["cpu"]}`,
	} {
		if _, e := ParseStatus([]byte(raw)); e == nil {
			t.Fatal("invalid status accepted", raw)
		}
	}
}

func TestAmbiguousHostStackEvidence(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"state":"unverified","state":"unbaselined"}`,
		`{"version":1,"state":"unverified","st\u0061te":"unbaselined"}`,
		`{"version":1,"State":"unbaselined"}`,
	} {
		if _, err := ParseStatus([]byte(raw)); err == nil {
			t.Fatal("ambiguous heartbeat accepted", raw)
		}
	}

	// Keep the signed-off stack digest valid under a last-value-wins
	// decoder, including one that replaces invalid UTF-8 with U+FFFD.
	stack := testStack()
	stack.Kernel += "\uFFFD"
	baseline, err := NewBaseline(stack, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if b, err := DecodeBaseline(strings.NewReader(doc)); err != nil || b == nil || b.Stack != stack {
		t.Fatal("valid baseline refused", err)
	}
	for name, damaged := range map[string]string{
		"duplicate source":  strings.Replace(doc, `"source":`, `"source":"other","source":`, 1),
		"duplicate kernel":  strings.Replace(doc, `"kernel":`, `"kernel":"other","kernel":`, 1),
		"escaped duplicate": strings.Replace(doc, `"kernel":`, `"kernel":"other","kern\u0065l":`, 1),
		"case alias":        strings.Replace(doc, `"kernel":`, `"Kernel":`, 1),
		"invalid UTF-8":     strings.Replace(doc, "\uFFFD", "\xff", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if damaged == doc {
				t.Fatal("fixture did not change")
			}
			b, err := DecodeBaseline(strings.NewReader(damaged))
			if b != nil || err == nil || Evaluate(b, err, &stack).RefusalReason() != ReasonUnverified {
				t.Fatal("malformed baseline did not block RAM resume", err)
			}
		})
	}
}

func TestBaselineFileRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, BaselineFileName)
	uid, gid := os.Getuid(), os.Getgid()
	if b, e := ReadBaseline(path, uid); b != nil || e != nil {
		t.Fatal("missing baseline", b, e)
	}
	b, e := NewBaseline(testStack(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e = WriteBaseline(path, Baseline{}, uid, gid); e == nil {
		t.Fatal("invalid baseline written")
	}
	if e = WriteBaseline(path, b, uid, gid); e != nil {
		t.Fatal(e)
	}
	info, e := os.Lstat(path)
	// The literal is the frozen r4 contract: owner-only and read-only.
	if e != nil || BaselineMode != 0o400 || info.Mode().Perm() != 0o400 || !info.Mode().IsRegular() {
		t.Fatal("baseline mode", info.Mode(), e)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid || int(st.Gid) != gid {
		t.Fatal("baseline owner", info.Sys())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("temporary file left behind", entries)
	}
	got, e := ReadBaseline(path, uid)
	if e != nil || got == nil || got.StackSHA256 != b.StackSHA256 || !got.SanctionedAt.Equal(b.SanctionedAt) {
		t.Fatal("read back", got, e)
	}
	// Wrong owner and group/other access are unsafe, never "no baseline".
	if _, e = ReadBaseline(path, uid+1); !errors.Is(e, ErrUnsafeBaseline) {
		t.Fatal("foreign owner accepted", e)
	}
	for _, mode := range []os.FileMode{0440, 0404, 0600 | 0020} {
		if e = os.Chmod(path, mode); e != nil {
			t.Fatal(e)
		}
		if _, e = ReadBaseline(path, uid); !errors.Is(e, ErrUnsafeBaseline) {
			t.Fatal("open mode accepted", mode, e)
		}
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ReadBaseline(path, uid); e != nil {
		t.Fatal("owner-writable baseline refused", e)
	}
	link := filepath.Join(dir, "link.json")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = ReadBaseline(link, uid); !errors.Is(e, ErrUnsafeBaseline) {
		t.Fatal("symlink followed", e)
	}
	if _, e = ReadBaseline(dir, uid); !errors.Is(e, ErrUnsafeBaseline) {
		t.Fatal("directory accepted", e)
	}
	raw, _ := json.Marshal(b)
	write := func(content []byte) {
		t.Helper()
		if e := os.WriteFile(path, content, 0600); e != nil {
			t.Fatal(e)
		}
	}
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["extra"] = true
	extra, _ := json.Marshal(m)
	forged := b
	forged.Stack.Kernel = "other"
	forgedRaw, _ := json.Marshal(forged)
	wrongSource := b
	wrongSource.Source = "node-agent"
	wrongSourceRaw, _ := json.Marshal(wrongSource)
	for name, content := range map[string][]byte{
		"unknown-field": extra,
		"trailing":      append(append([]byte{}, raw...), []byte(" {}")...),
		"forged-digest": forgedRaw,
		"wrong-source":  wrongSourceRaw,
		"oversize":      append(append([]byte{}, raw...), []byte(strings.Repeat(" ", maxBaselineBytes))...),
		"empty":         {},
	} {
		write(content)
		if got, e := ReadBaseline(path, uid); e == nil || got != nil {
			t.Fatal("bad baseline accepted", name)
		}
	}
	write(raw)
	if _, e = ReadBaseline(path, uid); e != nil {
		t.Fatal("restored baseline", e)
	}
}

func TestRefusalReasonDefaultsToUnverified(t *testing.T) {
	for state, want := range map[string]string{StateUnbaselined: "", StateSanctioned: "", StateChanged: ReasonChanged, StateUnverified: ReasonUnverified, "": ReasonUnverified, "other": ReasonUnverified} {
		if got := (Status{Version: 1, State: state}).RefusalReason(); got != want {
			t.Fatal(state, got)
		}
	}
	if e := (&Refusal{Reason: ReasonChanged}); !strings.Contains(e.Error(), ReasonChanged) {
		t.Fatal(e.Error())
	}
}

func TestCreateBaselinePreservesEntries(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	b, err := NewBaseline(testStack(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"existing", "symlink", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, BaselineFileName)
			target := path
			if kind != "existing" {
				target = filepath.Join(t.TempDir(), "target")
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			const original = "unreadable baseline\n"
			if kind != "dangling" {
				if err := os.WriteFile(target, []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := CreateBaseline(path, b, uid, gid); !errors.Is(err, os.ErrExist) {
				t.Fatal("expected an existing entry error", err)
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("changed entry identity or mode", err)
			}
			if kind == "dangling" {
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("created dangling target", err)
				}
			} else if got, err := os.ReadFile(target); err != nil || string(got) != original {
				t.Fatal("changed original bytes", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("unexpected files after refused creation", entries, err)
			}
		})
	}
}

func TestCreateBaselineSingleWinner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, BaselineFileName)
	uid, gid := os.Getuid(), os.Getgid()
	if err := CreateBaseline(path, Baseline{}, uid, gid); err == nil {
		t.Fatal("invalid baseline accepted")
	}
	if removed, err := RemoveBaseline(path); err != nil || removed {
		t.Fatal("unexpected removal before creation", removed, err)
	}

	// Give each contender a distinct stack so readback identifies the winner.
	var contenders [8]Baseline
	for i := range contenders {
		s := testStack()
		s.Kernel += strings.Repeat("+", i)
		b, err := NewBaseline(s, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		contenders[i] = b
	}
	start := make(chan struct{})
	results := make(chan int, len(contenders))
	for i := range contenders {
		go func() {
			<-start
			if err := CreateBaseline(path, contenders[i], uid, gid); err != nil {
				if !errors.Is(err, os.ErrExist) {
					t.Errorf("contender %d failed unexpectedly: %v", i, err)
				}
				results <- -1
				return
			}
			results <- i
		}()
	}
	close(start)
	wins, winner := 0, -1
	for range contenders {
		if i := <-results; i >= 0 {
			wins++
			winner = i
		}
	}
	if wins != 1 {
		t.Fatalf("got %d successful creations, want one", wins)
	}
	got, err := ReadBaseline(path, uid)
	if err != nil || got == nil || *got != contenders[winner] {
		t.Fatal("unexpected published baseline", got, err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != BaselineMode {
		t.Fatal("unexpected published mode", info, err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid || int(st.Gid) != gid || st.Nlink != 1 {
		t.Fatal("unexpected owner or link count", info.Sys())
	}
	if err := CreateBaseline(path, *got, uid, gid); !errors.Is(err, os.ErrExist) {
		t.Fatal("duplicate creation did not refuse an identical baseline", err)
	}
	if after, err := os.Lstat(path); err != nil || !os.SameFile(info, after) {
		t.Fatal("duplicate creation changed baseline identity", err)
	}
	if removed, err := RemoveBaseline(path); err != nil || !removed {
		t.Fatal("failed to remove published baseline", removed, err)
	}
	if removed, err := RemoveBaseline(path); err != nil || removed {
		t.Fatal("second removal claimed an unlink", removed, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("unexpected files after removal", entries, err)
	}
}
