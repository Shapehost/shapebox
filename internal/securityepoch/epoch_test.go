package securityepoch

import (
	"os"
	"strconv"
	"regexp"
	"testing"
)

var releaseVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// TestHistoryEndsAtCurrentAndOnlyIncreases is the source check of design §3.1.
func TestHistoryEndsAtCurrentAndOnlyIncreases(t *testing.T) {
	if e := checkHistory(History, Current); e != "" {
		t.Fatal(e)
	}
	if Current < 0 || Current > MaxEpoch {
		t.Fatal("Current out of range", Current)
	}
}

func checkHistory(h []Bump, current int) string {
	if len(h) == 0 || h[0] != (Bump{}) {
		return "history must start at the baseline epoch 0 with no release or advisory"
	}
	seen := map[string]bool{}
	for i := 1; i < len(h); i++ {
		b := h[i]
		if b.Epoch != h[i-1].Epoch+1 {
			return "every entry must raise the epoch by exactly one"
		}
		if !releaseVersion.MatchString(b.FirstRelease) || b.Advisory == "" || seen[b.FirstRelease] {
			return "every bump names a distinct first release and an advisory"
		}
		seen[b.FirstRelease] = true
	}
	if h[len(h)-1].Epoch != current || current > MaxEpoch {
		return "history must end at Current"
	}
	return ""
}

func TestCheckHistoryRefuses(t *testing.T) {
	good := []Bump{{}, {1, "v1.4.1", "REL-x"}, {2, "v1.5.0", "REL-y"}}
	if e := checkHistory(good, 2); e != "" {
		t.Fatal(e)
	}
	for name, c := range map[string]struct {
		h       []Bump
		current int
	}{
		"empty":            {nil, 0},
		"no baseline":      {[]Bump{{1, "v1.4.1", "REL-x"}}, 1},
		"baseline release": {[]Bump{{0, "v1.0.0", ""}}, 0},
		"skip":             {[]Bump{{}, {2, "v1.4.1", "REL-x"}}, 2},
		"repeat":           {[]Bump{{}, {1, "v1.4.1", "REL-x"}, {1, "v1.5.0", "REL-y"}}, 1},
		"decrease":         {[]Bump{{}, {1, "v1.4.1", "REL-x"}, {0, "v1.5.0", "REL-y"}}, 0},
		"no advisory":      {[]Bump{{}, {1, "v1.4.1", ""}}, 1},
		"bad release":      {[]Bump{{}, {1, "1.4.1", "REL-x"}}, 1},
		"same release":     {[]Bump{{}, {1, "v1.4.1", "REL-x"}, {2, "v1.4.1", "REL-y"}}, 2},
		"current behind":   {good, 1},
		"current ahead":    {good, 3},
		"over max":         {[]Bump{{}}, MaxEpoch + 1},
	} {
		if checkHistory(c.h, c.current) == "" {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestCurrentIsOneDecimalConstant keeps the form release-build parses from source.
func TestCurrentIsOneDecimalConstant(t *testing.T) {
	src, e := os.ReadFile("epoch.go")
	if e != nil {
		t.Fatal(e)
	}
	if v, e := ParseCurrent(src); e != nil || v != Current {
		t.Fatal("release-build reads another epoch from source", v, e)
	}
}

func TestParseCurrentRefuses(t *testing.T) {
	ok := "package securityepoch\nconst Current = 3\n"
	if v, e := ParseCurrent([]byte(ok)); e != nil || v != 3 {
		t.Fatal(v, e)
	}
	for name, src := range map[string]string{
		"missing":      "package securityepoch\nconst Other = 3\n",
		"twice":        "package securityepoch\nconst Current = 3\nconst (\n\tCurrent = 4\n)\n",
		"var":          "package securityepoch\nvar Current = 3\n",
		"typed":        "package securityepoch\nconst Current int = 3\n",
		"hex":          "package securityepoch\nconst Current = 0x3\n",
		"octal":        "package securityepoch\nconst Current = 03\n",
		"underscore":   "package securityepoch\nconst Current = 1_0\n",
		"expression":   "package securityepoch\nconst Current = 1 + 2\n",
		"reference":    "package securityepoch\nconst Current = Other\nconst Other = 3\n",
		"iota":         "package securityepoch\nconst (\n\tA = iota\n\tCurrent\n)\n",
		"negative":     "package securityepoch\nconst Current = -1\n",
		"over max":     "package securityepoch\nconst Current = 65536\n",
		"too long":     "package securityepoch\nconst Current = 100000\n",
		"string":       "package securityepoch\nconst Current = \"3\"\n",
		"other pkg":    "package other\nconst Current = 3\n",
		"syntax error": "package securityepoch\nconst Current = \n",
	} {
		if v, e := ParseCurrent([]byte(src)); e == nil {
			t.Errorf("%s accepted as %d", name, v)
		}
	}
}

func TestParseReport(t *testing.T) {
	for raw, want := range map[string]string{
		`{"version":1,"epoch":0,"floor":0}`:         "0/0",
		`{"version":1,"epoch":3,"floor":5}`:         "3/5",
		`{"version":1,"epoch":65535,"floor":null}`:  "65535/null",
		`{"floor":2,"epoch":2,"version":1}`:         "2/2",
	} {
		r, e := ParseReport([]byte(raw))
		if e != nil {
			t.Fatal(raw, e)
		}
		got := strconv.Itoa(r.Epoch) + "/null"
		if r.Floor != nil {
			got = strconv.Itoa(r.Epoch) + "/" + strconv.Itoa(*r.Floor)
		}
		if got != want {
			t.Fatal(raw, got)
		}
	}
	for _, raw := range []string{
		``, `null`, `[]`, `1`, `{}`,
		`{"version":1,"epoch":0}`,
		`{"version":1,"floor":0}`,
		`{"epoch":0,"floor":0}`,
		`{"version":2,"epoch":0,"floor":0}`,
		`{"version":1,"epoch":null,"floor":0}`,
		`{"version":null,"epoch":0,"floor":0}`,
		`{"version":1,"epoch":-1,"floor":0}`,
		`{"version":1,"epoch":65536,"floor":0}`,
		`{"version":1,"epoch":0,"floor":-1}`,
		`{"version":1,"epoch":0,"floor":65536}`,
		`{"version":1,"epoch":1.5,"floor":0}`,
		`{"version":1,"epoch":"1","floor":0}`,
		`{"version":1,"epoch":0,"floor":0,"extra":1}`,
		`{"version":1,"epoch":0,"floor":0} {}`,
		`{"version":1,"EPOCH":0,"floor":0}`,
	} {
		if r, e := ParseReport([]byte(raw)); e == nil {
			t.Errorf("%s accepted as %+v", raw, r)
		}
	}
}
