package main

import (
	"bytes"
	"math"
	"os"
	"slices"
	"testing"
)

func example(t *testing.T) observation {
	t.Helper()
	raw, err := os.Open("testdata/synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	o, err := read(raw)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestBoundedPeak(t *testing.T) {
	o := example(t)
	o.VisibleCPUs = 3
	o.MemoryAvailableBytes = 3328 * mib
	o.XFSFreeInodes = 13
	o.ParentAvailableBytes = 100 << 30
	o.ParentProjectedFreeBytes = 30 << 30
	o.InitrdBytes = (512 - 177 - 2*12 - 4 - 24) * mib
	r, err := calculate(o)
	if err != nil || len(r.Shortfalls) != 0 || r.ShapeSHA256 != "0881026eb8e87a5595f6368f9b9a7d19bbda69e117e38999cdffbd4535ac44c1" ||
		r.Tenant.VCPUs != 2 || r.Tenant.MemoryMiB != 2048 || r.Tenant.DiskMiB != 25280 || r.Slots != 4 ||
		r.MemoryMiB != 3328 || r.RequiredCPUs != 3 || r.QualificationBytes != 3584*mib || r.LiveFreeMiB != 29632 ||
		r.InstallMiB != 75904 || r.MarginBytes != 0 {
		t.Fatal(r, err)
	}
	o.VisibleCPUs--
	o.MemoryAvailableBytes -= 1024
	o.XFSFreeInodes--
	o.XFSAvailableBytes--
	o.ParentAvailableBytes--
	o.ParentProjectedFreeBytes--
	o.InitrdBytes++
	r, err = calculate(o)
	if err != nil || !slices.Equal(r.Shortfalls, []string{"visible CPUs", "available memory", "qualification artifacts", "direct XFS space", "XFS operation inode floor", "parent available space", "parent projected space"}) || r.MarginBytes != -1 {
		t.Fatal(r, err)
	}
}

func TestSingleCreateAndConfiguredCeiling(t *testing.T) {
	o := example(t)
	o.Scenario = "single-create"
	o.XFSFreeInodes = 11
	o.Envelope.Fleet.VCPUs = 1
	o.Envelope.Fleet.MemoryMiB = 1024
	o.Envelope.Fleet.DiskMiB = 3584
	r, err := calculate(o)
	if err != nil || len(r.Shortfalls) != 0 || r.Tenant.VCPUs != 1 || r.Slots != 1 ||
		r.Tenant.MemoryMiB != 1024 || r.Tenant.DiskMiB != 3584 || r.MemoryMiB != 2304 || r.RequiredCPUs != 2 ||
		r.InstallMiB != 32512 || r.LiveFreeMiB != 7936 {
		t.Fatal(r, err)
	}
	o.Envelope.Fleet.DiskMiB = 25472
	r, err = calculate(o)
	if err != nil || r.InstallMiB != 76288 || r.MarginBytes != -384*mib || !slices.Equal(r.Shortfalls, []string{"direct XFS space"}) {
		t.Fatal(r, err)
	}
	o.XFSFreeInodes = 13
	o.Scenario = "bounded-peak"
	o.OtherGrowthBytes = 0
	r, err = calculate(o)
	if err != nil || !slices.Equal(r.Shortfalls, []string{"tenant capacity"}) {
		t.Fatal(r, err)
	}
}

func TestQualificationBinaryLimits(t *testing.T) {
	// Both scenarios require qualification provenance, even without
	// requesting a checkpoint. Keep the aggregate comfortably below 335 MiB.
	for _, scenario := range []string{"single-create", "bounded-peak"} {
		for _, name := range []string{"firecracker", "jailer"} {
			t.Run(scenario+"/"+name, func(t *testing.T) {
				o := example(t)
				o.Scenario = scenario
				o.KernelBytes, o.InitrdBytes = 16*mib, 32*mib
				size := &o.FirecrackerBytes
				if name == "jailer" {
					size = &o.JailerBytes
				}
				*size = 128 * mib
				r, err := calculate(o)
				if err != nil || len(r.Shortfalls) != 0 || r.QualificationBytes >= 3584*mib {
					t.Fatal(r, err)
				}
				*size++
				if r, err = calculate(o); err == nil {
					t.Fatal("oversized qualification binary accepted", r)
				}
			})
		}
	}
}

func TestRefuseIncompleteInputs(t *testing.T) {
	for name, edit := range map[string]func(*observation){
		"unknown scenario":   func(o *observation) { o.Scenario = "all" },
		"other shape":        func(o *observation) { o.Shape.MemoryMiB++ },
		"reserve missing":    func(o *observation) { o.Envelope.QualificationReserve = nil },
		"reserve mismatch":   func(o *observation) { o.Envelope.QualificationReserve.DiskMiB-- },
		"insufficient total": func(o *observation) { o.Envelope.HostTotalBytes = 8704*mib - 1 },
		"policy change":      func(o *observation) { o.Envelope.Policy.Host.RuntimeBudgetBytes++ },
		"missing ancestor":   func(o *observation) { o.Envelope.Cgroups = o.Envelope.Cgroups[:6] },
		"node swap":          func(o *observation) { o.Envelope.Cgroups[6].MemorySwapMax = "max" },
		"ancestor too small": func(o *observation) { o.Envelope.Cgroups[2].MemoryMax = "6710886399" },
		"oversized fleet":    func(o *observation) { o.Envelope.Fleet.DiskMiB = math.MaxInt64 },
		"unknown CPU":        func(o *observation) { o.VisibleCPUs = 0 },
		"unaligned total":    func(o *observation) { o.Envelope.HostTotalBytes-- },
		"unaligned memory":   func(o *observation) { o.MemoryAvailableBytes-- },
		"impossible memory":  func(o *observation) { o.MemoryAvailableBytes = math.MaxInt64 },
		"unknown inodes":     func(o *observation) { o.XFSTotalInodes = -1 },
		"impossible inodes":  func(o *observation) { o.XFSFreeInodes = o.XFSTotalInodes + 1 },
		"growth overflow":    func(o *observation) { o.OtherGrowthBytes = math.MaxInt64 },
		"impossible parent":  func(o *observation) { o.ParentProjectedFreeBytes = o.ParentAvailableBytes + 1 },
		"missing initrd":     func(o *observation) { o.InitrdBytes = 0 },
		"oversized tool":     func(o *observation) { o.FirecrackerBytes = math.MaxInt64 },
		"wrong root":         func(o *observation) { o.RootBytes = 4 << 30 },
	} {
		t.Run(name, func(t *testing.T) {
			o := example(t)
			edit(&o)
			if _, err := calculate(o); err == nil {
				t.Fatal("unexpected estimate")
			}
		})
	}
}

func TestStrictObservation(t *testing.T) {
	raw, err := os.ReadFile("testdata/synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{
		"", `"other_growth_bytes": null,`, `"other_growth_bytes": false,`, `"other_growth_bytes": 1, "other_growth_bytes": 0,`,
		`"OTHER_GROWTH_BYTES": 0,`, `"other_growth_bytes": 0, "unknown": 1,`,
	} {
		b := bytes.Replace(raw, []byte(`"other_growth_bytes": 4294967296,`), []byte(change), 1)
		if _, err := read(bytes.NewReader(b)); err == nil {
			t.Fatal(change)
		}
	}
	for _, suffix := range []string{"{}", string(bytes.Repeat([]byte(" "), 16<<10))} {
		if _, err := read(bytes.NewReader(append(raw, suffix...))); err == nil {
			t.Fatal("bad suffix accepted")
		}
	}
}

func TestPlacementLimits(t *testing.T) {
	o := example(t)
	if r, err := calculate(o); err != nil || r.PlacementChecked {
		t.Fatal("missing placement should leave placement unchecked", r, err)
	}
	var exact placement
	pin := o.Envelope.PolicySHA256()
	exact.Node.ResourcePolicySHA256 = &pin
	exact.Node.VCPUs, exact.Node.MemoryMiB, exact.Node.DiskMiB = 2, 2048, 25280
	exact.Project.Pool, exact.Project.Machines = "lab", 4
	exact.Project.VCPUs, exact.Project.MemoryMiB, exact.Project.DiskMiB = 2, 2048, 25280
	for _, tc := range []struct {
		reason string
		edit   func(p *placement)
	}{
		{"", func(p *placement) {}},
		{"", func(p *placement) { p.Node.ResourcePolicySHA256 = nil }},
		{"", func(p *placement) { p.Project.Machines++; p.Project.DiskMiB++ }},
		{"node maintenance", func(p *placement) { p.Node.Maintenance = true }},
		{"node policy pin", func(p *placement) {
			other := string(bytes.Repeat([]byte("c"), 64))
			p.Node.ResourcePolicySHA256 = &other
		}},
		{"node exceeds helper fleet", func(p *placement) { p.Node.VCPUs++ }},
		{"node exceeds helper fleet", func(p *placement) { p.Node.MemoryMiB++ }},
		{"node exceeds helper fleet", func(p *placement) { p.Node.DiskMiB++ }},
		{"node capacity", func(p *placement) { p.Node.VCPUs-- }},
		{"node capacity", func(p *placement) { p.Node.MemoryMiB-- }},
		{"node capacity", func(p *placement) { p.Node.DiskMiB-- }},
		{"project pool", func(p *placement) { p.Project.Pool = "different" }},
		{"project slots", func(p *placement) { p.Project.Machines-- }},
		{"project quota", func(p *placement) { p.Project.VCPUs-- }},
		{"project quota", func(p *placement) { p.Project.MemoryMiB-- }},
		{"project quota", func(p *placement) { p.Project.DiskMiB-- }},
		{"invalid", func(p *placement) { p.Project.Machines = 1_000_001 }},
		{"invalid", func(p *placement) { p.Project.Pool = "lab\x00" }},
		{"invalid", func(p *placement) { p.Project.VCPUs = 0 }},
		{"invalid", func(p *placement) { p.Node.MemoryMiB = 1<<40 + 1 }},
		{"invalid", func(p *placement) { other := "short"; p.Node.ResourcePolicySHA256 = &other }},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			p := exact
			tc.edit(&p)
			o.Placement = &p
			r, err := calculate(o)
			if tc.reason == "invalid" {
				if err == nil {
					t.Fatal("invalid limits accepted")
				}
				return
			}
			var want []string
			if tc.reason != "" {
				want = []string{tc.reason}
			}
			if err != nil || !r.PlacementChecked || !slices.Equal(r.Shortfalls, want) {
				t.Fatal(r, err)
			}
		})
	}
}

func TestPlacementCompletePair(t *testing.T) {
	raw, err := os.ReadFile("testdata/synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	prefix := bytes.TrimSpace(raw)
	prefix = prefix[:len(prefix)-1]
	const node = `"node":{"vcpus":2,"memory_mib":2048,"disk_mib":25280,"maintenance":false}`
	const project = `"project":{"pool":"lab","machines":4,"vcpus":2,"memory_mib":2048,"disk_mib":25280}`
	parse := func(body string) (observation, error) {
		return read(bytes.NewBufferString(string(prefix) + `,"placement":` + body + `}`))
	}
	for _, bad := range []string{"null", "{}", "{" + node + "}", "{" + project + "}", "{" + node + "," + project + "," + project + "}"} {
		if _, err := parse(bad); err == nil {
			t.Fatal("invalid pair accepted", bad)
		}
	}
	o, err := parse("{" + node + "," + project + "}")
	if err != nil || o.Placement == nil {
		t.Fatal(err)
	}
}
