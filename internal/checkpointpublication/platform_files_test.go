package checkpointpublication

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	testCore      = "sys/module/kvm/parameters/"
	testVendor    = "sys/module/kvm_amd/parameters/nested"
	testClock     = "sys/devices/system/clocksource/clocksource0/current_clocksource"
	testOnline    = "sys/devices/system/cpu/online"
	testCPU       = "proc/cpuinfo"
	testProcessor = "processor\t: 0\ncpu MHz\t\t: 800.123\nbugs\t\t: \naddress sizes\t: 48 bits physical, 57 bits virtual\npower management:\n\n"
	testOtherCPU  = "processor\t: 3\nbugs\t\t: spectre_v2 spectre_v1\naddress sizes\t: 48 bits physical, 57 bits virtual\n\n"
)

func linuxPlatformFixture() (fstest.MapFS, KVMObservation) {
	device := platformFixture()
	device.ParameterNames, device.Parameters = nil, nil
	device.Clocksource = ""
	device.ProcessorIDs, device.Processors = nil, nil
	return fstest.MapFS{
		testCore + "enable_pmu":   {Data: []byte("Y\n")},
		testCore + "ignore_msrs":  {Data: []byte("N\n")},
		testCore + "halt_poll_ns": {Data: []byte("200000\n")},
		testVendor:                {Data: []byte("1\n")},
		testOnline:                {Data: []byte("0,3\n")},
		testClock:                 {Data: []byte("tsc\n")},
		testCPU:                   {Data: []byte(testProcessor + testOtherCPU)},
	}, device
}

func TestObserveLinuxKVMRootedFixture(t *testing.T) {
	files, device := linuxPlatformFixture()
	dir := t.TempDir()
	for path, f := range files {
		dest := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, f.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got, err := ObserveLinuxKVM(root.FS(), device)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ParameterNames) != 4 || !slices.Contains(got.ParameterNames, "kvm.halt_poll_ns") || got.Processors[0].Bugs == nil {
		t.Fatal("incomplete inventory")
	}
	digest, err := got.SHA256()
	if err != nil || digest != "4dbb107693df716e53b6d3468c95ee4cd814769c29bd112c7f3fd54766cab878" {
		t.Fatal("unexpected measured platform", digest, err)
	}
	for _, name := range []string{"ignore_msrs", "tsc_tolerance_ppm", "halt_poll_ns"} {
		path := filepath.Join(dir, testCore+name)
		if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		o, err := ObserveLinuxKVM(root.FS(), device)
		if err != nil {
			t.Fatal(err)
		}
		d, err := o.SHA256()
		if err != nil || (d == digest) != (name == "halt_poll_ns") {
			t.Fatal("parameter change", name, d, err)
		}
		if f := files[testCore+name]; f != nil {
			if err := os.WriteFile(path, f.Data, 0600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestObserveLinuxKVMIntel(t *testing.T) {
	files, device := linuxPlatformFixture()
	files["sys/module/kvm_intel/parameters/nested"] = files[testVendor]
	delete(files, testVendor)
	files[testClock].Data = []byte("kvm-clock\n")
	got, err := ObserveLinuxKVM(files, device)
	if err != nil || got.Clocksource != "kvm-clock" || !slices.Contains(got.ParameterNames, "kvm_intel.nested") {
		t.Fatal("Intel parameter inventory and nested clock", err)
	}
}

func TestObserveLinuxKVMRejectsIncomplete(t *testing.T) {
	for name, edit := range map[string]func(fstest.MapFS, *KVMObservation){
		"missing vendor":            func(f fstest.MapFS, _ *KVMObservation) { delete(f, testVendor) },
		"two vendors":               func(f fstest.MapFS, _ *KVMObservation) { f["sys/module/kvm_intel/parameters/nested"] = f[testVendor] },
		"missing vendor parameters": func(f fstest.MapFS, _ *KVMObservation) { f["sys/module/kvm_intel"] = &fstest.MapFile{Mode: fs.ModeDir} },
		"unsafe name":               func(f fstest.MapFS, _ *KVMObservation) { f[testCore+"unknown.value"] = f[testVendor] },
		"symlink": func(f fstest.MapFS, _ *KVMObservation) {
			f[testCore+"ignore_msrs"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("enable_pmu")}
		},
		"directory":              func(f fstest.MapFS, _ *KVMObservation) { f[testCore+"hidden/value"] = f[testVendor] },
		"oversize":               func(f fstest.MapFS, _ *KVMObservation) { f[testVendor].Data = []byte(strings.Repeat("x", 4097) + "\n") },
		"multiline":              func(f fstest.MapFS, _ *KVMObservation) { f[testVendor].Data = []byte("Y\nN\n") },
		"truncated":              func(f fstest.MapFS, _ *KVMObservation) { f[testVendor].Data = []byte("1") },
		"excluded unreadable":    func(f fstest.MapFS, _ *KVMObservation) { f[testCore+"halt_poll_ns"].Data = nil },
		"clock":                  func(f fstest.MapFS, _ *KVMObservation) { delete(f, testClock) },
		"online":                 func(f fstest.MapFS, _ *KVMObservation) { delete(f, testOnline) },
		"missing last processor": func(f fstest.MapFS, _ *KVMObservation) { f[testCPU].Data = []byte(testProcessor) },
		"missing online ID":      func(f fstest.MapFS, _ *KVMObservation) { f[testOnline].Data = []byte("0\n") },
		"duplicate cpu":          func(f fstest.MapFS, _ *KVMObservation) { f[testCPU].Data = []byte(testProcessor + testProcessor) },
		"MHz no TSC":             func(_ fstest.MapFS, o *KVMObservation) { o.TSCKHz = 0 },
		"no scaling":             func(_ fstest.MapFS, o *KVMObservation) { o.TSCScaling = nil },
		"short CPUID":            func(_ fstest.MapFS, o *KVMObservation) { o.CPUIDCount++ },
		"partial feature":        func(_ fstest.MapFS, o *KVMObservation) { o.FeatureMSRs = nil },
		"supplied files":         func(_ fstest.MapFS, o *KVMObservation) { o.Clocksource = "tsc" },
	} {
		t.Run(name, func(t *testing.T) {
			files, device := linuxPlatformFixture()
			edit(files, &device)
			requireLinuxKVMRefusal(t, files, device)
		})
	}
}

func requireLinuxKVMRefusal(t *testing.T, files fs.FS, device KVMObservation) {
	t.Helper()
	got, err := ObserveLinuxKVM(files, device)
	if !errors.Is(err, ErrKVMObservation) || !reflect.DeepEqual(got, KVMObservation{}) {
		t.Fatal("expected empty observation and refusal", err)
	}
}

// Simulate a change immediately after enumeration or between the two reads.
type changingKVMFiles struct {
	fstest.MapFS
	change func(string)
}

func (f changingKVMFiles) Open(path string) (fs.File, error) {
	f.change(path)
	return f.MapFS.Open(path)
}

func TestObserveLinuxKVMDetectsChange(t *testing.T) {
	for name, edit := range map[string]func(fstest.MapFS){
		"parameter": func(f fstest.MapFS) { f[testVendor].Data = []byte("0\n") },
		"clock":     func(f fstest.MapFS) { f[testClock].Data = []byte("kvm-clock\n") },
		"processor": func(f fstest.MapFS) {
			f[testCPU].Data = []byte(strings.Replace(testProcessor+testOtherCPU, "48 bits", "47 bits", 1))
		},
		"new excluded name": func(f fstest.MapFS) { f[testCore+"halt_poll_ns_grow"] = f[testVendor] },
	} {
		t.Run(name, func(t *testing.T) {
			files, device := linuxPlatformFixture()
			reads := 0
			requireLinuxKVMRefusal(t, changingKVMFiles{files, func(path string) {
				if path == strings.TrimSuffix(testCore, "/") {
					reads++
					if reads == 2 {
						edit(files)
					}
				}
			}}, device)
			if reads != 2 {
				t.Fatal("did not resample", reads)
			}
		})
	}
	files, device := linuxPlatformFixture()
	requireLinuxKVMRefusal(t, changingKVMFiles{files, func(path string) {
		if path == testCore+"enable_pmu" {
			delete(files, testCore+"ignore_msrs")
		}
	}}, device)
}

func TestLinuxPlatformCPUFiles(t *testing.T) {
	ids, err := linuxOnlineCPUs("0-2,7,4294967294-4294967295")
	if err != nil || !slices.Equal(ids, []uint32{0, 1, 2, 7, 4294967294, 4294967295}) {
		t.Fatal(ids, err)
	}
	for _, list := range []string{"", "0,", "-1", "1-0", "0-0", "2,1", "1,1", "1-3,3-4", "01", "4294967296", "0-4294967295", "0-4096", "0-4095,5000"} {
		if _, err := linuxOnlineCPUs(list); !errors.Is(err, ErrKVMObservation) {
			t.Errorf("accepted online list %q", list)
		}
	}
	for _, raw := range []string{"", "processor: 0\nbugs:", "processor: 0\n" + testProcessor, "bugs: x\n" + testProcessor, "address sizes: 48 bits physical, 57 bits virtual\n" + testProcessor, strings.Replace(testProcessor, "bugs", "missing", 1), strings.Replace(testProcessor, "48 bits", "304 bits", 1), strings.Replace(testProcessor, "57 bits", "0 bits", 1), strings.Replace(testProcessor, "virtual", "virtual junk", 1)} {
		if _, err := linuxCPUInfo(strings.TrimSuffix(raw, "\n")); !errors.Is(err, ErrKVMObservation) {
			t.Errorf("accepted malformed processor %q", raw)
		}
	}
}
