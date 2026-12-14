package checkpointpublication

import (
	"errors"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

// ObserveLinuxKVM combines independently supplied KVM ioctl results with
// two reads of a trusted, rooted x86 Linux procfs/sysfs view. It never opens
// a device or guesses TSC frequency from cpu MHz. Callers must supply only
// the device fields in device. The result shares those slices with device.
//
// Matching reads catch inventory churn and digest-relevant changes between
// samples. They cannot establish an atomic snapshot or attest the origin of
// the files. There is no default host filesystem or production caller.
func ObserveLinuxKVM(tree fs.FS, device KVMObservation) (KVMObservation, error) {
	root, ok := tree.(fs.ReadLinkFS)
	if !ok || device.ParameterNames != nil || device.Parameters != nil || device.Clocksource != "" || device.ProcessorIDs != nil || device.Processors != nil {
		return KVMObservation{}, ErrKVMObservation
	}
	first, err := linuxKVMSample(root, device)
	if err != nil {
		return KVMObservation{}, err
	}
	before, err := first.SHA256()
	if err != nil {
		return KVMObservation{}, err
	}
	second, err := linuxKVMSample(root, device)
	if err != nil {
		return KVMObservation{}, err
	}
	after, err := second.SHA256()
	if err != nil || before != after || !slices.Equal(first.ParameterNames, second.ParameterNames) {
		return KVMObservation{}, ErrKVMObservation
	}
	return second, nil
}

func linuxKVMSample(root fs.ReadLinkFS, o KVMObservation) (KVMObservation, error) {
	names, err := linuxKVMParameters(root)
	if err != nil {
		return KVMObservation{}, err
	}
	o.ParameterNames = names
	for _, name := range names {
		module, param, _ := strings.Cut(name, ".")
		value, err := linuxKVMText(root, "sys/module/"+module+"/parameters/"+param, 4096)
		if err != nil {
			return KVMObservation{}, err
		}
		o.Parameters = append(o.Parameters, KVMParameter{Name: name, Value: value})
	}
	o.Clocksource, err = linuxKVMText(root, "sys/devices/system/clocksource/clocksource0/current_clocksource", 128)
	if err != nil {
		return KVMObservation{}, err
	}
	online, err := linuxKVMText(root, "sys/devices/system/cpu/online", 64<<10)
	if err != nil {
		return KVMObservation{}, err
	}
	o.ProcessorIDs, err = linuxOnlineCPUs(online)
	if err != nil {
		return KVMObservation{}, err
	}
	info, err := linuxKVMText(root, "proc/cpuinfo", 32<<20)
	if err != nil {
		return KVMObservation{}, err
	}
	o.Processors, err = linuxCPUInfo(info)
	if err != nil {
		return KVMObservation{}, err
	}
	return o, nil
}

// Kernel files commonly report a nominal size of zero or one page. Bound
// actual reads and preserve all bytes except the single terminal newline.
func linuxKVMText(root fs.ReadLinkFS, name string, limit int64) (string, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return "", ErrKVMObservation
	}
	f, err := root.Open(name)
	if err != nil {
		return "", ErrKVMObservation
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+2))
	if closeErr := f.Close(); err != nil || closeErr != nil || len(raw) < 2 || int64(len(raw)) > limit+1 || raw[len(raw)-1] != '\n' {
		return "", ErrKVMObservation
	}
	return string(raw[:len(raw)-1]), nil
}

func linuxKVMParameters(root fs.ReadLinkFS) ([]string, error) {
	var names []string
	vendors := 0
	for _, module := range []string{"kvm", "kvm_amd", "kvm_intel"} {
		dir := "sys/module/" + module
		info, err := root.Lstat(dir)
		if module != "kvm" && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() {
			return nil, ErrKVMObservation
		}
		if module != "kvm" {
			vendors++
		}
		dir += "/parameters"
		info, err = root.Lstat(dir)
		if err != nil || !info.IsDir() {
			return nil, ErrKVMObservation
		}
		f, err := root.Open(dir)
		if err != nil {
			return nil, ErrKVMObservation
		}
		entries, ok := f.(fs.ReadDirFile)
		if !ok {
			f.Close()
			return nil, ErrKVMObservation
		}
		before := len(names)
		for {
			batch, err := entries.ReadDir(128)
			for _, entry := range batch {
				name := module + "." + entry.Name()
				if len(names) >= 4096 || !entry.Type().IsRegular() || !platformParamName.MatchString(name) {
					f.Close()
					return nil, ErrKVMObservation
				}
				names = append(names, name)
			}
			if err == io.EOF {
				break
			}
			if err != nil || len(batch) == 0 {
				f.Close()
				return nil, ErrKVMObservation
			}
		}
		if f.Close() != nil || before == len(names) {
			return nil, ErrKVMObservation
		}
	}
	if vendors != 1 {
		return nil, ErrKVMObservation
	}
	slices.Sort(names)
	return names, nil
}

func linuxCPUDecimal(s string) (uint32, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil && strconv.FormatUint(n, 10) == s
}

// The online CPU list is independent of cpuinfo. A truncated cpuinfo that
// ends cleanly at a processor boundary must still fail inventory validation.
func linuxOnlineCPUs(raw string) ([]uint32, error) {
	var ids []uint32
	for part := range strings.SplitSeq(raw, ",") {
		start, end, ranged := strings.Cut(part, "-")
		lo, ok := linuxCPUDecimal(start)
		if !ok || (len(ids) > 0 && lo <= ids[len(ids)-1]) {
			return nil, ErrKVMObservation
		}
		hi := lo
		if ranged {
			hi, ok = linuxCPUDecimal(end)
			if !ok || hi <= lo {
				return nil, ErrKVMObservation
			}
		}
		count := uint64(hi) - uint64(lo) + 1
		if count > uint64(4096-len(ids)) {
			return nil, ErrKVMObservation
		}
		for i := range count {
			ids = append(ids, lo+uint32(i))
		}
	}
	return ids, nil
}

func linuxCPUInfo(raw string) ([]KVMProcessor, error) {
	var cpus []KVMProcessor
	for block := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n\n") {
		var cpu KVMProcessor
		var seen bool
		if len(cpus) >= 4096 || len(block) > 128<<10 {
			return nil, ErrKVMObservation
		}
		for line := range strings.SplitSeq(block, "\n") {
			key, value, ok := strings.Cut(line, ":")
			if !ok || strings.ContainsAny(line, "\r\x00") {
				return nil, ErrKVMObservation
			}
			value = strings.Trim(value, " \t")
			switch strings.Trim(key, " \t") {
			case "processor":
				if seen {
					return nil, ErrKVMObservation
				}
				cpu.ID, seen = linuxCPUDecimal(value)
				if !seen {
					return nil, ErrKVMObservation
				}
			case "bugs":
				if cpu.Bugs != nil {
					return nil, ErrKVMObservation
				}
				cpu.Bugs = strings.Fields(value)
				if len(cpu.Bugs) > 256 {
					return nil, ErrKVMObservation
				}
			case "address sizes":
				physical, rest, found := strings.Cut(value, " bits physical, ")
				virtual, suffix := strings.CutSuffix(rest, " bits virtual")
				p, validP := linuxCPUDecimal(physical)
				v, validV := linuxCPUDecimal(virtual)
				if cpu.PhysicalBits != 0 || !found || !suffix || !validP || !validV || p < 1 || p > 64 || v < 1 || v > 64 {
					return nil, ErrKVMObservation
				}
				cpu.PhysicalBits, cpu.VirtualBits = uint8(p), uint8(v)
			}
		}
		if !seen || cpu.Bugs == nil || cpu.PhysicalBits == 0 {
			return nil, ErrKVMObservation
		}
		cpus = append(cpus, cpu)
	}
	return cpus, nil
}
