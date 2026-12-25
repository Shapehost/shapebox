package serviceinstall

import (
	"bytes"
	"strconv"
	"strings"
)

// upgradeHelperStart checks one sample from a pinned helper process.
// The caller must independently verify its executable and lifetime.
func upgradeHelperStart(pid int, stat, status []byte) (uint64, error) {
	return upgradeProcessStart(pid, stat, status, 0)
}

func upgradeProcessStart(pid int, stat, status []byte, uid uint32) (uint64, error) {
	if uid != 0 && uid != UID || pid <= 1 || pid > 1<<31-1 || len(stat) > 4096 || len(status) > 65536 ||
		bytes.IndexByte(stat, 0) >= 0 || bytes.IndexByte(status, 0) >= 0 {
		return 0, ErrRecoveryRequired
	}
	// Field 2 (comm) is unescaped, including spaces, ')' and newlines.
	prefix := strconv.Itoa(pid) + " ("
	end := bytes.LastIndex(stat, []byte(") "))
	if end < len(prefix) || !bytes.HasPrefix(stat, []byte(prefix)) {
		return 0, ErrRecoveryRequired
	}
	fields := strings.Split(strings.TrimSuffix(string(stat[end+2:]), "\n"), " ")
	if len(fields) < 20 || (fields[0] != "R" && fields[0] != "S" && fields[0] != "D") {
		return 0, ErrRecoveryRequired
	}
	// All fields following state are decimal. Reject missing or malformed
	// fields rather than shifting another counter into field 22.
	for _, field := range fields[1:] {
		digits := strings.TrimPrefix(field, "-")
		if digits == "" || strings.Trim(digits, "0123456789") != "" {
			return 0, ErrRecoveryRequired
		}
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 || strconv.FormatUint(start, 10) != fields[19] {
		return 0, ErrRecoveryRequired
	}

	// Real, effective, saved and filesystem IDs must all match the unit.
	want := map[string]string{"Uid": strconv.FormatUint(uint64(uid), 10), "Gid": strconv.FormatUint(uint64(GID), 10)}
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(status), "\n") {
		key, raw, _ := strings.Cut(line, ":")
		id, ok := want[key]
		if !ok {
			continue
		}
		values := strings.Fields(raw)
		if seen[key] || len(values) != 4 || (raw[0] != '\t' && raw[0] != ' ') {
			return 0, ErrRecoveryRequired
		}
		for _, v := range values {
			if v != id {
				return 0, ErrRecoveryRequired
			}
		}
		seen[key] = true
	}
	if len(seen) != len(want) {
		return 0, ErrRecoveryRequired
	}
	return start, nil
}
