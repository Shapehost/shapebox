package d03teardown

import (
	"errors"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// parseAccount derives the service account state from full getent output.
func parseAccount(passwd, group string) (AccountState, error) {
	var a AccountState
	for _, line := range strings.Split(strings.TrimSpace(passwd), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 7 {
			return a, errors.New("invalid passwd entry")
		}
		uid, err1 := strconv.ParseUint(f[2], 10, 32)
		gid, err2 := strconv.ParseUint(f[3], 10, 32)
		if err1 != nil || err2 != nil {
			return a, errors.New("invalid passwd ids")
		}
		if f[0] == ServiceName {
			if a.User != nil {
				return a, errors.New("duplicate service user")
			}
			a.User = &PasswdEntry{f[0], uint32(uid), uint32(gid), f[5], f[6]}
		}
		if uid == ServiceUID {
			a.UIDNames = append(a.UIDNames, f[0])
		}
		if gid == ServiceGID {
			a.PrimaryGroupUsers = append(a.PrimaryGroupUsers, f[0])
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(group), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 4 {
			return a, errors.New("invalid group entry")
		}
		gid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			return a, errors.New("invalid group id")
		}
		members := []string{}
		if f[3] != "" {
			members = strings.Split(f[3], ",")
		}
		if f[0] == ServiceName {
			if a.Group != nil {
				return a, errors.New("duplicate service group")
			}
			a.Group = &GroupEntry{f[0], uint32(gid), members}
		}
		if gid == ServiceGID {
			a.GIDNames = append(a.GIDNames, f[0])
		}
	}
	sort.Strings(a.UIDNames)
	sort.Strings(a.GIDNames)
	sort.Strings(a.PrimaryGroupUsers)
	return a, nil
}

// expectedAccount is the only account state teardown will remove.
func expectedAccount() AccountState {
	return AccountState{
		User:              &PasswdEntry{ServiceName, ServiceUID, ServiceGID, ServiceHome, ServiceShell},
		Group:             &GroupEntry{ServiceName, ServiceGID, []string{}},
		UIDNames:          []string{ServiceName},
		GIDNames:          []string{ServiceName},
		PrimaryGroupUsers: []string{ServiceName},
	}
}

func equalAccount(a, b AccountState) bool { return reflect.DeepEqual(a, b) }
