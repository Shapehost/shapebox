package m3teardown

import (
	"errors"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

func accountSpec(name string) (AccountSpec, bool) {
	for _, a := range Accounts() {
		if a.Name == name {
			return a, true
		}
	}
	return AccountSpec{}, false
}

// parseAccount derives one fixed account's state from full getent output and
// the subordinate ID files.
func parseAccount(spec AccountSpec, passwd, group, subuid, subgid string) (AccountState, error) {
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
		if f[0] == spec.Name {
			if a.User != nil {
				return a, errors.New("duplicate account user")
			}
			a.User = &PasswdEntry{f[0], uint32(uid), uint32(gid), f[4], f[5], f[6]}
		}
		if uint32(uid) == spec.UID {
			a.UIDNames = append(a.UIDNames, f[0])
		}
		if uint32(gid) == spec.GID {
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
		if f[0] == spec.Name {
			if a.Group != nil {
				return a, errors.New("duplicate account group")
			}
			a.Group = &GroupEntry{f[0], uint32(gid), members}
		}
		if uint32(gid) == spec.GID {
			a.GIDNames = append(a.GIDNames, f[0])
		}
		for _, m := range members {
			if m == spec.Name {
				a.MemberOf = append(a.MemberOf, f[0])
			}
		}
	}
	for kind, text := range map[string]string{"subuid": subuid, "subgid": subgid} {
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			f := strings.Split(line, ":")
			if len(f) == 3 && (f[0] == spec.Name || f[0] == strconv.FormatUint(uint64(spec.UID), 10)) {
				a.SubIDs = append(a.SubIDs, kind+":"+line)
			}
		}
	}
	sort.Strings(a.UIDNames)
	sort.Strings(a.GIDNames)
	sort.Strings(a.PrimaryGroupUsers)
	sort.Strings(a.MemberOf)
	sort.Strings(a.SubIDs)
	return a, nil
}

// expectedAccount is the only account state teardown will remove.
func expectedAccount(s AccountSpec) AccountState {
	return AccountState{
		User:              &PasswdEntry{s.Name, s.UID, s.GID, s.Gecos, s.Home, s.Shell},
		Group:             &GroupEntry{s.Name, s.GID, []string{}},
		UIDNames:          []string{s.Name},
		GIDNames:          []string{s.Name},
		PrimaryGroupUsers: []string{s.Name},
	}
}

func equalAccount(a, b AccountState) bool {
	norm := func(x AccountState) AccountState {
		for _, p := range []*[]string{&x.UIDNames, &x.GIDNames, &x.PrimaryGroupUsers, &x.MemberOf, &x.SubIDs} {
			if len(*p) == 0 {
				*p = nil
			}
		}
		return x
	}
	return reflect.DeepEqual(norm(a), norm(b))
}
