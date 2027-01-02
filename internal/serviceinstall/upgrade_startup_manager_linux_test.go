//go:build linux

package serviceinstall

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestUpgradeStartupManager(t *testing.T) {
	const files = "shapebox-helper.service disabled enabled\nshapebox-node.service   disabled disabled\n"
	group := func(name, requiredBy string) string {
		return "ControlPID=0\nId=" + name + "\nNames=" + name + "\nLoadState=loaded\n" +
			"RequiredBy=" + requiredBy + "\nRequisiteOf=\nWantedBy=\nBoundBy=\nUpheldBy=\n" +
			"PartOf=\nConsistsOf=\nOnSuccessOf=\nOnFailureOf=\nTriggeredBy=\n" +
			"FragmentPath=/etc/systemd/system/" + name + "\nDropInPaths=\nUnitFileState=disabled\nJob=\n"
	}
	node, helper := group(nodeUnitName, ""), group(helperUnitName, nodeUnitName)
	units := node + "\n" + helper
	const props = "Id,Names,LoadState,UnitFileState,FragmentPath,DropInPaths,ControlPID,Job,TriggeredBy,RequiredBy,RequisiteOf,WantedBy,BoundBy,UpheldBy,PartOf,ConsistsOf,OnSuccessOf,OnFailureOf"
	args := [][]string{
		{"list-unit-files", "--all", "--no-pager", "--no-legend", "--plain", nodeUnitName, helperUnitName},
		{"show", nodeUnitName, helperUnitName, "--all", "--no-pager", "--property=" + props},
	}
	for _, tc := range []struct {
		name, inventory, view string
		calls                 int
		want                  error
	}{
		{"disabled", files, units, 2, nil},
		{"reordered", files, helper + "\n" + node, 2, nil},
		{"canceled", files, units, 0, ErrRecoveryRequired},
		{"inventory-error", files, units, 1, ErrRecoveryRequired},
		{"inventory-canceled", files, units, 1, ErrRecoveryRequired},
		{"show-error", files, units, 2, ErrRecoveryRequired},
		{"show-canceled", files, units, 2, ErrRecoveryRequired},
		{"enabled", strings.Replace(files, "disabled", "enabled", 1), units, 1, ErrRecoveryRequired},
		{"runtime", strings.ReplaceAll(files, "disabled", "enabled-runtime"), units, 1, ErrRecoveryRequired},
		{"duplicate-file", strings.Replace(files, helperUnitName, nodeUnitName, 1), units, 1, ErrRecoveryRequired},
		{"missing-file", strings.SplitAfter(files, "\n")[0], units, 1, ErrRecoveryRequired},
		{"extra-file", files + "other.service disabled -\n", units, 1, ErrRecoveryRequired},
		{"bad-preset", strings.Replace(files, "enabled", "unknown", 1), units, 1, ErrRecoveryRequired},
		{"control", strings.Replace(files, " ", "\r", 1), units, 1, ErrRecoveryRequired},
		{"long-inventory", strings.Repeat(" ", 1024) + files, units, 1, ErrRecoveryRequired},
		{"truncated-inventory", strings.TrimSuffix(files, "\n"), units, 1, ErrRecoveryRequired},
		{"missing-group", files, helper, 2, ErrRecoveryRequired},
		{"duplicate-group", files, node + "\n" + node, 2, ErrRecoveryRequired},
		{"joined", files, node + helper, 2, ErrRecoveryRequired},
		{"truncated", files, strings.TrimSuffix(units, "\n"), 2, ErrRecoveryRequired},
		{"oversize", files, strings.Repeat("a", 8192) + units, 2, ErrRecoveryRequired},
		{"missing-dependency", files, node + "\n" + group(helperUnitName, ""), 2, ErrRecoveryRequired},
		{"extra-dependency", files, node + "\n" + group(helperUnitName, nodeUnitName+" other.service"), 2, ErrRecoveryRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "canceled" {
				cancel()
			}
			calls := 0
			err := readUpgradeStartupManager(ctx, func(step context.Context, binary string, argv ...string) ([]byte, error) {
				if _, ok := step.Deadline(); !ok || binary != "/usr/bin/systemctl" || calls >= len(args) || !slices.Equal(argv, args[calls]) {
					t.Fatalf("unexpected manager read %q %q", binary, argv)
				}
				name, reply := "inventory", tc.inventory
				if calls == 1 {
					name, reply = "show", tc.view
				}
				calls++
				if tc.name == name+"-error" {
					return []byte(reply), context.Canceled
				}
				if tc.name == name+"-canceled" {
					cancel()
				}
				return []byte(reply), nil
			})
			if err != tc.want || calls != tc.calls {
				t.Fatalf("got (%v, %d reads), want (%v, %d reads)", err, calls, tc.want, tc.calls)
			}
		})
	}
	for _, edit := range [][2]string{
		{"UnitFileState=disabled", "UnitFileState=enabled"}, {"LoadState=loaded", "LoadState=masked"},
		{"Names=" + nodeUnitName, "Names=" + nodeUnitName + " alias.service"},
		{"FragmentPath=" + unitPath(nodeUnitName), "FragmentPath=" + unitPath(helperUnitName)},
		{"FragmentPath=" + unitPath(helperUnitName), "FragmentPath=" + unitPath(nodeUnitName)},
		{"FragmentPath=/etc", "FragmentPath=/run"}, {"DropInPaths=", "DropInPaths=override.conf"},
		{"ControlPID=0", "ControlPID=17"}, {"Job=", "Job=12"}, {"TriggeredBy=", "TriggeredBy=other.timer"},
		{"RequiredBy=", "RequiredBy=other.service"}, {"RequisiteOf=", "RequisiteOf=other.service"},
		{"WantedBy=", "WantedBy=multi-user.target"}, {"BoundBy=", "BoundBy=other.service"},
		{"UpheldBy=", "UpheldBy=other.service"}, {"PartOf=", "PartOf=other.service"},
		{"ConsistsOf=", "ConsistsOf=other.service"}, {"OnSuccessOf=", "OnSuccessOf=other.service"},
		{"OnFailureOf=", "OnFailureOf=other.service"}, {"OnFailureOf=\n", ""},
		{"WantedBy=", "WantedBy=\nWantedBy="}, {"Job=", "Unknown=\nJob="},
	} {
		if changed := strings.Replace(units, edit[0], edit[1], 1); changed == units || isolatedUpgradeUnits([]byte(changed)) {
			t.Errorf("accepted manager change %q", edit)
		}
	}
}
