package legacylayout

import (
	"errors"
	"fmt"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// ErrProductLayoutChanged: a product name a historical tool depends on no
// longer equals the frozen layout.
var ErrProductLayoutChanged = errors.New("the product's on-host layout no longer matches the frozen agents-cloud layout the historical lab tools were reviewed against; build the tool at its pinned commit")

// Name is one product name a historical tool reaches through product code,
// with its frozen value.
type Name struct {
	What    string
	Frozen  string
	Product string
}

// ProductNames lists the names that the product code the historical tools
// call depends on, as the product spells them, next to the frozen values.
func ProductNames() []Name {
	return []Name{
		{"serviceinstall config root", ServiceConfigRoot, serviceinstall.TeardownConfigRoot},
		{"serviceinstall release root", ServiceReleaseRoot, serviceinstall.TeardownReleaseRoot},
		{"serviceinstall network config", ServiceNetworkConfig, serviceinstall.TeardownNetworkConfigPath},
		{"serviceinstall unit directory", UnitDir, serviceinstall.TeardownUnitDir},
		{"serviceinstall node unit", NodeUnit, serviceinstall.NodeUnitName},
		{"serviceinstall helper unit", HelperUnit, serviceinstall.HelperUnitName},
		{"serviceinstall network unit", NetworkUnit, serviceinstall.NetworkUnitName},
		{"serviceinstall mount target", NodeMountTarget, serviceinstall.TeardownMountTarget},
		{"serviceinstall helper runtime directory", HelperRuntimeDir, serviceinstall.TeardownRuntimeDir},
		{"serviceinstall runtime account", RuntimeAccount, serviceinstall.TeardownAccountName()},
		{"serviceinstall runtime UID", fmt.Sprint(RuntimeUID), fmt.Sprint(serviceinstall.UID)},
		{"serviceinstall runtime GID", fmt.Sprint(RuntimeUID), fmt.Sprint(serviceinstall.GID)},
		{"serviceinstall drain cgroup roots", strings.Join(CgroupRoots(), " "), strings.Join(serviceinstall.TeardownCgroupRoots(), " ")},
		{"hostruntime delegated cgroup root", HelperCgroupRoot, hostruntime.DelegatedCgroupRoot},
		{"installer service release root", ServiceReleaseDirs, installer.ServiceReleaseRoot},
		{"hostruntime pool host-link alias prefix", HostLinkAliasPrefix, hostruntime.HostLinkAliasPrefix},
	}
}

// Check returns ErrProductLayoutChanged, naming every differing name, when
// the product no longer spells a name of ProductNames as frozen.
func Check() error { return CheckNames(ProductNames()) }

// CheckNames is Check over names.
func CheckNames(names []Name) error {
	var bad []string
	for _, n := range names {
		if n.Frozen != n.Product {
			bad = append(bad, fmt.Sprintf("%s is %q, frozen %q", n.What, n.Product, n.Frozen))
		}
	}
	if len(bad) != 0 {
		return fmt.Errorf("%w: %s", ErrProductLayoutChanged, strings.Join(bad, "; "))
	}
	return nil
}
