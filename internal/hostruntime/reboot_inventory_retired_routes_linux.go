//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Retired routes in the reboot inventory (docs/fleet-route-retention.md
// §3.3, R11-R13). A retired route fleet/<O>/retired-routes/<X>.json is the
// exact bytes of the live route fleet/<X>.json of a non-owner operation X of
// owner O. Retirement copies, then unlinks (§3.1), so the root holds X in one
// of three states, and the inventory gives every operation exactly one Route
// node, as the control plane's reboot ownership rule requires
// (internal/machines/reboot_ownership.go):
//
//	T0  live only        the live file is the Route node, as before;
//	T1  live and copy    the live file is the Route node; the copy is a
//	                     route-copy node with the same content and an edge
//	                     to its live twin;
//	T2  copy only        the copy is the Route node, and every edge that
//	                     names X's route targets the copy (routePath).
//
// Everything else refuses: a copy of an owner route, a copy whose owner or
// name differs from its location, a copy that differs from its live twin, a
// non-canonical copy, and a retired restricted route that still has pool
// records (K8: a route is retired only after #592 tombstoned or never made
// its allocation).

// routePath is the path of operation id's Route node: its retired copy in
// T2, otherwise the live route. An owner route is never retired.
func (s *recoveryInventorySnapshot) routePath(id string) string {
	if p, ok := s.routePaths[id]; ok {
		return p
	}
	return "fleet/" + id + ".json"
}

func (s *recoveryInventorySnapshot) consumeRetiredRoutes(claims map[string]RecoveryOwnerClaim, baseProfile string, routes map[string]RecoveryFleetRoute) error {
	live := make(map[string]RecoveryFleetRoute, len(routes))
	for id, route := range routes {
		live[id] = route
	}
	for name, file := range s.files {
		parts := strings.Split(name, "/")
		if len(parts) < 3 || parts[0] != "fleet" || parts[2] != fleetRetiredRouteFamily {
			continue
		}
		owner := parts[1]
		if len(parts) != 4 || !strings.HasSuffix(parts[3], ".json") {
			return inventoryFailure("unknown retired route record")
		}
		id := strings.TrimSuffix(parts[3], ".json")
		if !operationPattern.MatchString(id) || id == owner || claims[owner].OwnerOperationID == "" {
			return inventoryFailure("retired route identity")
		}
		var route RecoveryFleetRoute
		if file.used || file.raw == nil || decode(file.raw, &route) != nil {
			return inventoryFailure("invalid retired route")
		}
		// Canonical: exactly the bytes a live route is written with.
		canonical, err := json.Marshal(fleetEntry(route))
		if err != nil || !bytes.Equal(canonical, file.raw) {
			return inventoryFailure("retired route canonical record")
		}
		if route.OperationID != id || route.Owner != owner || route.Version != 1 || route.ProfileSHA256 != baseProfile {
			return inventoryFailure("retired route identity")
		}
		// K8 applies from the first retired copy, even while the live twin remains.
		if route.NetworkMode == "restricted_ipv4_egress" && s.networkRecordsNamed(id) {
			return inventoryFailure("retired route has pool records")
		}
		if twin, ok := live[id]; ok {
			// T1: the live route stays the Route node.
			twinFile := s.files["fleet/"+id+".json"]
			if twin.Owner != owner || twinFile == nil || twinFile.node.ContentSHA256 != file.node.ContentSHA256 || !bytes.Equal(twinFile.raw, file.raw) {
				return inventoryFailure("retired route differs from live route")
			}
			if err := s.consume(name, "route-copy", owner, nil); err != nil {
				return err
			}
			s.edge("command_parent", name, "fleet/"+id+".json")
			continue
		}
		// T2: the copy is the Route node.
		if err := s.consume(name, "fleet", owner, nil); err != nil {
			return err
		}
		copyRoute := route
		file.node.Route = &copyRoute
		routes[id] = route
		if s.routePaths == nil {
			s.routePaths = map[string]string{}
		}
		s.routePaths[id] = name
	}
	return nil
}

// networkRecordsNamed reports whether the shared pool directory holds any
// record of tenant id.
func (s *recoveryInventorySnapshot) networkRecordsNamed(id string) bool {
	for name := range s.files {
		if strings.HasPrefix(name, "persistent-network/"+id+".") {
			return true
		}
	}
	return false
}
