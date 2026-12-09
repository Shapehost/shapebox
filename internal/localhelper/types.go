package localhelper

import "github.com/shapehost/shapebox/internal/installer"

const ProtocolVersion = 1
const ProbeScope = "observation_only"

type ProbeResponse struct {
	Version  int                `json:"version"`
	Scope    string             `json:"scope"`
	Ready    bool               `json:"ready"`
	Snapshot installer.Snapshot `json:"snapshot"`
}
