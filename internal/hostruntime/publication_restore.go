package hostruntime

import "github.com/shapehost/shapebox/internal/snapshotexport"

// PublicationRestoreSource retains the exact captured snapshot and publication
// identity. Local snapshot presence is neither required nor inferred.
type PublicationRestoreSource struct {
	PublicationFormat         *PublicationFormat `json:"publication_format,omitempty"`
	PublicationID             string             `json:"publication_id"`
	PublicationManifestSHA256 string             `json:"publication_manifest_sha256"`
	BackendID                 string             `json:"backend_id"`
	BackendConfigSHA256       string             `json:"backend_config_sha256"`
	BackendScope              string             `json:"backend_scope"`
	Snapshot                  SnapshotManifest   `json:"snapshot"`
}

func (s PublicationRestoreSource) Valid() bool {
	return (s.PublicationFormat == nil || s.PublicationFormat.Valid()) && operationPattern.MatchString(s.PublicationID) && digestPattern.MatchString(s.PublicationManifestSHA256) && exportName.MatchString(s.BackendID) && digestPattern.MatchString(s.BackendConfigSHA256) && (s.BackendScope == "local" || s.BackendScope == "independent_unqualified") && s.Snapshot.Valid()
}
func (s PublicationRestoreSource) SourceSpec() snapshotexport.SourceSpec {
	return snapshotexport.SourceSpec{ProjectID: s.Snapshot.Command.ProjectID, SnapshotID: s.Snapshot.Command.SnapshotID, SourceManifestSHA256: s.Snapshot.SHA256(), Root: snapshotexport.DiskSpec{Bytes: s.Snapshot.Root.Bytes, SHA256: s.Snapshot.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: s.Snapshot.Data.Bytes, SHA256: s.Snapshot.Data.SHA256}}
}

type PublicationRestoreSpec struct {
	Restore SnapshotRestoreSpec      `json:"restore"`
	Source  PublicationRestoreSource `json:"source"`
}

func (s PublicationRestoreSpec) Valid() bool {
	return s.Restore.Valid() && s.Source.Valid() && s.Restore.SnapshotID == s.Source.Snapshot.Command.SnapshotID && s.Restore.ProjectID == s.Source.Snapshot.Command.ProjectID && s.Restore.ManifestSHA256 == s.Source.Snapshot.SHA256() && sameRuntimeProfile(s.Restore.RuntimeProfile, s.Source.Snapshot.Command.RuntimeProfile)
}

type PublicationImportStatus struct {
	Version       int                    `json:"version"`
	Spec          PublicationRestoreSpec `json:"spec"`
	CommandSHA256 string                 `json:"command_sha256"`
	State         string                 `json:"state"`
}

func (s PublicationImportStatus) ValidFor(spec PublicationRestoreSpec) bool {
	return spec.Valid() && s.Version == 1 && s.Spec.Valid() && snapshotHash(s.Spec) == snapshotHash(spec) && s.CommandSHA256 == spec.Restore.CommandSHA256 && (s.State == "receiving" || s.State == "prepared")
}
