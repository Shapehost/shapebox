package hostruntime

import "github.com/shapehost/shapebox/internal/snapshotexport"

// PublicationFormat is immutable operation identity. Nil selectors retain the
// original v1 JSON/hash. Recognizing a tuple is not permission or capability to
// create a new publication; admission and encoder availability are separate.
type PublicationFormat struct {
	Version        int    `json:"version"`
	Format         string `json:"format"`
	EncoderProfile string `json:"encoder_profile"`
}

func (f PublicationFormat) Valid() bool {
	return f.Version == snapshotexport.VersionV2 && f.Format == snapshotexport.FormatV2 && f.EncoderProfile == snapshotexport.EncoderProfileV2
}
func (c ExportCommand) EffectiveManifestVersion() int {
	if c.PublicationFormat == nil {
		return snapshotexport.Version
	}
	return c.PublicationFormat.Version
}
func (s PublicationRestoreSource) EffectiveManifestVersion() int {
	if s.PublicationFormat == nil {
		return snapshotexport.Version
	}
	return s.PublicationFormat.Version
}
