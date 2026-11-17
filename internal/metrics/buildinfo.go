package metrics

import (
	"regexp"
	"runtime"
	"runtime/debug"
)

// Build describes the running binary using only bounded, non-secret values.
type Build struct {
	Version   string `json:"version"`
	Revision  string `json:"revision"`
	Modified  bool   `json:"modified"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

var buildToken = regexp.MustCompile(`^[A-Za-z0-9._+()-]{1,64}$`)

func boundedToken(s string) string {
	if buildToken.MatchString(s) {
		return s
	}
	return "unknown"
}

// ReadBuild reads module and VCS identity from the embedded build info.
func ReadBuild() Build {
	b := Build{Version: "unknown", Revision: "unknown", GoVersion: boundedToken(runtime.Version()), OS: runtime.GOOS, Arch: runtime.GOARCH}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return b
	}
	b.Version = boundedToken(info.Main.Version)
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev := s.Value
			if len(rev) > 12 {
				rev = rev[:12]
			}
			b.Revision = boundedToken(rev)
		case "vcs.modified":
			b.Modified = s.Value == "true"
		}
	}
	return b
}

// RegisterBuildInfo exports <prefix>_build_info{component,version,revision,go_version} 1.
func RegisterBuildInfo(r *Registry, prefix, component string) error {
	b := ReadBuild()
	g, err := r.NewGauge(Opts{Name: prefix + "_build_info", Help: "Build identity of the running binary; value is always 1.", Labels: []string{"component", "version", "revision", "go_version"}, MaxSeries: 1})
	if err != nil {
		return err
	}
	g.With(boundedToken(component), b.Version, b.Revision, b.GoVersion).Set(1)
	return nil
}
