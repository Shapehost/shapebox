package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"runtime/debug"

	"github.com/shapehost/shapebox/internal/androidacceptance"
	"github.com/shapehost/shapebox/internal/releasebuild"
)

// Match the canonical offline receipt from android_release_readback.py.
// It binds the approved files and cycle budget, never live CP or guest state.
type releaseReadback struct {
	ControlPlane string `json:"control_plane_sha256"`
	Cycles       int    `json:"cycles"`
	Data         string `json:"data_disk_sha256"`
	Agent        string `json:"guest_agent_sha256"`
	Qualified    bool   `json:"qualified"`
	Rev          string `json:"rev"`
	Review       string `json:"review_sha256"`
	Root         string `json:"root_sha256"`
	Version      int    `json:"version"`
}

// loadConfig already checked the APK bytes against the configuration.
// Release runs also require the launcher from the reviewed feb90b5 bundle.
const releaseProbeSHA256 = "9f7b65df0bb61c78a4a0a6891d5670e1a6d56c2565e6a870bd3d8e3170a17f2b"

var errReleaseProbe = errors.New("Android launcher APK differs from the reviewed acceptance bundle")
var errReleaseReadback = errors.New("Android release readback does not match review, driver or cycle budget")
var releaseCommit = regexp.MustCompile("^[0-9a-f]{40}$")

func verifyReleaseReadback(raw []byte, pin, review string, cycles int, info *debug.BuildInfo) (releaseReadback, error) {
	var r, zero releaseReadback
	digest := sha256.Sum256(raw)
	if len(raw) > 4096 || hex.EncodeToString(digest[:]) != pin || !hex64.MatchString(review) ||
		json.Unmarshal(raw, &r) != nil || r.Version != 1 || r.Qualified || r.Review != review || !releaseCommit.MatchString(r.Rev) ||
		(cycles != 2 && cycles != 100) || r.Cycles != cycles || info == nil || info.GoVersion != releasebuild.GoVersion || info.Path != "github.com/shapehost/shapebox/cmd/android-acceptance" {
		return zero, errReleaseReadback
	}
	for _, hash := range []string{r.ControlPlane, r.Agent, r.Root, r.Data} {
		if !hex64.MatchString(hash) {
			return zero, errReleaseReadback
		}
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return zero, errReleaseReadback
	}
	for key, want := range map[string]string{"vcs": "git", "vcs.revision": r.Rev, "vcs.modified": "false", "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "-trimpath": "true"} {
		seen := false
		for _, s := range info.Settings {
			if s.Key == key {
				if seen || s.Value != want {
					return zero, errReleaseReadback
				}
				seen = true
			}
		}
		if !seen {
			return zero, errReleaseReadback
		}
	}
	return r, nil
}

// Check the separately loaded APK after both offline receipts, before login.
func verifyReleaseProbe(probe string) error {
	if probe != releaseProbeSHA256 {
		return errReleaseProbe
	}
	return nil
}

// loadM604 already checked the APK bytes and package uniqueness. The
// installed M6-04 drill needs both storage implementations when selected.
func requireReleaseCoverage(set *androidacceptance.M604) error {
	if set == nil {
		return nil
	}
	var kotlin, jni bool
	for _, app := range set.Apps {
		if app.Kind != androidacceptance.AppDurable {
			continue
		}
		switch app.Package {
		case "com.agentscloud.kotlindurable":
			kotlin = true
		case "com.agentscloud.jnidurable":
			jni = true
		}
	}
	if !kotlin || !jni {
		return errors.New("release M6-04 requires both Kotlin and JNI durable fixtures")
	}
	return nil
}
