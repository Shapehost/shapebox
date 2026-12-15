// Package androidops defines bounded product Android actions, never raw ADB.
package androidops

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"github.com/shapehost/shapebox/internal/androidtext"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const Capability = "android-actions-v2"
const MaxPackages = 128

// MaxLogBytes keeps worst-case JSON escaping below the existing 16KiB result bound.
const MaxLogBytes = 1024
const MaxTextBytes = androidtext.MaxTextBytes

var ErrInvalid = errors.New("invalid Android operation")
var id = regexp.MustCompile(`^[0-9a-f]{32}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var boot = regexp.MustCompile(`^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$`)
var pkg = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$`)

type Binding struct {
	Version        int    `json:"version"`
	GuestBootID    string `json:"guest_boot_id"`
	AgentEpoch     string `json:"agent_epoch"`
	ProfileSHA256  string `json:"profile_sha256"`
	ContainerID    string `json:"container_id"`
	ContainerEpoch string `json:"container_epoch"`
}

func (b Binding) Valid() bool {
	return b.Version == 2 && boot.MatchString(b.GuestBootID) && id.MatchString(b.AgentEpoch) && digest.MatchString(b.ProfileSHA256) && digest.MatchString(b.ContainerID) && digest.MatchString(b.ContainerEpoch)
}

type Upload struct {
	Command    fs.Command    `json:"command"`
	Descriptor fs.Descriptor `json:"descriptor"`
	Receipt    fs.Receipt    `json:"receipt"`
}

func (u Upload) Valid() bool {
	d, e := u.Descriptor.SHA256()
	return e == nil && u.Command.Validate() == nil && u.Command.Action == fs.ActionPut && u.Command.Size > 0 && u.Descriptor.ValidFor(u.Command) && u.Receipt.ValidFor(u.Command) && u.Receipt.State == "committed" && u.Receipt.DescriptorSHA256 == d
}

type Request struct {
	Orientation  string   `json:"orientation,omitempty"`
	DisplayEpoch string   `json:"display_epoch,omitempty"`
	Text         string   `json:"text,omitempty"`
	Version      int      `json:"version"`
	DeviceID     string   `json:"device_id"`
	Action       string   `json:"action"`
	Binding      *Binding `json:"binding,omitempty"`
	Upload       *Upload  `json:"upload,omitempty"`
	Package      string   `json:"package,omitempty"`
}

func ValidPackage(p string) bool  { return len(p) <= 255 && pkg.MatchString(p) }
func TenantPackage(p string) bool { return ValidPackage(p) && p != androidtext.Package }
func ValidText(s string) bool     { return androidtext.ValidText(s) }
func (r Request) Valid() bool {
	if (r.Action != "orientation" && r.Orientation != "") || (r.Action != "orientation" && r.Action != "text" && r.DisplayEpoch != "") {
		return false
	}
	if r.Action != "text" && r.Text != "" {
		return false
	}
	if r.Version != 1 || !id.MatchString(r.DeviceID) {
		return false
	}
	if r.Action == "describe" {
		return r.Binding == nil && r.Upload == nil && r.Package == ""
	}
	if r.Binding == nil || !r.Binding.Valid() {
		return false
	}
	switch r.Action {
	case "orientation":
		w, _ := androidorientation.Dimensions(r.Orientation)
		return w != 0 && androidorientation.ValidEpoch(r.DisplayEpoch) && r.Upload == nil && r.Package == ""
	case "text":
		return r.Upload == nil && r.Package == "" && ValidText(r.Text) && androidorientation.ValidEpoch(r.DisplayEpoch)
	case "list", "logcat":
		return r.Upload == nil && r.Package == ""
	case "launch", "uninstall":
		return r.Upload == nil && TenantPackage(r.Package)
	case "install":
		return r.Upload != nil && r.Upload.Valid() && r.Package == "" && r.Upload.Command.MachineID == r.DeviceID && r.Upload.Command.GuestBootID == r.Binding.GuestBootID
	default:
		return false
	}
}

type Result struct {
	Display         *androidorientation.Snapshot `json:"display,omitempty"`
	Log             string                       `json:"log,omitempty"`
	LogTruncated    bool                         `json:"log_truncated,omitempty"`
	Version         int                          `json:"version"`
	OperationID     string                       `json:"operation_id"`
	DeviceID        string                       `json:"device_id"`
	Action          string                       `json:"action"`
	Binding         Binding                      `json:"binding"`
	Packages        []string                     `json:"packages,omitempty"`
	InstalledSHA256 string                       `json:"installed_sha256,omitempty"`
	Package         string                       `json:"package,omitempty"`
	Activity        string                       `json:"activity,omitempty"`
	// Refusal is set only on an install the guest refused before anything was
	// sent to the package manager (RefusalNativeABI). Nothing was installed:
	// InstalledSHA256 is empty, Package is the APK's declared package and
	// APKNativeABIs lists the native-library ABIs the APK ships.
	Refusal       string   `json:"refusal,omitempty"`
	APKNativeABIs []string `json:"apk_native_abis,omitempty"`
}

func (r Result) ValidFor(q Request, operation string) bool {
	if !q.Valid() || r.Action != q.Action || (q.Binding != nil && *q.Binding != r.Binding) || !r.validObservation(q.DeviceID, operation) {
		return false
	}
	switch q.Action {
	case "orientation":
		return r.Display.Orientation == q.Orientation && r.Display.Epoch != q.DisplayEpoch
	case "install":
		return r.Refusal != "" || r.InstalledSHA256 == q.Upload.Descriptor.ContentSHA256
	case "launch", "uninstall":
		return r.Package == q.Package
	}
	return true
}

func (r Result) validObservation(device, operation string) bool {
	if r.Version != 1 || r.OperationID != operation || !id.MatchString(operation) || r.DeviceID != device || !id.MatchString(device) || !r.Binding.Valid() {
		return false
	}
	if r.Display != nil && (!r.Display.Valid() || (r.Action != "describe" && r.Action != "orientation")) {
		return false
	}
	if (r.Action != "logcat" && (r.Log != "" || r.LogTruncated)) || len(r.Log) > MaxLogBytes || !utf8.ValidString(r.Log) {
		return false
	}
	if len(r.Packages) > MaxPackages {
		return false
	}
	if r.Action != "install" && (r.Refusal != "" || r.APKNativeABIs != nil) {
		return false
	}
	for i, p := range r.Packages {
		if !ValidPackage(p) || (i > 0 && r.Packages[i-1] >= p) {
			return false
		}
	}
	switch r.Action {
	case "orientation":
		return r.Display != nil && r.Display.Ready && len(r.Packages) == 0 && r.Package == "" && r.Activity == "" && r.InstalledSHA256 == ""
	case "logcat":
		return len(r.Packages) == 0 && r.InstalledSHA256 == "" && r.Package == "" && r.Activity == ""
	case "describe", "text":
		return len(r.Packages) == 0 && r.InstalledSHA256 == "" && r.Package == "" && r.Activity == ""
	case "list":
		return r.InstalledSHA256 == "" && r.Package == "" && r.Activity == ""
	case "install":
		if r.Refusal != "" || r.APKNativeABIs != nil {
			return r.Refusal == RefusalNativeABI && ValidRefusedABIs(r.APKNativeABIs) && len(r.Packages) == 0 && r.InstalledSHA256 == "" && TenantPackage(r.Package) && r.Activity == ""
		}
		return len(r.Packages) == 0 && digest.MatchString(r.InstalledSHA256) && ValidPackage(r.Package) && r.Activity == ""
	case "uninstall":
		return len(r.Packages) == 0 && r.InstalledSHA256 == "" && TenantPackage(r.Package) && r.Activity == ""
	case "launch":
		return len(r.Packages) == 0 && r.InstalledSHA256 == "" && TenantPackage(r.Package) && ValidActivity(r.Activity, r.Package)
	}
	return false
}
func ValidActivity(component, p string) bool {
	if !ValidPackage(p) || len(component) > 512 {
		return false
	}
	expression := regexp.MustCompile(`^` + regexp.QuoteMeta(p) + `/(?:\.[A-Za-z_][A-Za-z0-9_.$]*|` + regexp.QuoteMeta(p) + `\.[A-Za-z_][A-Za-z0-9_.$]*)$`)
	return expression.MatchString(component)
}

// InstallRefusal is the typed pre-install refusal as the API, CLI and UI
// present it. It is derived only from a validated Result.
type InstallRefusal struct {
	Code          string   `json:"code"`
	Package       string   `json:"package"`
	APKNativeABIs []string `json:"apk_native_abis"`
	SupportedABIs []string `json:"supported_abis"`
	Installed     bool     `json:"installed"`
	Message       string   `json:"message"`
}

// RefusalOf returns the typed refusal carried by a validated install result,
// or nil when the result is not a refusal.
func RefusalOf(r Result) *InstallRefusal {
	if r.Action != "install" || r.Refusal != RefusalNativeABI || !ValidRefusedABIs(r.APKNativeABIs) {
		return nil
	}
	names := make([]string, len(r.APKNativeABIs))
	for i, abi := range r.APKNativeABIs {
		names[i] = abi
		if abi == OtherABI {
			names[i] = "an unrecognized ABI directory"
		}
	}
	return &InstallRefusal{
		Code:          r.Refusal,
		Package:       r.Package,
		APKNativeABIs: append([]string{}, r.APKNativeABIs...),
		SupportedABIs: []string{SupportedNativeABI},
		Installed:     false,
		Message:       "APK refused before install: its native libraries are built only for " + strings.Join(names, ", ") + ". This Android template runs " + SupportedNativeABI + " native code only and has no ARM translation. Nothing was sent to the package manager and nothing was installed.",
	}
}

func decode(raw []byte) (Result, error) {
	var r Result
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) > 16384 || decoder.Decode(&r) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return r, ErrInvalid
	}
	return r, nil
}

func DecodeResult(raw []byte, q Request, operation string) (Result, error) {
	r, err := decode(raw)
	if err != nil || !r.ValidFor(q, operation) {
		return r, ErrInvalid
	}
	return r, nil
}

// DecodeObservation checks an operation read where the private request is
// unavailable to the client. Execution and recording must use DecodeResult
// to also bind the request, including the committed upload digest.
func DecodeObservation(raw []byte, device, operation string) (Result, error) {
	r, err := decode(raw)
	if err != nil || !r.validObservation(device, operation) {
		return Result{}, ErrInvalid
	}
	return r, nil
}
