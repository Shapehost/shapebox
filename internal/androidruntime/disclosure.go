package androidruntime

// Limitations is the machine-readable compatibility statement for the pinned
// Android template (ReDroid image ImageID). It describes the fixed profile; it
// is not a qualification result and does not promote a template version.
type Limitations struct {
	Version            int      `json:"version"`
	NativeABIs         []string `json:"native_abis"`
	ARMTranslation     bool     `json:"arm_translation"`
	GooglePlayServices bool     `json:"google_play_services"`
	PlayStore          bool     `json:"play_store"`
	PlayIntegrity      bool     `json:"play_integrity"`
	Rendering          string   `json:"rendering"`
	GPUAcceleration    bool     `json:"gpu_acceleration"`
	DisplayWidth       int      `json:"display_width"`
	DisplayHeight      int      `json:"display_height"`
	DisplayResizable   bool     `json:"display_resizable"`
	Orientations       []string `json:"orientations"`
	RawADB             bool     `json:"raw_adb"`
	ADBExposure        string   `json:"adb_exposure"`
	RuntimeAcceptance  string   `json:"runtime_acceptance"`
	Statements         []string `json:"statements"`
}

// TemplateLimitations returns a fresh copy of the fixed limitations block.
func TemplateLimitations() Limitations {
	return Limitations{
		Version:            1,
		NativeABIs:         []string{"x86_64"},
		ARMTranslation:     false,
		GooglePlayServices: false,
		PlayStore:          false,
		PlayIntegrity:      false,
		Rendering:          "software",
		GPUAcceleration:    false,
		DisplayWidth:       720,
		DisplayHeight:      1280,
		DisplayResizable:   false,
		Orientations:       []string{"portrait", "landscape"},
		RawADB:             false,
		ADBExposure:        "guest_loopback_only",
		RuntimeAcceptance:  "pending",
		Statements: []string{
			"x86_64 native code only; APKs that ship only ARM (armeabi-v7a/arm64-v8a) native libraries are not translated and will not run.",
			"No Google Play services, Play Store or Play Integrity; apps that require them are unsupported.",
			"Software rendering only; no GPU acceleration and no graphics or gaming performance claims.",
			"Single fixed 720x1280 display; rotation swaps to 1280x720, resolution and density cannot be changed.",
			"ADB is bound to guest loopback for readiness and bounded actions only; no raw ADB access or tunnel is offered.",
			"Managed-device runtime acceptance of this template is still pending.",
		},
	}
}

// ForkDisclosure states what a snapshot restore (fork) copies and what it
// resets. Android and Linux templates share this shape; for both, only the
// platform (Linux guest) identity is reset.
type ForkDisclosure struct {
	Version int      `json:"version"`
	Copied  []string `json:"copied"`
	Reset   []string `json:"reset"`
	Summary string   `json:"summary"`
}

// AndroidForkDisclosure returns a fresh copy of the fixed fork disclosure.
func AndroidForkDisclosure() ForkDisclosure {
	return ForkDisclosure{
		Version: 1,
		Copied: []string{
			"android_user_data",
			"installed_apps_and_app_data",
			"android_device_identifiers",
			"app_credentials_and_tokens",
			"android_keystore_keys",
			"adb_keys",
			"container_and_docker_identity",
		},
		Reset: []string{
			"os_machine_id",
			"hostname",
			"dbus_machine_id",
			"systemd_random_seed",
			"ssh_host_keys",
		},
		Summary: "Forking this Android machine copies the root and data disks byte for byte, including /data/android: installed apps and their data, Android device identifiers (such as ANDROID_ID/SSAID and any app-generated install IDs), signed-in accounts, app credentials and tokens, Android keystore keys and ADB keys. Only the platform identity of the Linux guest is reset (machine-id, hostname, D-Bus machine-id, systemd random seed and SSH host keys). The fork and its source can present as the same Android device and share the same app sessions; sign out or revoke credentials where that matters.",
	}
}
