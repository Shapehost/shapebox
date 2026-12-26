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
	// GuestNetwork is the microVM's network mode. The Android runtime is
	// admitted only as isolated_no_nic (hostruntime.validAndroidBootProfile):
	// Firecracker gets no network interface, so apps reach no network.
	GuestNetwork string `json:"guest_network"`
	// Audio, Camera and Sensors are false because the microVM has only its
	// root and data disks and the vsock control channel, and the container is
	// created with no device passthrough (startup refuses Devices).
	Audio   bool `json:"audio"`
	Camera  bool `json:"camera"`
	Sensors bool `json:"sensors"`
	// PreinstallABIRefusal names the typed refusal for an APK whose native
	// libraries include no NativeABIs build (androidops.RefusalNativeABI).
	PreinstallABIRefusal string `json:"preinstall_abi_refusal"`
	// RuntimeAcceptance is "pending" until a reviewed managed-device
	// acceptance run; it is a fixed source value, not a measured result.
	RuntimeAcceptance string   `json:"runtime_acceptance"`
	Statements        []string `json:"statements"`
}

// TemplateLimitations returns a fresh copy of the fixed limitations block.
func TemplateLimitations() Limitations {
	return Limitations{
		Version:              1,
		NativeABIs:           []string{"x86_64"},
		ARMTranslation:       false,
		GooglePlayServices:   false,
		PlayStore:            false,
		PlayIntegrity:        false,
		Rendering:            "software",
		GPUAcceleration:      false,
		DisplayWidth:         720,
		DisplayHeight:        1280,
		DisplayResizable:     false,
		Orientations:         []string{"portrait", "landscape"},
		RawADB:               false,
		ADBExposure:          "guest_loopback_only",
		GuestNetwork:         "isolated_no_nic",
		Audio:                false,
		Camera:               false,
		Sensors:              false,
		PreinstallABIRefusal: "apk_native_abi_unsupported",
		RuntimeAcceptance:    "pending",
		Statements: []string{
			"x86_64 native code only, with no ARM translation. An APK whose native libraries include no x86_64 build (for example only armeabi-v7a or arm64-v8a) is refused before install with apk_native_abi_unsupported; APKs with no native libraries are not affected.",
			"No network: the Android machine has no external network interface, so apps cannot reach the Internet, other machines or any other host. Apps that need a connection will fail or show offline.",
			"No audio, camera, microphone or hardware sensors (including location): the machine has only its two disks and the platform control channel, and the Android container gets no device passthrough.",
			"No Google Play services, Play Store or Play Integrity; apps that require them are unsupported.",
			"Software rendering only; no GPU acceleration and no graphics or gaming performance claims.",
			"Single fixed 720x1280 display; rotation swaps to 1280x720, resolution and density cannot be changed.",
			"The native RFB viewer waits at least two seconds between screen captures. Updates can take longer. The viewer does not support clipboard sharing or multi-touch. Use the separate text action for typing.",
			"ADB is bound to guest loopback for readiness and bounded actions only; no raw ADB access or tunnel is offered.",
			"Runtime acceptance is pending: this template has not yet passed a reviewed acceptance run on a managed Android node. The value is fixed in source, not measured, and changes only by a reviewed code change after such a run.",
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
