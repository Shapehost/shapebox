//go:build linux

package androidtext

// These are the Android 14 boot class paths of the image pinned in
// androidruntime. The first 12 jars are also the DEX2OATBOOTCLASSPATH.
// derive_classpath reads the ART fragment, the system fragment and the
// remaining APEX fragments in pathname order, preserving each jar order.
// Keep these constants independent of writable /data and process state.
const bootImageJars = "/apex/com.android.art/javalib/core-oj.jar:" +
	"/apex/com.android.art/javalib/core-libart.jar:" +
	"/apex/com.android.art/javalib/okhttp.jar:" +
	"/apex/com.android.art/javalib/bouncycastle.jar:" +
	"/apex/com.android.art/javalib/apache-xml.jar:" +
	"/system/framework/framework.jar:" +
	"/system/framework/framework-graphics.jar:" +
	"/system/framework/ext.jar:" +
	"/system/framework/telephony-common.jar:" +
	"/system/framework/voip-common.jar:" +
	"/system/framework/ims-common.jar:" +
	"/apex/com.android.i18n/javalib/core-icu4j.jar"

const bootClassPath = bootImageJars + ":" +
	"/apex/com.android.adservices/javalib/framework-adservices.jar:" +
	"/apex/com.android.adservices/javalib/framework-sdksandbox.jar:" +
	"/apex/com.android.appsearch/javalib/framework-appsearch.jar:" +
	"/apex/com.android.btservices/javalib/framework-bluetooth.jar:" +
	"/apex/com.android.configinfrastructure/javalib/framework-configinfrastructure.jar:" +
	"/apex/com.android.conscrypt/javalib/conscrypt.jar:" +
	"/apex/com.android.devicelock/javalib/framework-devicelock.jar:" +
	"/apex/com.android.healthfitness/javalib/framework-healthfitness.jar:" +
	"/apex/com.android.ipsec/javalib/android.net.ipsec.ike.jar:" +
	"/apex/com.android.media/javalib/updatable-media.jar:" +
	"/apex/com.android.mediaprovider/javalib/framework-mediaprovider.jar:" +
	"/apex/com.android.ondevicepersonalization/javalib/framework-ondevicepersonalization.jar:" +
	"/apex/com.android.os.statsd/javalib/framework-statsd.jar:" +
	"/apex/com.android.permission/javalib/framework-permission.jar:" +
	"/apex/com.android.permission/javalib/framework-permission-s.jar:" +
	"/apex/com.android.scheduling/javalib/framework-scheduling.jar:" +
	"/apex/com.android.sdkext/javalib/framework-sdkextensions.jar:" +
	"/apex/com.android.tethering/javalib/framework-connectivity.jar:" +
	"/apex/com.android.tethering/javalib/framework-connectivity-t.jar:" +
	"/apex/com.android.tethering/javalib/framework-tethering.jar:" +
	"/apex/com.android.uwb/javalib/framework-uwb.jar:" +
	"/apex/com.android.virt/javalib/framework-virtualization.jar:" +
	"/apex/com.android.wifi/javalib/framework-wifi.jar"

// Docker exec does not inherit the exports made by Android init. Supply
// only the pinned runtime paths and the independently verified client APK.
// No shell, environment import or text-bearing argument is involved.
func clientArgs(container, uid string) []string {
	return []string{
		"exec", "--user", "0", "-i",
		"-e", "ANDROID_ROOT=/system",
		"-e", "ANDROID_DATA=/data",
		"-e", "ANDROID_STORAGE=/storage",
		"-e", "ANDROID_ART_ROOT=/apex/com.android.art",
		"-e", "ANDROID_I18N_ROOT=/apex/com.android.i18n",
		"-e", "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
		"-e", "BOOTCLASSPATH=" + bootClassPath,
		"-e", "DEX2OATBOOTCLASSPATH=" + bootImageJars,
		"-e", "CLASSPATH=" + ContainerAPK,
		container, "/system/bin/app_process", "/system/bin", "com.agentscloud.textime.Client", uid,
	}
}
