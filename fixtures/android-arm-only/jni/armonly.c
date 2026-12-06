/* ARM-only negative fixture: built for arm64-v8a and armeabi-v7a only. */
#include <jni.h>

JNIEXPORT jint JNICALL Java_com_agentscloud_armonly_MainActivity_marker(JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    return (jint)(sizeof(void *) * 8);
}
