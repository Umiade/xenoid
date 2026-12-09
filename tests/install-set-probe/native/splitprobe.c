#include <jni.h>

JNIEXPORT jstring JNICALL
Java_org_example_installsetprobe_ProbeActivity_nativeProbeToken(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return (*env)->NewStringUTF(env, "split-arm64-ok");
}
