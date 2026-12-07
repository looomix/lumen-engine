#include <jni.h>

/*
 * JNI 垫片：Go 侧只做字符串编解码与 logcat 输出，不回调 Java，
 * 因此不需要缓存 jclass / 处理 AttachCurrentThread。
 */

jstring lumen_jstr(JNIEnv *env, const char *s) {
	if (s == NULL) {
		s = "";
	}
	return (*env)->NewStringUTF(env, s);
}

const char *lumen_getstr(JNIEnv *env, jstring s) {
	if (s == NULL) {
		return "";
	}
	return (*env)->GetStringUTFChars(env, s, NULL);
}

void lumen_putstr(JNIEnv *env, jstring s, const char *p) {
	if (s != NULL && p != NULL) {
		(*env)->ReleaseStringUTFChars(env, s, p);
	}
}
