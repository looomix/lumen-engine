//go:build android

package engine

/*
#include <android/log.h>
#include <stdlib.h>

static void lumen_logi(const char *s) {
	__android_log_print(ANDROID_LOG_INFO, "LumenGo", "%s", s);
}
*/
import "C"

import "unsafe"

// platformLog 在 Android 上同时把日志打到 logcat（tag LumenGo），
// 用户在 adb 里能直接看到引擎内部状态，不必依赖应用界面。
func platformLog(line string) {
	cs := C.CString(line)
	defer C.free(unsafe.Pointer(cs))
	C.lumen_logi(cs)
}
