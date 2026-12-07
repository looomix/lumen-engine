package main

/*
#include <stdlib.h>
#include <jni.h>

extern jstring lumen_jstr(JNIEnv *, const char *);
extern const char *lumen_getstr(JNIEnv *, jstring);
extern void lumen_putstr(JNIEnv *, jstring, const char *);
*/
import "C"

import (
	"strings"
	"unsafe"

	"lumen/engine"
)

/*
JNI 接口面很小，全部是同步调用，不做任何 Java 回调：

  nativeStart(fd, mtu, mode, profileJson, override) -> "" 表示已启动，否则是错误原因
  nativeStop()                                      -> 关闭当前隧道
  nativeState()                                     -> "phase|info"
  nativeLogs()                                      -> 自上次拉取以来的日志
  nativeRegister()                                  -> 新档案 JSON，失败返回 "ERR: ..."
  nativeLastGood()                                  -> 上次成功的入口 IP

Kotlin 侧只需轮询 nativeState / nativeLogs，不涉及线程亲和与引用管理。
*/

func jstrOut(env unsafe.Pointer, s string) C.jstring {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	return C.lumen_jstr((*C.JNIEnv)(env), cs)
}

func jstrIn(env unsafe.Pointer, s C.jstring) (string, func()) {
	e := (*C.JNIEnv)(env)
	p := C.lumen_getstr(e, s)
	return C.GoString(p), func() { C.lumen_putstr(e, s, p) }
}

//export Java_com_lumen_network_core_GoEngine_nativeStart
func Java_com_lumen_network_core_GoEngine_nativeStart(env unsafe.Pointer, cls C.jobject,
	fd C.jint, mtu C.jint, mode C.jstring, profile C.jstring, override C.jstring) C.jstring {

	modeStr, freeMode := jstrIn(env, mode)
	defer freeMode()
	profileStr, freeProfile := jstrIn(env, profile)
	defer freeProfile()
	overrideStr, freeOverride := jstrIn(env, override)
	defer freeOverride()

	err := engine.Start(int(fd), int(mtu), strings.ToLower(strings.TrimSpace(modeStr)), profileStr, strings.TrimSpace(overrideStr))
	if err != nil {
		return jstrOut(env, err.Error())
	}
	return jstrOut(env, "")
}

//export Java_com_lumen_network_core_GoEngine_nativeStop
func Java_com_lumen_network_core_GoEngine_nativeStop(env unsafe.Pointer, cls C.jobject) {
	engine.Stop()
}

//export Java_com_lumen_network_core_GoEngine_nativeState
func Java_com_lumen_network_core_GoEngine_nativeState(env unsafe.Pointer, cls C.jobject) C.jstring {
	return jstrOut(env, engine.Status())
}

//export Java_com_lumen_network_core_GoEngine_nativeLogs
func Java_com_lumen_network_core_GoEngine_nativeLogs(env unsafe.Pointer, cls C.jobject) C.jstring {
	return jstrOut(env, engine.Logs())
}

//export Java_com_lumen_network_core_GoEngine_nativeLastGood
func Java_com_lumen_network_core_GoEngine_nativeLastGood(env unsafe.Pointer, cls C.jobject) C.jstring {
	return jstrOut(env, engine.LastGood())
}

//export Java_com_lumen_network_core_GoEngine_nativeRegister
func Java_com_lumen_network_core_GoEngine_nativeRegister(env unsafe.Pointer, cls C.jobject) C.jstring {
	// 注册包含两次 HTTPS 往返，Kotlin 侧必须放在 IO 线程调用
	profile, err := engine.Register()
	if err != nil {
		return jstrOut(env, "ERR: "+err.Error())
	}
	return jstrOut(env, profile)
}

// c-shared 必须有 main 包，但不会作为可执行程序运行。
func main() {}
