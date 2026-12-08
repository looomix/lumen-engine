//go:build android

package main

/*
#include <stdlib.h>
#include <jni.h>

// 垫片直接内联在这里，避免根目录放 .c 文件：GOOS=linux CGO_ENABLED=0
// 的 CI 会报 "C source files not allowed when not using cgo"。
// Go 侧只做字符串编解码，不回调 Java，所以不需要缓存 jclass。
static jstring lumen_jstr(JNIEnv *env, const char *s) {
	if (s == NULL) s = "";
	return (*env)->NewStringUTF(env, s);
}
static const char *lumen_getstr(JNIEnv *env, jstring s) {
	if (s == NULL) return "";
	return (*env)->GetStringUTFChars(env, s, NULL);
}
static void lumen_putstr(JNIEnv *env, jstring s, const char *p) {
	if (s != NULL && p != NULL) (*env)->ReleaseStringUTFChars(env, s, p);
}
*/
import "C"

import (
	"fmt"
	"strings"
	"unsafe"

	"lumen/engine"
)

/*
JNI 接口面很小，全部是同步调用，不做任何 Java 回调：

  nativeStart(tunFd, mtu, mode, profileJson, udpFd, tcpFd, override, rank) -> "" 表示已启动，否则是错误原因
  nativeStop()      -> 关闭当前隧道
  nativeState()     -> {"phase":"connected","code":2,"info":"..."}
  nativeLogs()      -> 自上次拉取以来的日志
  nativeStats()     -> "up|down" 字节数
  nativeProbe(profileJson, udpFd, tcpFd, budgetMs, mode) -> 测速 JSON（rank / mtu / results）
  nativeRotate()    -> "" 表示已打断当前隧道，否则是错误原因
  nativeRegister()  -> 新档案 JSON，失败返回 "ERR: ..."
  nativeKeyPair()   -> base64 私钥/公钥对，失败返回 "ERR: ..."
  nativeWgFds()     -> "fd4|fd6"，供 VpnService.protect()
  nativeLastGood()  -> 上次成功的入口 IP:端口

udpFd / tcpFd 必须是应用侧已经 protect 过的 socket（-1 表示没有）：
Android 的 VpnService 会接管全部流量，隧道自己的 socket 必须先 protect，
否则握手包会被自己的 TUN 吞掉。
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
	fd C.jint, mtu C.jint, mode C.jstring, profile C.jstring,
	udpFd C.jint, tcpFd C.jint, override C.jstring, rank C.jstring) C.jstring {

	modeStr, freeMode := jstrIn(env, mode)
	defer freeMode()
	profileStr, freeProfile := jstrIn(env, profile)
	defer freeProfile()
	overrideStr, freeOverride := jstrIn(env, override)
	defer freeOverride()
	rankStr, freeRank := jstrIn(env, rank)
	defer freeRank()

	err := engine.Start(int(fd), int(mtu), strings.ToLower(strings.TrimSpace(modeStr)),
		profileStr, strings.TrimSpace(overrideStr), int(udpFd), int(tcpFd), rankStr)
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

//export Java_com_lumen_network_core_GoEngine_nativeStats
func Java_com_lumen_network_core_GoEngine_nativeStats(env unsafe.Pointer, cls C.jobject) C.jstring {
	up, down := engine.Stats()
	return jstrOut(env, fmt.Sprintf("%d|%d", up, down))
}

//export Java_com_lumen_network_core_GoEngine_nativeLastGood
func Java_com_lumen_network_core_GoEngine_nativeLastGood(env unsafe.Pointer, cls C.jobject) C.jstring {
	return jstrOut(env, engine.LastGood())
}

//export Java_com_lumen_network_core_GoEngine_nativeProbe
func Java_com_lumen_network_core_GoEngine_nativeProbe(env unsafe.Pointer, cls C.jobject,
	profile C.jstring, udpFd C.jint, tcpFd C.jint, budgetMs C.jint, mode C.jstring) C.jstring {
	profileStr, freeProfile := jstrIn(env, profile)
	defer freeProfile()
	modeStr, freeMode := jstrIn(env, mode)
	defer freeMode()
	raw, err := engine.Probe(profileStr, int(udpFd), int(tcpFd), int(budgetMs), modeStr)
	if err != nil {
		return jstrOut(env, "ERR: "+err.Error())
	}
	return jstrOut(env, raw)
}

//export Java_com_lumen_network_core_GoEngine_nativeRotate
func Java_com_lumen_network_core_GoEngine_nativeRotate(env unsafe.Pointer, cls C.jobject) C.jstring {
	if engine.Rotate() {
		return jstrOut(env, "")
	}
	return jstrOut(env, "没有正在运行的隧道")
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

//export Java_com_lumen_network_core_GoEngine_nativeKeyPair
func Java_com_lumen_network_core_GoEngine_nativeKeyPair(env unsafe.Pointer, cls C.jobject) C.jstring {
	pair, err := engine.KeyPairBase64()
	if err != nil {
		return jstrOut(env, "ERR: "+err.Error())
	}
	return jstrOut(env, pair)
}

//export Java_com_lumen_network_core_GoEngine_nativeWgFds
func Java_com_lumen_network_core_GoEngine_nativeWgFds(env unsafe.Pointer, cls C.jobject) C.jstring {
	fd4, fd6 := engine.WgFds()
	return jstrOut(env, fmt.Sprintf("%d|%d", fd4, fd6))
}

//export Java_com_lumen_network_core_GoEngine_nativeWgStartIO
func Java_com_lumen_network_core_GoEngine_nativeWgStartIO(env unsafe.Pointer, cls C.jobject) C.jstring {
	if err := engine.WgStartIO(); err != nil {
		return jstrOut(env, "ERR: "+err.Error())
	}
	return jstrOut(env, "")
}

// main 由 main.go 提供：jni.go 只在 android 目标下参与编译，
// 这样 ubuntu CI 上的 `go vet ./...` 不会因为没有 jni.h 而失败。
