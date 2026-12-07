package engine

import (
	"fmt"
	"sync"
	"time"
)

// phase 是引擎对外暴露的连接阶段。Kotlin 侧靠 nativeState() 轮询它，
// 不依赖任何 JNI 回调，避免线程/引用管理的坑。
type phase int

const (
	phaseIdle phase = iota
	phaseConnecting
	phaseConnected
	phaseError
)

func (p phase) text() string {
	switch p {
	case phaseConnecting:
		return "connecting"
	case phaseConnected:
		return "connected"
	case phaseError:
		return "error"
	default:
		return "idle"
	}
}

const (
	logRingCap = 120
	// statePoll 无关；这里是日志环形缓冲上限
)

var (
	stateMu  sync.Mutex
	curPhase = phaseIdle
	curInfo  = ""
	logRing  []string
)

// setPhase 记录阶段与附带信息（对端地址、错误原因）。
func setPhase(p phase, info string) {
	stateMu.Lock()
	curPhase, curInfo = p, info
	stateMu.Unlock()
}

// statusText 输出 "phase|info"，供 Kotlin 解析。
func statusText() string {
	stateMu.Lock()
	p, info := curPhase, curInfo
	stateMu.Unlock()
	if info == "" {
		return p.text()
	}
	return p.text() + "|" + info
}

// logln 同时写入环形缓冲（供 Kotlin 拉取展示）与 logcat（tag LumenGo）。
func logln(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)

	stateMu.Lock()
	logRing = append(logRing, line)
	if len(logRing) > logRingCap {
		logRing = logRing[len(logRing)-logRingCap:]
	}
	stateMu.Unlock()

	platformLog(line)
}

// drainLogs 取走并清空缓冲，避免 Kotlin 反复拿到旧日志。
func drainLogs() string {
	stateMu.Lock()
	out := ""
	for _, l := range logRing {
		out += l + "\n"
	}
	logRing = nil
	stateMu.Unlock()
	return out
}

// Status 输出 "phase|info"（phase 取值 idle / connecting / connected / error）。
func Status() string { return statusText() }

// Logs 取走并清空自上次调用以来的日志。
func Logs() string { return drainLogs() }
