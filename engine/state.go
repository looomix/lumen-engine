package engine

import (
	"encoding/json"
	"fmt"
	"strings"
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

// logRingCap 是引擎日志环形缓冲上限：Kotlin 每 300ms 拉一次，120 行足够覆盖一次拨号。
const logRingCap = 120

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

// statusJSON 输出{"phase":"connected","code":2,"info":"h3 162.159.198.1:443"}。
// 早期版本是 "phase|info" 字符串，Kotlin 侧靠比字符串判断状态；
// 换成 JSON 之后多给一个整数 code，调用方不必再猜中文/英文措辞。
func statusJSON() string {
	stateMu.Lock()
	p, info := curPhase, curInfo
	stateMu.Unlock()

	out, _ := json.Marshal(struct {
		Phase string `json:"phase"`
		Code  int    `json:"code"`
		Info  string `json:"info"`
	}{Phase: p.text(), Code: int(p), Info: info})
	return string(out)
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
// 用 Builder 拼一次，而不是逐行 += 产生一串临时字符串。
func drainLogs() string {
	stateMu.Lock()
	if len(logRing) == 0 {
		stateMu.Unlock()
		return ""
	}
	var b strings.Builder
	b.Grow(len(logRing) * 48)
	for _, l := range logRing {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	logRing = nil
	stateMu.Unlock()
	return b.String()
}

// Status 输出 JSON：phase 取值 idle / connecting / connected / error，code 是同一枚举的整数。
func Status() string { return statusJSON() }

// Logs 取走并清空自上次调用以来的日志。
func Logs() string { return drainLogs() }
