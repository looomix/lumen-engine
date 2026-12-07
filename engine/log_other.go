//go:build !android

package engine

import "log"

// platformLog 在桌面/CI 环境走标准日志，方便 live_test 直接观察。
func platformLog(line string) {
	log.Print(line)
}
