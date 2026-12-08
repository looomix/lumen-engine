//go:build linux

package engine

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// phase 从 JSON 状态里取出 phase，避免测试依赖状态字符串的具体编码。
func testPhase() string {
	var s struct {
		Phase string `json:"phase"`
	}
	_ = json.Unmarshal([]byte(Status()), &s)
	return s.Phase
}

/*
TestLiveLifecycle 验证「启动 → 连上 → 停止」不会卡住。
TUN 用一个 unix socketpair 冒充：读会阻塞、写会被丢弃，
正好模拟「隧道已连上但没流量」的场景，也是 stop 最容易死锁的场景。
*/
func TestLiveLifecycle(t *testing.T) {
	if os.Getenv("LUMEN_LIVE") != "1" {
		t.Skip("设置 LUMEN_LIVE=1 才会跑真实网络测试")
	}
	prof := liveProfile(t)
	raw := prof.marshal()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[1])

	if err := Start(fds[0], 1280, "h3", raw, "", -1, -1, ""); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && testPhase() != "connected" {
		time.Sleep(200 * time.Millisecond)
	}
	if testPhase() != "connected" {
		Stop()
		t.Fatalf("20 秒内没连上，最后状态: %s", Status())
	}
	t.Logf("已连上: %s", Status())

	// 空转 2 秒，确保 pump 两根线程都在正常阻塞等待
	time.Sleep(2 * time.Second)
	if testPhase() != "connected" {
		t.Errorf("空转后状态异常: %s", Status())
	}

	done := make(chan struct{})
	go func() { Stop(); close(done) }()
	select {
	case <-done:
		t.Logf("Stop 在 3 秒内返回，状态=%s", Status())
	case <-time.After(3 * time.Second):
		t.Fatalf("Stop 卡住超过 3 秒（pump 死锁）")
	}
}
