package engine

import (
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// errTunClosed 表示引擎已经主动关闭了 TUN，上层循环应静默退出而不是当成故障。
var errTunClosed = errors.New("tun closed")

// tunDevice 持有一份 dup 出来的 TUN fd。
//
// 关键点：Android VpnService 建立的 TUN 归系统所有，隧道层（QUIC / TLS 重连）
// 需要反复关闭重建。若直接持有原 fd，一次 Close 就会把整块 TUN 拆掉，
// 系统随即 unbindService 并撤掉前台通知，VpnService 被销毁。
// 因此这里全部在 dup 出来的副本上工作，隧道怎么死都不影响 TUN 本体。
type tunDevice struct {
	f      *os.File
	fd     int
	mtu    int
	closer chan struct{}
	once   sync.Once
}

func openTunDevice(fd int, mtu int) (*tunDevice, error) {
	dupFd, err := unix.Dup(fd)
	if err != nil {
		return nil, errors.New("dup tun fd: " + err.Error())
	}
	if err := unix.SetNonblock(dupFd, true); err != nil {
		_ = unix.Close(dupFd)
		return nil, errors.New("set tun nonblock: " + err.Error())
	}
	return &tunDevice{
		f:      os.NewFile(uintptr(dupFd), "lumen-tun"),
		fd:     dupFd,
		mtu:    mtu,
		closer: make(chan struct{}),
	}, nil
}

// readPacket 读一个 IP 包。fd 是非阻塞的，用 poll 做 200ms 粒度的等待，
// 这样 stop() 之后最多 200ms 就能退出，不会有一根线程永久卡在 read 上。
func (t *tunDevice) readPacket(dst []byte) (int, error) {
	for {
		if t.isClosed() {
			return 0, errTunClosed
		}
		n, err := t.f.Read(dst)
		if err == nil {
			return n, nil
		}
		if !retryable(err) {
			return 0, err
		}
		if perr := t.poll(unix.POLLIN, 200); perr != nil {
			return 0, perr
		}
	}
}

// writePacket 写一个 IP 包。TUN 不接受部分写入，EAGAIN 时短暂等待后重试。
func (t *tunDevice) writePacket(pkt []byte) error {
	for {
		if t.isClosed() {
			return errTunClosed
		}
		if _, err := t.f.Write(pkt); err == nil {
			return nil
		} else if !retryable(err) {
			return err
		}
		if perr := t.poll(unix.POLLOUT, 100); perr != nil {
			return perr
		}
	}
}

func (t *tunDevice) poll(events int16, timeoutMs int) error {
	fds := []unix.PollFd{{Fd: int32(t.fd), Events: events}}
	for {
		_, err := unix.Poll(fds, timeoutMs)
		switch {
		case err == nil:
			if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return errTunClosed
			}
			return nil
		case errors.Is(err, syscall.EINTR):
			continue
		default:
			return err
		}
	}
}

func (t *tunDevice) isClosed() bool {
	select {
	case <-t.closer:
		return true
	default:
		return false
	}
}

func (t *tunDevice) close() {
	t.once.Do(func() {
		close(t.closer)
		// 必须用 os.File.Close 而不是 unix.Close：os.File 还持有这个 fd，
		// 绕过它会让 finalizer 之后重复关闭同一个（可能已被复用的）fd。
		_ = t.f.Close()
	})
}

func retryable(err error) bool {
	return errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.EINTR)
}
