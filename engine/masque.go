package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
)

// connectTemplate 是 CONNECT-IP 请求的 URI 模板，Cloudflare 只认这个值。
var connectTemplate = uritemplate.MustNew(connectURI)

// connectHost 是 CONNECT URI 的主机名，同时是 H2 门要求的 SNI。
var connectHost = mustHost(connectURI)

func mustHost(raw string) string {
	for i := 0; i < len(raw)-2; i++ {
		if raw[i] == '/' && raw[i+1] == '/' && raw[i+2] == '/' {
			rest := raw[i+3:]
			for j := 0; j < len(rest); j++ {
				if rest[j] == '/' || rest[j] == ':' {
					return rest[:j]
				}
			}
			return rest
		}
	}
	return raw
}

// masqueTunnel 表示一条已建立的 CONNECT-IP 通道。
type masqueTunnel struct {
	ip      *connectip.Conn
	closeMu sync.Once
	cleanup []func()
	peer    net.Addr
	viaH2   bool
}

func (t *masqueTunnel) close() {
	t.closeMu.Do(func() {
		if t.ip != nil {
			_ = t.ip.Close()
		}
		for _, fn := range t.cleanup {
			fn()
		}
	})
}

// dialMasque 按协议拨号。
//
// udpFd / tcpFd 是 Kotlin 侧已经 protect 过的传输层 socket（-1 表示没有）：
// Android 上 VpnService 的 TUN 会接管全部流量，隧道自己的 socket 必须先
// protect 到物理网络，否则握手包会被自己吞掉——这是最容易踩的坑。
// 传入 fd 时引擎只 dup 使用、不拥有；未传入时退化为自建 socket（桌面测试用）。
//
// TCP fd 是「未 connect 的受保护 socket」，由引擎在这里 connect 到具体入口：
// 上一版在 Kotlin 侧预先连死 198.2:443，导致 H2 永远只能走那一个入口/端口。
func dialMasque(ctx context.Context, tlsCfg *tls.Config, a attempt, sni string, udpFd, tcpFd int) (*masqueTunnel, error) {
	if a.useH2 {
		tcp, ok := a.addr().(*net.TCPAddr)
		if !ok || tcp == nil {
			return nil, errors.New("H2 需要 TCP 入口")
		}
		return dialH2(ctx, tlsCfg, tcp, sni, tcpFd)
	}
	udp, ok := a.addr().(*net.UDPAddr)
	if !ok || udp == nil {
		return nil, errors.New("H3 需要 UDP 入口")
	}
	return dialH3(ctx, tlsCfg, udp, sni, udpFd)
}

// dupFd 复制一个 fd 供引擎独占使用。Java 侧的 ParcelFileDescriptor 仍然持有原 fd，
// 引擎只碰副本，谁也不会把对方的 fd 关掉（fdsan 对「跨所有者关 fd」是直接 abort）。
func dupFd(fd int, name string) (*os.File, error) {
	d, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(d), name), nil
}

// tuneUDP 放大 UDP socket 的收发缓冲。
//
// 高延迟链路（200ms+）上默认缓冲只有几十 KB，一次突发就会把包丢在内核里；
// 丢包又会被 Cubic 当成拥塞信号而缩窗，表现就是「越跑越慢」。
func tuneUDP(pc net.PacketConn) {
	u, ok := pc.(*net.UDPConn)
	if !ok {
		return
	}
	const buf = 4 << 20
	_ = u.SetReadBuffer(buf)
	_ = u.SetWriteBuffer(buf)
}

// udpPacketConn 取得本次拨号要用的 UDP socket。外部 fd 每次都重新 dup，
// 这样一次失败不会把后续尝试要用的 socket 弄坏。
func udpPacketConn(fd int) (net.PacketConn, func(), error) {
	if fd < 0 {
		// 本地端口交给内核随机分配，避免出口端口固定带来的特征与冲突
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, nil, fmt.Errorf("udp listen: %v", err)
		}
		tuneUDP(c)
		return c, func() { _ = c.Close() }, nil
	}
	// 必须自己先 dup：直接对 Java 侧 fd 建 os.File 再 Close，
	// 会把 ParcelFileDescriptor 的 fd 关掉，bionic 的 fdsan 会直接 abort 进程。
	f, err := dupFd(fd, "lumen-udp")
	if err != nil {
		return nil, nil, fmt.Errorf("dup udp fd %d: %v", fd, err)
	}
	pc, err := net.FilePacketConn(f)
	_ = f.Close() // FilePacketConn 内部又 dup 了一份，这里只关我们的副本
	if err != nil {
		return nil, nil, fmt.Errorf("attach udp fd %d: %v", fd, err)
	}
	tuneUDP(pc)
	return pc, func() { _ = pc.Close() }, nil
}

func h3Config() *quic.Config {
	return &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: 15 * time.Second,
		// 加大 Initial 包与流/连接接收窗口：默认值在 200ms RTT 下会把
		// 单流吞吐压到 ~20Mbps，隧道里再套 TCP 就更明显。
		InitialPacketSize:               1350,
		InitialStreamReceiveWindow:      2 << 20,
		MaxStreamReceiveWindow:          8 << 20,
		InitialConnectionReceiveWindow:  8 << 20,
		MaxConnectionReceiveWindow:      16 << 20,
		HandshakeIdleTimeout:            5 * time.Second,
		MaxIdleTimeout:                  30 * time.Second,
		// BBR：见 third_party/quic-go 里的 bbr_sender.go。默认 quic-go 只有 Cubic，
		// 在国际链路的随机丢包下会反复缩窗。
		CongestionControl: "bbr",
	}
}

func dialH3(ctx context.Context, parent *tls.Config, ep *net.UDPAddr, sni string, udpFd int) (*masqueTunnel, error) {
	pc, closePC, err := udpPacketConn(udpFd)
	if err != nil {
		return nil, err
	}
	tlsCfg := parent.Clone()
	if sni != "" {
		tlsCfg.ServerName = sni
	}
	// ConnectionIDLength 必须显式设置，否则后端偶发 PROTOCOL_VIOLATION 断连
	qtr := &quic.Transport{Conn: pc, ConnectionIDLength: 20}
	qcfg := h3Config()

	conn, err := qtr.Dial(ctx, ep, tlsCfg, qcfg)
	if err != nil {
		closePC()
		return nil, fmt.Errorf("quic dial %s: %v", ep, err)
	}

	tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			// SETTINGS_H3_DATAGRAM_00，官方客户端仍在发送这个已废弃的 ID
			0x276: 1,
		},
		DisableCompression: true,
	}

	ipConn, rsp, err := connectip.Dial(ctx, tr.NewClientConn(conn), connectTemplate, "cf-connect-ip",
		http.Header{"User-Agent": []string{""}}, true)
	if err != nil {
		_ = tr.Close()
		_ = conn.CloseWithError(0, "connect-ip dial failed")
		closePC()
		return nil, fmt.Errorf("connect-ip(h3): %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ipConn.Close()
		_ = tr.Close()
		_ = conn.CloseWithError(0, "bad status")
		closePC()
		return nil, fmt.Errorf("connect-ip(h3) HTTP %s", rsp.Status)
	}

	return &masqueTunnel{
		ip:   ipConn,
		peer: ep,
		cleanup: []func(){
			func() { _ = tr.Close() },
			func() { _ = conn.CloseWithError(0, "closed") },
			closePC,
		},
	}, nil
}

func dialH2(ctx context.Context, parent *tls.Config, ep *net.TCPAddr, sni string, tcpFd int) (*masqueTunnel, error) {
	cfg := parent.Clone()
	cfg.NextProtos = []string{"h2"}
	// H2 门只接受 CONNECT 目标域名的 SNI（实测 consumer-masque.* 会被直接 reset），
	// 证书本身仍靠公钥钉扎校验，与域名无关。轮换时改用候选 SNI，失败由上层换下一个。
	if sni == "" {
		sni = connectHost
	}
	cfg.ServerName = sni

	var raw net.Conn
	var err error
	if tcpFd >= 0 {
		raw, err = connectTCPFd(tcpFd, ep, dialBudget)
		if err != nil {
			return nil, fmt.Errorf("connect tcp fd %d -> %s: %v", tcpFd, ep, err)
		}
	} else {
		d := &net.Dialer{Timeout: 8 * time.Second}
		raw, err = d.DialContext(ctx, "tcp", ep.String())
		if err != nil {
			return nil, fmt.Errorf("tcp dial %s: %v", ep, err)
		}
	}

	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("tls handshake: %v", err)
	}

	var (
		connMu   sync.Mutex
		liveConn net.Conn = tc
	)
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			connMu.Lock()
			defer connMu.Unlock()
			if liveConn == nil {
				return nil, errors.New("H2 连接已关闭")
			}
			return liveConn, nil
		},
	}

	client := &http.Client{Transport: tr}
	headers := http.Header{
		"User-Agent":       []string{""},
		"cf-connect-proto": []string{"cf-connect-ip"},
		"pq-enabled":       []string{"false"},
	}

	ipConn, rsp, err := connectip.DialH2(ctx, client, connectTemplate, headers)
	if err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("connect-ip(h2): %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ipConn.Close()
		_ = tc.Close()
		return nil, fmt.Errorf("connect-ip(h2) HTTP %s", rsp.Status)
	}

	return &masqueTunnel{
		ip:    ipConn,
		peer:  ep,
		viaH2: true,
		cleanup: []func(){
			func() {
				connMu.Lock()
				liveConn = nil
				connMu.Unlock()
				_ = tc.Close()
			},
		},
	}, nil
}

// connectTCPFd 在一个「已 protect、未 connect」的 socket 上做非阻塞 connect。
//
// 这样 H2 可以切到任意入口/端口，而 socket 仍然由 VpnService.protect() 保护：
// 保护动作必须发生在 connect 之前，交给 Kotlin 做；连接目标由引擎决定。
func connectTCPFd(fd int, ep *net.TCPAddr, budget time.Duration) (net.Conn, error) {
	d, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(d, true); err != nil {
		_ = unix.Close(d)
		return nil, err
	}

	var sa unix.Sockaddr
	if ip4 := ep.IP.To4(); ip4 != nil {
		s := &unix.SockaddrInet4{Port: ep.Port}
		copy(s.Addr[:], ip4)
		sa = s
	} else if ip6 := ep.IP.To16(); ip6 != nil {
		s := &unix.SockaddrInet6{Port: ep.Port}
		copy(s.Addr[:], ip6)
		sa = s
	} else {
		_ = unix.Close(d)
		return nil, errors.New("非法 TCP 目标地址")
	}

	err = unix.Connect(d, sa)
	if err != nil && !errors.Is(err, unix.EINPROGRESS) && !errors.Is(err, unix.EALREADY) && !errors.Is(err, unix.EINTR) {
		_ = unix.Close(d)
		return nil, err
	}

	deadline := time.Now().Add(budget)
	for {
		fds := []unix.PollFd{{Fd: int32(d), Events: unix.POLLOUT}}
		_, perr := unix.Poll(fds, 50)
		if perr != nil && !errors.Is(perr, unix.EINTR) {
			_ = unix.Close(d)
			return nil, perr
		}
		if fds[0].Revents&(unix.POLLOUT|unix.POLLERR|unix.POLLHUP) != 0 {
			soErr, gerr := unix.GetsockoptInt(d, unix.SOL_SOCKET, unix.SO_ERROR)
			if gerr != nil {
				_ = unix.Close(d)
				return nil, gerr
			}
			if soErr != 0 {
				_ = unix.Close(d)
				return nil, fmt.Errorf("tcp connect: %v", unix.Errno(soErr))
			}
			break
		}
		if time.Now().After(deadline) {
			_ = unix.Close(d)
			return nil, errors.New("tcp connect timeout")
		}
	}

	f := os.NewFile(uintptr(d), "lumen-tcp")
	c, ferr := net.FileConn(f)
	_ = f.Close() // FileConn 内部又 dup 了一份
	if ferr != nil {
		return nil, ferr
	}
	return c, nil
}

// retryableH3 只重试「后端主动按协议违约断开」这一类抖动，其他错误立即上报。
func retryableH3(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "PROTOCOL_VIOLATION") ||
		strings.Contains(msg, "failed to read response")
}
