package engine

// WireGuard 通道：直接在本引擎里用 wireguard-go 跑。
//
// 为什么不再单独链接 libwg-go（wireguard-android 的 .so）：
// 一个进程里塞两套 Go 运行时是官方明确不支持的用法，两边的 SIGSEGV 处理器会互相覆盖，
// 后载入的那一套跑起来就必然 signal 11（真机已复现：wgTurnOn 里 30ms 内崩）。
// 现在整个 App 只有 liblumenengine 一套运行时，三种通道共用一个进程。

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	wgDialBudget = 7 * time.Second // 从 Up 到「首包握手完成」的预算；超时交给 Kotlin 换一次新 socket
	wgStatEvery  = 1 * time.Second // 统计节拍
	wgHandshake  = 25              // persistent keepalive，秒
)

type wgProfile struct {
	PrivateKey    string `json:"privateKey"`
	PeerPublicKey string `json:"peerPublicKey"`
	Endpoint      string `json:"endpoint"`
}

func parseWgProfile(raw string) (*wgProfile, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("WireGuard 档案为空（还没有注册 WARP 账号）")
	}
	var p wgProfile
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return nil, errors.New("WireGuard 档案解析失败: " + err.Error())
	}
	if _, err := keyToHex(p.PrivateKey); err != nil {
		return nil, errors.New("私钥无效: " + err.Error())
	}
	if _, err := keyToHex(p.PeerPublicKey); err != nil {
		return nil, errors.New("对端公钥无效: " + err.Error())
	}
	return &p, nil
}

// keyToHex 把 WireGuard 的 base64 密钥转成 uapi 需要的 64 位十六进制。
func keyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("长度 %d，期望 32 字节", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

// resolveEndpoint 把 "host:port" 归一成可用的 ip:port。
// 注册返回的端点常是域名（engage.cloudflareclient.com:2408），
// wireguard-go 的 uapi 只吃 IP，所以这里先解析一次。
func resolveEndpoint(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("端点为空")
	}
	if !strings.Contains(raw, ":") {
		raw += ":2408"
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String() + ":" + port, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("解析端点 %s 失败", host)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String() + ":" + port, nil
		}
	}
	return ips[0].String() + ":" + port, nil
}

type wgSession struct {
	dev      *device.Device
	bind     conn.Bind
	endpoint string
	up       atomic.Int64
	down     atomic.Int64

	startOnce sync.Once
	startErr  error
	stopOnce  sync.Once
	quit      chan struct{}
	stopped   chan struct{}
}

// protectBind 把底层 Bind 的 UDP socket 提前建出来，好让 Kotlin 在握手之前
// 就能调 VpnService.protect()。wireguard-go 原本是 Up() 里才 Open 端口、
// 紧接着发出第一个握手包，Android 上这中间没有插 protect 的机会，
// 未受保护的握手包会被自己的 TUN 吞回去（tx 暴涨、rx 几乎不动）。
type protectBind struct {
	inner conn.Bind

	mu      sync.Mutex
	pre     bool // socket 已由 preOpen 建好
	adopted bool // 已交给 wireguard-go
	fns     []conn.ReceiveFunc
	port    uint16
}

func (b *protectBind) preOpen() error {
	fns, port, err := b.inner.Open(0)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.pre, b.adopted = true, false
	b.fns, b.port = fns, port
	b.mu.Unlock()
	return nil
}

func (b *protectBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if b.pre && !b.adopted {
		b.adopted = true
		fns, port := b.fns, b.port
		b.mu.Unlock()
		return fns, port, nil
	}
	b.mu.Unlock()
	return b.inner.Open(uport)
}

// Close：device.Up() 会先对 bind 调一次 Close 再 Open。预开的 socket 这时不能真关，
// 否则 ipv4/ipv6 句柄被清零，紧接着的 Send 会报 EAFNOSUPPORT。
func (b *protectBind) Close() error {
	b.mu.Lock()
	if b.pre && !b.adopted {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	return b.inner.Close()
}
func (b *protectBind) SetMark(mark uint32) error { return b.inner.SetMark(mark) }
func (b *protectBind) BatchSize() int            { return b.inner.BatchSize() }

func (b *protectBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	return b.inner.Send(bufs, ep)
}

func (b *protectBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *protectBind) PeekLookAtSocketFd4() (int, error) {
	if p, ok := b.inner.(conn.PeekLookAtSocketFd); ok {
		return p.PeekLookAtSocketFd4()
	}
	return 0, errors.New("不支持 PeekLookAtSocketFd4")
}

func (b *protectBind) PeekLookAtSocketFd6() (int, error) {
	if p, ok := b.inner.(conn.PeekLookAtSocketFd); ok {
		return p.PeekLookAtSocketFd6()
	}
	return 0, errors.New("不支持 PeekLookAtSocketFd6")
}

var (
	wgMu   sync.Mutex
	wgCur  *wgSession
	wgLogs = &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, args ...any) {
			logln("wg: "+format, args...)
		},
	}
)

// startWireGuard 建立并守护一条 WireGuard 通道。
// fd 是 Android VpnService 建好的 TUN，override 是本次要用的端点（空则用档案里的）。
func startWireGuard(fd, mtu int, profileJSON, override string) error {
	prof, err := parseWgProfile(profileJSON)
	if err != nil {
		return err
	}
	endpoint := override
	if endpoint == "" {
		endpoint = prof.Endpoint
	}
	addr, err := resolveEndpoint(endpoint)
	if err != nil {
		return err
	}
	if mtu <= 0 {
		mtu = defaultMTU
	}

	// dup 一份 fd 再交给 wireguard-go：隧道的生死不能连带关掉系统持有的那块 TUN。
	dupFd, err := unix.Dup(fd)
	if err != nil {
		return errors.New("dup tun fd: " + err.Error())
	}
	tunDev, tunName, err := tun.CreateUnmonitoredTUNFromFD(dupFd)
	if err != nil {
		_ = unix.Close(dupFd)
		return errors.New("接管 TUN 失败: " + err.Error())
	}

	// 保留 bind 句柄：Android 必须对 wireguard 自己的 UDP socket 调 VpnService.protect()，
	// 否则它的握手包会被自己的 TUN 吞回去，形成无限回环（表现为 tx 瞬间涨到几十 MB）。
	bindInst := &protectBind{inner: conn.NewDefaultBind()}
	dev := device.NewDevice(tunDev, bindInst, wgLogs)

	privHex, _ := keyToHex(prof.PrivateKey)
	pubHex, _ := keyToHex(prof.PeerPublicKey)
	cfg := strings.Join([]string{
		"private_key=" + privHex,
		"listen_port=0",
		"public_key=" + pubHex,
		"endpoint=" + addr,
		"allowed_ip=0.0.0.0/0",
		"allowed_ip=::/0",
		"persistent_keepalive_interval=" + strconv.Itoa(wgHandshake),
		"",
	}, "\n")
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return errors.New("应用 WireGuard 配置失败: " + err.Error())
	}
	// 先把 UDP socket 建出来（还没 Up、也不会发包），让 Kotlin 有机会 protect。
	if err := bindInst.preOpen(); err != nil {
		dev.Close()
		return errors.New("绑定 WireGuard socket 失败: " + err.Error())
	}

	s := &wgSession{dev: dev, bind: bindInst, endpoint: addr, quit: make(chan struct{}), stopped: make(chan struct{})}
	wgMu.Lock()
	prev := wgCur
	wgCur = s
	wgMu.Unlock()
	if prev != nil {
		prev.stop()
	}

	setPhase(phaseConnecting, "wg "+addr)
	logln("engine start: mode=wg endpoint=%s tun=%s mtu=%d", addr, tunName, mtu)
	// Kotlin 会在 protect 之后调 wgStartIO()；万一没人调，3 秒后自己起来。
	go func() {
		select {
		case <-time.After(3 * time.Second):
			_ = s.startIO()
		case <-s.quit:
		}
	}()
	return nil
}

// startIO 真正把设备拉起来：Up 之后 wireguard-go 才会发握手。
func (s *wgSession) startIO() error {
	s.startOnce.Do(func() {
		if err := s.dev.Up(); err != nil {
			s.startErr = err
			setPhase(phaseError, "无法启动 WireGuard: "+err.Error())
			logln("session failed: wg up: %v", err)
			return
		}
		go s.run()
	})
	return s.startErr
}

func (s *wgSession) run() {
	defer close(s.stopped)

	// 握手完成才算连上：wireguard-go 不会主动告诉我们，只能读 uapi 的 last_handshake_time。
	deadline := time.Now().Add(wgDialBudget)
	connected := false
	for time.Now().Before(deadline) {
		if hs, ok := s.handshakeUnix(); ok && hs > 0 {
			connected = true
			break
		}
		if sleep(context.Background(), 250*time.Millisecond) != nil {
			return
		}
	}
	if !connected {
		s.dev.Close()
		setPhase(phaseError, "wg 握手超时 "+s.endpoint)
		logln("session failed: wg handshake timeout %s", s.endpoint)
		return
	}

	setPhase(phaseConnected, "wg "+s.endpoint)
	logln("connected wg %s", s.endpoint)

	ticker := time.NewTicker(wgStatEvery)
	defer ticker.Stop()
	for {
		select {
		case <-s.quit:
			return
		case <-ticker.C:
			s.refreshStats()
		}
	}
}

func (s *wgSession) refreshStats() {
	raw, err := s.dev.IpcGet()
	if err != nil {
		return
	}
	var tx, rx int64
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "tx_bytes="); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			if n > tx {
				tx = n
			}
		}
		if v, ok := strings.CutPrefix(line, "rx_bytes="); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			if n > rx {
				rx = n
			}
		}
	}
	s.up.Store(tx)
	s.down.Store(rx)
}

func (s *wgSession) handshakeUnix() (int64, bool) {
	raw, err := s.dev.IpcGet()
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err == nil && n > 0 {
				return n, true
			}
		}
	}
	return 0, false
}

func (s *wgSession) stop() {
	s.stopOnce.Do(func() {
		close(s.quit)
		s.dev.Close()
	})
}

// stopWireGuard 关闭当前的 WireGuard 会话（幂等）。
func stopWireGuard() {
	wgMu.Lock()
	s := wgCur
	wgCur = nil
	wgMu.Unlock()
	if s != nil {
		s.stop()
	}
}

// wgSocketFds 返回 wireguard 自己那两个 UDP socket 的 fd（IPv4/IPv6），
// 供 Kotlin 侧调用 VpnService.protect()。拿不到时返回 0。
func wgSocketFds() (int, int) {
	wgMu.Lock()
	s := wgCur
	wgMu.Unlock()
	if s == nil || s.bind == nil {
		return 0, 0
	}
	peek, ok := s.bind.(conn.PeekLookAtSocketFd)
	if !ok {
		return 0, 0
	}
	fd4, err4 := peek.PeekLookAtSocketFd4()
	fd6, err6 := peek.PeekLookAtSocketFd6()
	if err4 != nil {
		fd4 = 0
	}
	if err6 != nil {
		fd6 = 0
	}
	return fd4, fd6
}

// WgFds 导出给 JNI 使用。
func WgFds() (int, int) { return wgSocketFds() }

// WgStartIO 导出给 JNI 使用：Kotlin 在 VpnService.protect() 之后调用它开始握手。
func WgStartIO() error {
	wgMu.Lock()
	s := wgCur
	wgMu.Unlock()
	if s == nil {
		return errors.New("没有 WireGuard 会话")
	}
	return s.startIO()
}

// wgStats 返回当前 WireGuard 会话的累计收发字节。
func wgStats() (int64, int64, bool) {
	wgMu.Lock()
	s := wgCur
	wgMu.Unlock()
	if s == nil {
		return 0, 0, false
	}
	s.refreshStats()
	return s.up.Load(), s.down.Load(), true
}
