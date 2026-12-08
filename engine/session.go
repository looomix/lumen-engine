package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
)

const (
	defaultMTU = 1280
	h3Port     = 443
	h2Port     = 443
	dialBudget = 10 * time.Second
	backoff    = 1500 * time.Millisecond
	triesPerEP = 2
	maxSoftErrors = 20 // 连续「软错误」上限：超过就认定隧道已坏，交给上层重连
	headroom   = 1 // CONNECT-IP context ID 0 编成一个字节的 varint，出方向要留这个空位
)

// 入口地址：Cloudflare 的 MASQUE 门只有这几个固定入口，端口固定 443
// （H3 = UDP/443，H2 = TCP/443），这是服务端策略，客户端无法改变。
// 客户端能自由选择的是本地出口端口（交给内核随机分配）以及入口顺序（记住上次成功的）。
// 以下地址已在真实网络下逐个拨测过（H3 两个都通，H2 只有 198.2 通；
// 192.1 / 193.1 / 193.10 / 195.1 的 443 不是 MASQUE 门，握手直接失败）。
var (
	h3Ingress = []string{"162.159.198.1", "162.159.198.2"}
	h2Ingress = []string{"162.159.198.2"}
)

// attempt 是一次拨号尝试：协议 + 入口。
type attempt struct {
	useH2 bool
	addr  net.Addr
}

func (a attempt) label() string {
	if a.useH2 {
		return "h2 " + a.addr.String()
	}
	return "h3 " + a.addr.String()
}

func (a attempt) host() string {
	switch v := a.addr.(type) {
	case *net.UDPAddr:
		return v.IP.String()
	case *net.TCPAddr:
		return v.IP.String()
	}
	return ""
}

// buildPlan 生成拨号顺序：上次成功的入口优先，其次是调用方指定/内置入口；
// mode 为 auto 时先把 H3 全部试完，再回退 H2（同一条 TUN 内完成，不触碰 VpnService）。
func buildPlan(mode, override, lastGood string) []attempt {
	var out []attempt
	seen := map[string]bool{}

	add := func(useH2 bool, ip string) {
		if ip == "" || net.ParseIP(ip) == nil {
			return
		}
		port := h3Port
		if useH2 {
			port = h2Port
		}
		key := strconv.FormatBool(useH2) + "|" + ip
		if seen[key] {
			return
		}
		seen[key] = true
		if useH2 {
			out = append(out, attempt{useH2: true, addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: port}})
		} else {
			out = append(out, attempt{useH2: false, addr: &net.UDPAddr{IP: net.ParseIP(ip), Port: port}})
		}
	}

	withH2 := mode == "h2" || mode == "auto"
	withH3 := mode == "h3" || mode == "auto"

	// 上次成功的入口如果与当前协议匹配，优先放最前面
	if lastGood != "" {
		if withH3 {
			add(false, lastGood)
		}
		if withH2 {
			add(true, lastGood)
		}
	}
	if override != "" {
		if withH3 {
			add(false, override)
		}
		if withH2 {
			add(true, override)
		}
	}
	if withH3 {
		for _, ip := range h3Ingress {
			add(false, ip)
		}
	}
	if withH2 {
		for _, ip := range h2Ingress {
			add(true, ip)
		}
	}
	return out
}

// session 持有一次连接的全部状态。同一时刻只允许一个实例。
type session struct {
	cancel context.CancelFunc
	done   chan struct{}
	tun    *tunDevice
	prof   *Profile
	tls    *tls.Config
	mode   string
	plan   []attempt
	udpFd  int
	tcpFd  int
	up     atomic.Int64
	down   atomic.Int64
}

var (
	engMu   sync.Mutex
	current *session

	lastGood atomic.Value // string
)

func Start(fd, mtu int, mode, profileJSON, override string, udpFd, tcpFd int) error {
	prof, err := parseProfile(profileJSON)
	if err != nil {
		return err
	}
	if mtu <= 0 {
		mtu = defaultMTU
	}

	tun, err := openTunDevice(fd, mtu)
	if err != nil {
		return err
	}
	tlsCfg, err := prof.newTLSConfig()
	if err != nil {
		tun.close()
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &session{
		cancel: cancel,
		done:   make(chan struct{}),
		tun:    tun,
		prof:   prof,
		tls:    tlsCfg,
		mode:   mode,
		plan:   buildPlan(mode, override, lastGoodOf()),
		udpFd:  udpFd,
		tcpFd:  tcpFd,
	}

	engMu.Lock()
	prev := current
	current = e
	engMu.Unlock()
	if prev != nil {
		prev.stop()
	}

	setPhase(phaseConnecting, "启动 "+mode)
	logln("engine start: mode=%s mtu=%d plan=%d", mode, mtu, len(e.plan))
	go e.run(ctx)
	return nil
}

func Stop() {
	engMu.Lock()
	e := current
	current = nil
	engMu.Unlock()
	if e != nil {
		e.stop()
	}
}

func lastGoodOf() string {
	if v, ok := lastGood.Load().(string); ok {
		return v
	}
	return ""
}

func (e *session) stop() {
	e.cancel()
	<-e.done
	e.tun.close()
	setPhase(phaseIdle, "")
}

func (e *session) run(ctx context.Context) {
	defer close(e.done)

	var lastErr error
	for _, a := range e.plan {
		if ctx.Err() != nil {
			return
		}
		// H2 的 TCP transport 一旦建过隧道就作废（重试复用只会拿到对端的残包），
		// 所以 H2 每次只给一次机会，重建 socket 交给上层。
		tries := triesPerEP
		if a.useH2 {
			tries = 1
		}
		for try := 0; try < tries; try++ {
			if ctx.Err() != nil {
				return
			}
			setPhase(phaseConnecting, a.label())
			logln("dial %s", a.label())

			// 拨号用的 context 必须活到隧道结束：CONNECT-IP 的请求 ctx 一旦被取消，
			// 已建立的流会被对端 RESET，表现为「刚连上就 context canceled」。
			// 因此这里用「超时只用来掐拨号」的做法：定时器到点取消，拨成功后把取消权交给隧道。
			dctx, dcancel := context.WithCancel(ctx)
			timer := time.AfterFunc(dialBudget, dcancel)
			tun, err := dialMasque(dctx, e.tls, a.useH2, a.addr, e.udpFd, e.tcpFd)
			timer.Stop()
			if err != nil {
				dcancel()
				lastErr = err
				logln("dial failed %s: %v", a.label(), err)
				break // 该入口不通，换下一个
			}
			// 隧道关闭时再取消这个 ctx：CONNECT-IP 的流依赖它活着。
			tun.cleanup = append(tun.cleanup, dcancel)

			setPhase(phaseConnected, a.label())
			lastGood.Store(a.host())
			logln("connected %s", a.label())

			err = e.pump(ctx, tun)
			tun.close()
			if ctx.Err() != nil {
				return
			}
			lastErr = err
			logln("tunnel lost %s: %v", a.label(), err)
			setPhase(phaseConnecting, a.label())
			if sleep(ctx, backoff) != nil {
				return
			}
		}
	}

	if ctx.Err() != nil {
		return
	}
	msg := "所有入口均不可用"
	if lastErr != nil {
		msg = lastErr.Error()
	}
	setPhase(phaseError, msg)
	logln("session failed: %s", msg)
}

// pump 双向搬运数据包，任意一侧出错即结束本次隧道（由上层决定重连还是换入口）。
func (e *session) pump(ctx context.Context, m *masqueTunnel) error {
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	// 取消时主动关隧道：读方向是阻塞在隧道上的，不关它 pump 永远等不到 errCh，
	// stop() 就会卡在 <-done 上（这是最容易被忽略的死锁点）。
	go func() {
		<-pctx.Done()
		m.close()
	}()

	// TUN -> 隧道
	go func() {
		defer wg.Done()
		buf := make([]byte, e.tun.mtu+headroom)
		writeFails := 0
		for {
			if pctx.Err() != nil {
				return
			}
			n, err := e.tun.readPacket(buf[headroom:])
			if err != nil {
				errCh <- err
				return
			}
			e.up.Add(int64(n))
			icmp, err := m.ip.WritePacketBuffer(buf, headroom, n)
			if err != nil {
				if fatalTunnelErr(err) {
					errCh <- fmt.Errorf("隧道已关闭: %v", err)
					return
				}
				if writeFails++; writeFails > maxSoftErrors {
					errCh <- fmt.Errorf("连续发送失败: %v", err)
					return
				}
				logln("发送失败（继续）: %v", err)
				continue
			}
			writeFails = 0
			if len(icmp) > 0 {
				if err := e.tun.writePacket(icmp); err != nil {
					errCh <- fmt.Errorf("回写 ICMP 失败: %v", err)
					return
				}
			}
		}
	}()

	// 隧道 -> TUN
	go func() {
		defer wg.Done()
		readFails := 0
		for {
			pkt, err := m.ip.ReadPacketZeroCopy(true)
			if err != nil {
				if fatalTunnelErr(err) || pctx.Err() != nil {
					errCh <- fmt.Errorf("读取失败: %v", err)
					return
				}
				if readFails++; readFails > maxSoftErrors {
					errCh <- fmt.Errorf("连续读取失败: %v", err)
					return
				}
				logln("读取异常（继续）: %v", err)
				continue
			}
			readFails = 0
			e.down.Add(int64(len(pkt)))
				if err := e.tun.writePacket(pkt); err != nil {
				errCh <- fmt.Errorf("写入 TUN 失败: %v", err)
				return
			}
		}
	}()

	first := <-errCh
	cancel()

	// 另一根线程可能还停在 TUN 的 200ms poll 上，最多等 2s 就继续，
	// 不为了回收线程把重连拖死。
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	return first
}

// fatalTunnelErr 判断错误是否意味着这条隧道已经彻底不可用。
// 这类错误必须立刻退出 pump：connect-ip 关闭后 Read/Write 会一直返回
// 「closed pipe / context canceled」，如果还按「继续」处理，两个 goroutine 会空转，
// 既把日志刷爆也把 CPU 吃满，而引擎永远不回上层「隧道已断」。
func fatalTunnelErr(err error) bool {
	if err == nil {
		return false
	}
	var ce *connectip.CloseError
	if errors.As(err, &ce) {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, os.ErrClosed) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "closed pipe") ||
		strings.Contains(msg, "context canceled") ||
		strings.Contains(msg, "隧道已关闭")
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// LastGood 返回上次成功连通的入口 IP，供 Kotlin 侧持久化后下次优先尝试。
func LastGood() string { return lastGoodOf() }

// Stats 返回本次会话累计的上行/下行字节数，供界面显示。
func Stats() (int64, int64) {
	engMu.Lock()
	e := current
	engMu.Unlock()
	if e == nil {
		return 0, 0
	}
	return e.up.Load(), e.down.Load()
}
