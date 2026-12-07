package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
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
}

var (
	engMu   sync.Mutex
	current *session

	lastGood atomic.Value // string
)

func Start(fd, mtu int, mode, profileJSON, override string) error {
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
}

func (e *session) run(ctx context.Context) {
	defer close(e.done)
	defer setPhase(phaseIdle, "")

	var lastErr error
	for _, a := range e.plan {
		if ctx.Err() != nil {
			return
		}
		for try := 0; try < triesPerEP; try++ {
			if ctx.Err() != nil {
				return
			}
			setPhase(phaseConnecting, a.label())
			logln("dial %s", a.label())

			dctx, cancel := context.WithTimeout(ctx, dialBudget)
			tun, err := dialMasque(dctx, e.tls, a.useH2, a.addr)
			cancel()
			if err != nil {
				lastErr = err
				logln("dial failed %s: %v", a.label(), err)
				break // 该入口不通，换下一个
			}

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
		for {
			if pctx.Err() != nil {
				return
			}
			n, err := e.tun.readPacket(buf[headroom:])
			if err != nil {
				errCh <- err
				return
			}
			icmp, err := m.ip.WritePacketBuffer(buf, headroom, n)
			if err != nil {
				var ce *connectip.CloseError
				if errors.As(err, &ce) {
					errCh <- fmt.Errorf("隧道已关闭: %v", err)
					return
				}
				logln("发送失败（继续）: %v", err)
				continue
			}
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
		for {
			pkt, err := m.ip.ReadPacketZeroCopy(true)
			if err != nil {
				var ce *connectip.CloseError
				if errors.As(err, &ce) || pctx.Err() != nil {
					errCh <- fmt.Errorf("读取失败: %v", err)
					return
				}
				logln("读取异常（继续）: %v", err)
				continue
			}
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
