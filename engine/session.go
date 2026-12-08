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
	defaultMTU    = 1280
	h3Port        = 443
	h2Port        = 443
	dialBudget    = 8 * time.Second
	backoff       = 1500 * time.Millisecond
	triesPerEP    = 2
	maxSoftErrors = 20 // 连续「软错误」上限：超过就认定隧道已坏，交给上层重连
	headroom      = 1  // CONNECT-IP context ID 0 编成一个字节的 varint，出方向要留这个空位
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

// buildPlan 生成拨号顺序：上次成功的入口优先，其次是调用方指定/内置入口。
// mode=auto 时 H3 排在 H2 前面（能走 UDP 时延迟更低），真正拨号时前两个候选会并行竞速。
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
	if mode == "wg" {
		return startWireGuard(fd, mtu, profileJSON, override)
	}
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
	stopWireGuard()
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

// run 的主循环只有一件事：拿到一条能用的隧道，泵数据，断了就重新拨。
//
// 拨号本身交给 dialBest：H3 与 H2 各取最靠前的入口并行竞速，
// 谁先出首包用谁——这让「封 UDP 的网络」不用先等 H3 全部超时（原来最坏 30 秒）。
func (e *session) run(ctx context.Context) {
	defer close(e.done)

	var lastErr error
	for ctx.Err() == nil {
		a, tun, dcancel, err := e.dialBest(ctx)
		if err != nil {
			lastErr = err
			break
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

type dialResult struct {
	index  int
	tun    *masqueTunnel
	cancel context.CancelFunc
	err    error
}

// dialOnce 做一次带预算的拨号。成功时返回的 cancel 必须活到隧道结束：
// 拨号 ctx 一旦被取消，已建立的 CONNECT-IP 流会被对端 RESET。
func (e *session) dialOnce(ctx context.Context, a attempt) (*masqueTunnel, context.CancelFunc, error) {
	dctx, dcancel := context.WithCancel(ctx)
	return e.dialOnceWith(dctx, dcancel, a)
}

// race 并行拨多个候选，返回第一个成功的。
//
// 关键点：每个候选先建自己的 cancel，再起 goroutine——否则输的那一方
// 还在拨号时拿不到取消句柄，隧道连上后旧握手仍在后台跑。
// 赢家的 cancel 交给隧道生命周期，其余立即取消，并把它们的半成品关掉。
func (e *session) race(ctx context.Context, cands []attempt) (attempt, *masqueTunnel, context.CancelFunc, error) {
	ch := make(chan dialResult, len(cands))
	cancels := make([]context.CancelFunc, len(cands))

	for i, a := range cands {
		actx, acancel := context.WithCancel(ctx)
		cancels[i] = acancel
		go func(i int, a attempt, actx context.Context) {
			tun, _, err := e.dialOnceWith(actx, acancel, a)
			ch <- dialResult{index: i, tun: tun, cancel: acancel, err: err}
		}(i, a, actx)
	}

	var lastErr error
	for got := 0; got < len(cands); got++ {
		r := <-ch
		if r.err == nil {
			winner := cands[r.index]
			for j, c := range cancels {
				if j != r.index && c != nil {
					c()
				}
			}
			// 取消后其余候选会陆续返回；成功的那一半必须关掉，否则 socket 泄漏。
			go func(remaining int) {
				deadline := time.After(2 * time.Second)
				for i := 0; i < remaining; i++ {
					select {
					case r2 := <-ch:
						if r2.tun != nil {
							r2.tun.close()
						}
					case <-deadline:
						return
					}
				}
			}(len(cands) - got - 1)
			return winner, r.tun, r.cancel, nil
		}
		lastErr = r.err
		// 输掉的（以及失败的）候选：失败路径已经在 dialOnceWith 里取消并清理。
	}
	return attempt{}, nil, nil, lastErr
}

// dialOnceWith 与 dialOnce 相同，但把 cancel 的控制权交给调用方（竞速需要提前建 cancel）。
func (e *session) dialOnceWith(ctx context.Context, cancel context.CancelFunc, a attempt) (*masqueTunnel, context.CancelFunc, error) {
	timer := time.AfterFunc(dialBudget, cancel)
	tun, err := dialMasque(ctx, e.tls, a.useH2, a.addr, e.udpFd, e.tcpFd)
	timer.Stop()
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return tun, cancel, nil
}

// dialBest：先让 H3 首选与 H2 首选项竞速，两者都不通才按计划串行试剩下的。
// 串行部分保留每个入口的重试次数（H2 只给一次，复用 socket 只会拿到对端残包）。
func (e *session) dialBest(ctx context.Context) (attempt, *masqueTunnel, context.CancelFunc, error) {
	var firstH3, firstH2 *attempt
	for i := range e.plan {
		a := e.plan[i]
		if a.useH2 {
			if firstH2 == nil {
				c := a
				firstH2 = &c
			}
		} else if firstH3 == nil {
			c := a
			firstH3 = &c
		}
	}

	var cands []attempt
	if firstH3 != nil {
		cands = append(cands, *firstH3)
	}
	if firstH2 != nil {
		cands = append(cands, *firstH2)
	}
	if len(cands) > 0 {
		setPhase(phaseConnecting, "竞速 "+cands[0].label())
		logln("race: %s", strings.Join(labelsOf(cands), " / "))
		a, tun, cancel, err := e.race(ctx, cands)
		if err == nil {
			return a, tun, cancel, nil
		}
		logln("race failed: %v", err)
		// 竞速全灭后按计划串行试剩下的入口；把竞速的失败原因留住，
		// 串行也失败时优先报它（更接近「网络到底封了什么」）。
		out, tun2, c2, err2 := e.dialSequential(ctx, cands)
		if err2 == nil {
			return out, tun2, c2, nil
		}
		return attempt{}, nil, nil, err
	}
	return attempt{}, nil, nil, errors.New("没有可用的入口")
}

func labelsOf(cands []attempt) []string {
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.label())
	}
	return out
}

// dialSequential 按计划顺序试，跳过已经参加过竞速的入口。
func (e *session) dialSequential(ctx context.Context, raced []attempt) (attempt, *masqueTunnel, context.CancelFunc, error) {
	seen := map[string]bool{}
	for _, a := range raced {
		seen[a.label()] = true
	}

	var lastErr error
	for _, a := range e.plan {
		if seen[a.label()] {
			continue
		}
		tries := triesPerEP
		if a.useH2 {
			tries = 1
		}
		for try := 0; try < tries; try++ {
			if ctx.Err() != nil {
				return attempt{}, nil, nil, ctx.Err()
			}
			setPhase(phaseConnecting, a.label())
			logln("dial %s", a.label())
			tun, cancel, err := e.dialOnce(ctx, a)
			if err != nil {
				// 同一入口按计划重试（H3 两次、H2 一次）；仍失败再换下一个入口。
				lastErr = err
				logln("dial failed %s: %v", a.label(), err)
				continue
			}
			return a, tun, cancel, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("所有入口均不可用")
	}
	return attempt{}, nil, nil, lastErr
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
	if e != nil {
		return e.up.Load(), e.down.Load()
	}
	if up, down, ok := wgStats(); ok {
		return up, down
	}
	return 0, 0
}
