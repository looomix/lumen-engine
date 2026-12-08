package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// MASQUE 入口池。
//
// 这些不是「注册接口」决定的，而是 Cloudflare 边缘的任意播地址：
// 同一个 IP 的不同端口、同一网段的不同 IP，落到的边缘节点（colo）和链路都不一样。
// 实测（深圳、2026-12）里 198.2:1701 175ms、199.2:8095 184ms，
// 而常用的 198.x:443 在 197–281ms 之间——端口和入口的差异是真实存在的。
//
// 顺序按「历史成功率高 → 延迟低」排，真正的个性化顺序由测速结果覆盖。
var (
	h3Ports = []int{443, 8443, 500, 1701, 4500, 4443, 8095}
	h2Ports = []int{443, 8443, 2053, 2096, 2087, 2083}

	ingressV4 = []string{"162.159.198.2", "162.159.198.1", "162.159.199.2", "162.159.199.1"}
	// IPv6 入口只在设备确实有全局 v6 出口时才加入候选，否则每个都会白等一次超时。
	ingressV6 = []string{"2606:4700:103::1", "2606:4700:103::2", "2606:4700:104::1", "2606:4700:104::2"}

	// SNI 候选。首个是官方客户端在用的值；其余三个来自 Warp-Masque 的端点表，
	// 仅在「同一入口上一次握手失败」后才轮换，避免一上来就把能用的组合换坏。
	sniCandidates = []string{
		connectSNI,
		"www.cloudflareaccess.com",
		"speed.cloudflare.com",
		"zt-masque.cloudflareclient.com",
	}

	// 每个会话最多带多少个候选，防止 plan 无限膨胀（56 个全上会让失败路径变长）。
	maxH3Candidates = 24
	maxH2Candidates = 12
)

// endpoint 是 plan 里的一个候选：协议 + IP + 端口 + 该次尝试使用的 SNI。
type attempt struct {
	useH2 bool
	ip    string
	port  int
	sni   string
}

func (a attempt) addr() net.Addr {
	ip := net.ParseIP(a.ip)
	if ip == nil {
		return nil
	}
	if a.useH2 {
		return &net.TCPAddr{IP: ip, Port: a.port}
	}
	return &net.UDPAddr{IP: ip, Port: a.port}
}

func (a attempt) label() string {
	proto := "h3"
	if a.useH2 {
		proto = "h2"
	}
	return proto + " " + a.key()
}

// key 是「协议|IP|端口」，用于缓存、拉黑、去重。
func (a attempt) key() string {
	return net.JoinHostPort(a.ip, strconv.Itoa(a.port))
}

func (a attempt) host() string { return a.ip }

func (a attempt) cacheKey() string {
	proto := "h3"
	if a.useH2 {
		proto = "h2"
	}
	return proto + "|" + a.ip + "|" + strconv.Itoa(a.port)
}

// v6Available 判断本机是否有可用的全局 IPv6 出口。
// 只做地址枚举，不发包：有 v6 地址不代表一定能到 Cloudflare，但至少值得一试。
func v6Available() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, itf := range ifaces {
		if itf.Flags&net.FlagUp == 0 || itf.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := itf.Addrs()
		if err != nil {
			continue
		}
		for _, ad := range addrs {
			ipn, ok := ad.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP
			if ip.To4() != nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
				continue
			}
			if ip.IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}

// candidateAttempts 生成候选全集（未排序、未过滤）。
func candidateAttempts(mode string) []attempt {
	withH3 := mode == "h3" || mode == "auto"
	withH2 := mode == "h2" || mode == "auto"

	hosts := append([]string{}, ingressV4...)
	if v6Available() {
		hosts = append(hosts, ingressV6...)
	}

	var out []attempt
	if withH3 {
		for _, ip := range hosts {
			for _, port := range h3Ports {
				out = append(out, attempt{ip: ip, port: port, sni: sniCandidates[0]})
				if len(out) >= maxH3Candidates {
					break
				}
			}
			if len(out) >= maxH3Candidates {
				break
			}
		}
	}
	if withH2 {
		n := 0
		for _, ip := range hosts {
			for _, port := range h2Ports {
				out = append(out, attempt{useH2: true, ip: ip, port: port, sni: connectHost})
				n++
				if n >= maxH2Candidates {
					break
				}
			}
			if n >= maxH2Candidates {
				break
			}
		}
	}
	return out
}

// parseEndpoint 解析 "IP:端口" 或纯 IP（默认 443）。
func parseEndpoint(raw string) (ip string, port int, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false
	}
	// IPv6 必须写成 [addr]:port。裸 IPv6 里冒号太多，"::1:443" 既能当地址
	// 也能当「地址+端口」，两种解释都合法，直接拒绝比猜更安全。
	// 内部 key() 用 net.JoinHostPort 生成，永远是带方括号的形式。
	if strings.HasPrefix(raw, "[") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, false
		}
		pi, perr := strconv.Atoi(p)
		if perr != nil || net.ParseIP(h) == nil {
			return "", 0, false
		}
		return h, pi, true
	}
	if strings.Count(raw, ":") > 1 {
		return "", 0, false
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		pi, perr := strconv.Atoi(p)
		if perr != nil || net.ParseIP(h) == nil {
			return "", 0, false
		}
		return h, pi, true
	}
	if net.ParseIP(raw) == nil {
		return "", 0, false
	}
	return raw, 443, true
}

// rankEntry 是测速/历史结果里的一条：延迟越小越靠前。
type rankEntry struct {
	Proto string `json:"proto"`
	IP    string `json:"ip"`
	Port  int    `json:"port"`
	Ms    int    `json:"ms"`
}

// parseRank 解析会话启动时传入的排序缓存。
// 兼容 JSON 数组和 "proto|ip|port|ms" 逐行文本，坏数据整条丢弃。
func parseRank(raw string) []rankEntry {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var list []rankEntry
	if strings.HasPrefix(raw, "[") {
		if err := json.Unmarshal([]byte(raw), &list); err == nil {
			return list
		}
		return nil
	}
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) < 4 {
			continue
		}
		ms, err := strconv.Atoi(parts[3])
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}
		list = append(list, rankEntry{Proto: parts[0], IP: parts[1], Port: port, Ms: ms})
	}
	return list
}

// buildPlan 生成本次会话的拨号顺序。
//
// 优先级：用户指定入口 > 上次成功入口 > 测速排序 > 入口池默认顺序。
// 被本会话连续失败拉黑的入口排到最后（不是删除：整池都试过时还得回头试它）。
func buildPlan(mode, override, lastGood, rank string, strikes map[string]int) []attempt {
	all := candidateAttempts(mode)
	if len(all) == 0 {
		return nil
	}

	var ordered []attempt

	add := func(a attempt, seen map[string]bool) {
		if a.ip == "" {
			return
		}
		if seen[a.cacheKey()] {
			return
		}
		seen[a.cacheKey()] = true
		ordered = append(ordered, a)
	}

	seen := map[string]bool{}
	withH3 := mode == "h3" || mode == "auto"
	withH2 := mode == "h2" || mode == "auto"

	// 1. 用户显式指定（例如「换入口」时选中的那一个）
	if override != "" {
		if ip, port, ok := parseEndpoint(override); ok {
			if withH3 {
				add(attempt{ip: ip, port: port, sni: sniCandidates[0]}, seen)
			}
			if withH2 {
				add(attempt{useH2: true, ip: ip, port: port, sni: connectHost}, seen)
			}
		}
	}
	// 2. 上次成功
	if lastGood != "" {
		if ip, port, ok := parseEndpoint(lastGood); ok {
			if withH3 && portIn(port, h3Ports) {
				add(attempt{ip: ip, port: port, sni: sniCandidates[0]}, seen)
			}
			if withH2 && portIn(port, h2Ports) {
				add(attempt{useH2: true, ip: ip, port: port, sni: connectHost}, seen)
			}
		}
	}
	// 3. 测速结果（按延迟升序）
	for _, r := range parseRank(rank) {
		useH2 := strings.EqualFold(r.Proto, "h2")
		if useH2 && !withH2 || !useH2 && !withH3 {
			continue
		}
		add(attempt{useH2: useH2, ip: r.IP, port: r.Port, sni: sniFor(useH2)}, seen)
	}
	// 4. 默认池
	for _, a := range all {
		add(a, seen)
	}

	// 5. 被拉黑的入口挪到队尾：保留「全都不通时仍可一试」，又不让它们占据首选。
	var good, bad []attempt
	for _, a := range ordered {
		if strikes[a.cacheKey()] >= 2 {
			bad = append(bad, a)
		} else {
			good = append(good, a)
		}
	}
	return append(good, bad...)
}

func portIn(p int, pool []int) bool {
	for _, x := range pool {
		if x == p {
			return true
		}
	}
	return false
}

func sniFor(useH2 bool) string {
	if useH2 {
		return connectHost
	}
	return sniCandidates[0]
}

// probeResult 是单次入口探测的结果。
type probeResult struct {
	Proto     string `json:"proto"`
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	LatencyMs int    `json:"latency_ms"`
	OK        bool   `json:"ok"`
	MTU       int    `json:"mtu,omitempty"`
}

// Probe 在连接前对候选入口做一次轻量握手测速，返回排序 JSON。
//
// 它只做 QUIC/TLS 握手，不建立 CONNECT-IP 通道：握手成功说明「这个 IP:端口
// 在当前网络下是活的」，延迟则用来排序。单次预算 700ms，整体预算由调用方给。
// 同一个受保护的 UDP socket 顺序复用，避免并发读同一个 fd 导致回包被别的
// 探测协程吃掉。
func Probe(profileJSON string, udpFd int, budgetMs int) (string, error) {
	prof, err := parseProfile(profileJSON)
	if err != nil {
		return "", err
	}
	tlsCfg, err := prof.newTLSConfig()
	if err != nil {
		return "", err
	}
	if budgetMs <= 0 {
		budgetMs = 3000
	}

	cands := candidateAttempts("auto")
	// 只探前面一小段：探测是「给排序提供证据」，不是把 56 个全扫一遍。
	const maxProbe = 8
	if len(cands) > maxProbe {
		cands = cands[:maxProbe]
	}

	deadline := time.Now().Add(time.Duration(budgetMs) * time.Millisecond)
	var (
		mu      sync.Mutex
		results []probeResult
		mtu     int
	)
	for _, a := range cands {
		remain := time.Until(deadline)
		if remain <= 0 {
			break
		}
		one := time.Duration(700) * time.Millisecond
		if remain < one {
			one = remain
		}
		ctx, cancel := context.WithTimeout(context.Background(), one)
		start := time.Now()
		ok, probedMTU := probeOne(ctx, tlsCfg, a, udpFd, one)
		cancel()
		elapsed := int(time.Since(start).Milliseconds())
		if ok && mtu == 0 {
			mtu = probedMTU
		}
		mu.Lock()
		results = append(results, probeResult{
			Proto: protoName(a), IP: a.ip, Port: a.port,
			LatencyMs: elapsed, OK: ok, MTU: probedMTU,
		})
		mu.Unlock()
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].OK != results[j].OK {
			return results[i].OK
		}
		return results[i].LatencyMs < results[j].LatencyMs
	})

	// 把可用结果整理成 Start 能直接吃的排序串；不可用的保留在 JSON 里供界面展示。
	var lines []string
	for _, r := range results {
		if r.OK {
			lines = append(lines, fmt.Sprintf("%s|%s|%d|%d", r.Proto, r.IP, r.Port, r.LatencyMs))
		}
	}
	payload := map[string]any{
		"mtu":      mtu,
		"rank":     strings.Join(lines, "\n"),
		"results":  results,
		"probed_at": time.Now().Unix(),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func protoName(a attempt) string {
	if a.useH2 {
		return "h2"
	}
	return "h3"
}

// probeOne 对单个入口做一次完整握手（含 CONNECT-IP 之前的部分）。
// quic-go 的 Dial 返回时 1-RTT 密钥已就绪，握手成功即可认为入口可用。
func probeOne(ctx context.Context, tlsCfg *tls.Config, a attempt, udpFd int, budget time.Duration) (bool, int) {
	// 先用 1400 的 Initial 探路径 MTU：握手能过，说明这条路径至少能承载 1400 的 UDP。
	for _, size := range []int{1400, 1350, 1280} {
		ok := probeAt(ctx, tlsCfg, a, udpFd, size, budget)
		if ok {
			return true, size - 40 // 去掉 UDP/IP/QUIC 头，得到可给 TUN 用的内层 MTU
		}
	}
	return false, 0
}

func probeAt(ctx context.Context, tlsCfg *tls.Config, a attempt, udpFd int, packetSize int, budget time.Duration) bool {
	if a.useH2 {
		return probeTCP(ctx, tlsCfg, a, budget)
	}
	pc, closePC, err := udpPacketConn(udpFd)
	if err != nil {
		return false
	}
	defer closePC()
	tuneUDP(pc)

	qtr := &quic.Transport{Conn: pc, ConnectionIDLength: 20}
	cfg := &quic.Config{
		HandshakeIdleTimeout: budget,
		InitialPacketSize:    uint16(packetSize),
		KeepAlivePeriod:      0,
	}
	conn, err := qtr.Dial(ctx, a.addr(), tlsCfg, cfg)
	if err != nil {
		return false
	}
	_ = conn.CloseWithError(0, "probe")
	return true
}

func probeTCP(ctx context.Context, tlsCfg *tls.Config, a attempt, budget time.Duration) bool {
	d := &net.Dialer{Timeout: budget}
	c, err := d.DialContext(ctx, "tcp", a.addr().String())
	if err != nil {
		return false
	}
	defer c.Close()
	cfg := tlsCfg.Clone()
	cfg.NextProtos = []string{"h2"}
	if a.sni != "" {
		cfg.ServerName = a.sni
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return false
	}
	return true
}
