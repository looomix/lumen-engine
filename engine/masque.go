package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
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
// H3 下同时持有 UDP 套接字与 HTTP/3 transport；H2 下只持有 TCP 连接。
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

// dialMasque 按协议拨号：useH2 为 true 走 TCP/443 + HTTP/2，否则走 QUIC/UDP/443。
// H3 首次握手可能被后端以 PROTOCOL_VIOLATION 关掉（Cloudflare 侧已知抖动），
// 因此对这类错误单独重试一次。
func dialMasque(ctx context.Context, tlsCfg *tls.Config, useH2 bool, ep net.Addr) (*masqueTunnel, error) {
	if useH2 {
		tcp, ok := ep.(*net.TCPAddr)
		if !ok || tcp == nil {
			return nil, errors.New("H2 需要 TCP 入口")
		}
		return dialH2(ctx, tlsCfg, tcp)
	}
	udp, ok := ep.(*net.UDPAddr)
	if !ok || udp == nil {
		return nil, errors.New("H3 需要 UDP 入口")
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		tun, err := dialH3(ctx, tlsCfg, udp)
		if err == nil {
			return tun, nil
		}
		lastErr = err
		if !retryableH3(err) || ctx.Err() != nil {
			break
		}
		logln("h3 retry %d: %v", attempt+1, err)
	}
	return nil, lastErr
}

func dialH3(ctx context.Context, tlsCfg *tls.Config, ep *net.UDPAddr) (*masqueTunnel, error) {
	// 本地端口交给内核随机分配，避免出口端口固定带来的特征与冲突
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("udp listen: %v", err)
	}
	// ConnectionIDLength 必须显式设置，否则后端偶发 PROTOCOL_VIOLATION 断连
	qtr := &quic.Transport{Conn: udp, ConnectionIDLength: 20}
	qcfg := &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 20 * time.Second}

	conn, err := qtr.Dial(ctx, ep, tlsCfg, qcfg)
	if err != nil {
		_ = udp.Close()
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
		_ = udp.Close()
		return nil, fmt.Errorf("connect-ip(h3): %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ipConn.Close()
		_ = tr.Close()
		_ = conn.CloseWithError(0, "bad status")
		_ = udp.Close()
		return nil, fmt.Errorf("connect-ip(h3) HTTP %s", rsp.Status)
	}

	return &masqueTunnel{
		ip:   ipConn,
		peer: ep,
		cleanup: []func(){
			func() { _ = tr.Close() },
			func() { _ = conn.CloseWithError(0, "closed") },
			func() { _ = udp.Close() },
		},
	}, nil
}

func dialH2(ctx context.Context, tlsCfg *tls.Config, ep *net.TCPAddr) (*masqueTunnel, error) {
	cfg := tlsCfg.Clone()
	cfg.NextProtos = []string{"h2"}
	// H2 门只接受 CONNECT 目标域名的 SNI（实测 consumer-masque.* 会被直接 reset），
	// 证书本身仍靠公钥钉扎校验，与域名无关。
	cfg.ServerName = connectHost

	// http2.Transport 没有对外暴露关闭单条连接的接口，这里自己持有底层 TCP 连接，
	// 隧道断开时直接关它，避免 socket 泄漏（每条 H2 通道只有一个连接）。
	var (
		connMu  sync.Mutex
		rawConn net.Conn
	)
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: 8 * time.Second}
			raw, err := d.DialContext(ctx, "tcp", ep.String())
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, cfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, fmt.Errorf("tls handshake: %v", err)
			}
			connMu.Lock()
			rawConn = tc
			connMu.Unlock()
			return tc, nil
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
		connMu.Lock()
		if rawConn != nil {
			_ = rawConn.Close()
		}
		connMu.Unlock()
		return nil, fmt.Errorf("connect-ip(h2): %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ipConn.Close()
		return nil, fmt.Errorf("connect-ip(h2) HTTP %s", rsp.Status)
	}

	return &masqueTunnel{
		ip:    ipConn,
		peer:  ep,
		viaH2: true,
		cleanup: []func(){
			func() {
				connMu.Lock()
				if rawConn != nil {
					_ = rawConn.Close()
				}
				connMu.Unlock()
			},
		},
	}, nil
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
