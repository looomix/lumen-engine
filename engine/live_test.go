//go:build linux

package engine

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

/*
live_test.go 是需要真实网络的测试，默认跳过：

	LUMEN_LIVE=1 go test ./engine -run TestLiveTunnel -v -timeout 120s
	LUMEN_LIVE=1 LUMEN_SCAN=1 go test ./engine -run TestLiveScan -v -timeout 180s

它验证的不只是握手成功，而是数据面真能出能回：握手通、数据不通是这套协议
最常见的失败形态，只看 CONNECT 返回 200 会误判成已连接。
判据是在隧道里发一个 TCP SYN 到 1.1.1.1:443，收到 SYN-ACK 才算通过。

首次跑会注册一台新设备并把档案打到日志；设置 LUMEN_PROFILE=<json> 可复用档案。
*/

func liveProfile(t *testing.T) *Profile {
	t.Helper()
	if raw := os.Getenv("LUMEN_PROFILE"); raw != "" {
		p, err := parseProfile(raw)
		if err != nil {
			t.Fatalf("档案解析失败: %v", err)
		}
		return p
	}
	raw, err := Register()
	if err != nil {
		t.Fatalf("注册失败: %v", err)
	}
	t.Logf("新档案(保存下来可复用): %s", raw)
	p, err := parseProfile(raw)
	if err != nil {
		t.Fatalf("档案解析失败: %v", err)
	}
	return p
}

func TestLiveTunnel(t *testing.T) {
	if os.Getenv("LUMEN_LIVE") != "1" {
		t.Skip("设置 LUMEN_LIVE=1 才会跑真实网络测试")
	}
	prof := liveProfile(t)
	tlsCfg, err := prof.newTLSConfig()
	if err != nil {
		t.Fatalf("TLS 配置失败: %v", err)
	}
	src := net.ParseIP(stripPrefix(prof.AddrV4))
	if src == nil {
		t.Fatalf("档案里没有 IPv4 地址")
	}

	cases := []struct {
		name    string
		useH2   bool
		ingress string
	}{
		{"H3/UDP443", false, h3Ingress[0]},
		{"H2/TCP443", true, h2Ingress[0]},
	}

	for _, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		var ep net.Addr = &net.UDPAddr{IP: net.ParseIP(c.ingress), Port: h3Port}
		if c.useH2 {
			ep = &net.TCPAddr{IP: net.ParseIP(c.ingress), Port: h2Port}
		}
		tn, err := dialMasque(ctx, tlsCfg, c.useH2, ep, -1, -1)
		if err != nil {
			cancel()
			t.Errorf("%s 建连失败: %v", c.name, err)
			continue
		}

		ok := probeDataPlane(t, tn, src)
		cancel()
		tn.close()
		if !ok {
			t.Errorf("%s 数据面不通", c.name)
			continue
		}
		t.Logf("%s 建连 + 数据面均正常", c.name)
	}
}

// TestLiveScan 逐个探测候选入口，用于确认内置入口池而不是靠猜。
func TestLiveScan(t *testing.T) {
	if os.Getenv("LUMEN_SCAN") != "1" {
		t.Skip("设置 LUMEN_SCAN=1 才会跑入口扫描")
	}
	prof := liveProfile(t)
	tlsCfg, err := prof.newTLSConfig()
	if err != nil {
		t.Fatalf("TLS 配置失败: %v", err)
	}

	for _, ip := range []string{"162.159.198.1", "162.159.198.2", "162.159.192.1", "162.159.193.1", "162.159.193.10", "162.159.195.1"} {
		for _, useH2 := range []bool{false, true} {
			proto, port := "h3", h3Port
			var ep net.Addr = &net.UDPAddr{IP: net.ParseIP(ip), Port: port}
			if useH2 {
				proto, port = "h2", h2Port
				ep = &net.TCPAddr{IP: net.ParseIP(ip), Port: port}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			tn, err := dialMasque(ctx, tlsCfg, useH2, ep, -1, -1)
			cancel()
			if err != nil {
				t.Logf("%-16s %s 失败: %v", ip, proto, err)
				continue
			}
			t.Logf("%-16s %s 建连成功", ip, proto)
			tn.close()
		}
	}
}

// probeDataPlane 在隧道里发一个 TCP SYN，收到 SYN-ACK 即证明双向数据面可用。
func probeDataPlane(t *testing.T, tn *masqueTunnel, src net.IP) bool {
	t.Helper()

	recv := make(chan []byte, 16)
	var once sync.Once
	stop := make(chan struct{})
	go func() {
		for {
			pkt, err := tn.ip.ReadPacketZeroCopy(true)
			if err != nil {
				once.Do(func() { close(recv) })
				return
			}
			if len(pkt) >= 20 && pkt[0]>>4 == 4 && pkt[9] == 6 {
				dup := make([]byte, len(pkt))
				copy(dup, pkt)
				select {
				case recv <- dup:
				default:
				}
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	defer close(stop)

	syn := tcpSynPacket(src, net.IPv4(1, 1, 1, 1), 443)
	if _, err := tn.ip.WritePacketBuffer(syn, 0, len(syn)); err != nil {
		t.Logf("发送 SYN 失败: %v", err)
		return false
	}

	select {
	case pkt, ok := <-recv:
		if !ok {
			t.Logf("读侧关闭")
			return false
		}
		// TCP 偏移 12 字节处的 flags，0x12 = SYN+ACK
		if len(pkt) >= 33 && pkt[20+13]&0x12 == 0x12 {
			t.Logf("收到 SYN-ACK，来自 %d.%d.%d.%d", pkt[12], pkt[13], pkt[14], pkt[15])
			return true
		}
		t.Logf("收到非预期包 proto=%d len=%d", pkt[9], len(pkt))
		return false
	case <-time.After(8 * time.Second):
		t.Logf("8 秒内没有 SYN-ACK")
		return false
	}
}

func stripPrefix(addr string) string {
	for i := 0; i < len(addr); i++ {
		if addr[i] == '/' {
			return addr[:i]
		}
	}
	return addr
}

func tcpSynPacket(src, dst net.IP, dport uint16) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[:20]))

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:], 40404)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	binary.BigEndian.PutUint32(tcp[4:], 12345)
	tcp[12] = 0x50 // data offset 5
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:], 64240)
	binary.BigEndian.PutUint16(tcp[16:], 0)

	pseudo := make([]byte, 12)
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(tcp)))
	binary.BigEndian.PutUint16(tcp[16:], checksum(append(pseudo, tcp...)))
	return pkt
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
