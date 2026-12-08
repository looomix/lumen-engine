package congestion

import (
	"fmt"
		"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

/*
BBRv1 风格的发送器（精简实现）。

为什么需要它：quic-go 只带 Cubic。Cubic 把「丢包」直接当成拥塞信号，
在 200ms RTT、1%–3% 随机丢包的国际链路上会反复缩窗，吞吐被压在
带宽的一小部分；BBR 用「瓶颈带宽 + 最小 RTT」定窗口，丢包不再是
缩窗的唯一依据，因此在同样的链路上通常能跑满得多。

简化点（与完整 BBR 的差异，均已在下游留了保守边界）：
  - 带宽采样用 ACK 到达速率（bytes/delta），不做 delivery rate 的
    精细滑动窗口；2 秒没有新峰值就把估计值衰减 25%。
  - 不做 probeRTT 的 10 秒周期，只在 RTO 后回到 startup。
  - 不做 ECN 反馈。
这些差异会让它比内核 BBR 保守，但仍显著优于丢包即缩窗的 Cubic。
*/

type bbrState int

const (
	bbrStartup bbrState = iota
	bbrDrain
	bbrProbeBW
)

const (
	bbrStartupGain   = 2.885
	bbrDrainGain     = 0.75
	bbrCwndGain      = 2.0
	bbrMinCwndPackets = 4
	bbrBwDecayWindow = 2 * time.Second
	bbrFullBwRounds  = 3
	bbrFullBwGrowth  = 1.25
)

var bbrPacingCycle = []float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

type bbrSender struct {
	clock     Clock
	rttStats  *utils.RTTStats
	connStats *utils.ConnectionStats
	pacer     *pacer
	qlogger   qlogwriter.Recorder

	maxDatagramSize protocol.ByteCount
	congestionWindow protocol.ByteCount
	initialCwnd      protocol.ByteCount

	state         bbrState
	pacingGain    float64
	cwndGain      float64
	pacingCycle   int

	btlBw          Bandwidth
	lastAckTime    monotime.Time
	lastAckedBytes protocol.ByteCount
	lastBwSample   monotime.Time
	lastBw         Bandwidth

	roundCount     int
	roundStartDelivered protocol.ByteCount
	delivered      protocol.ByteCount
	fullBw         Bandwidth

	lastState qlog.CongestionState
	startedAt monotime.Time
}

var (
	_ SendAlgorithm               = &bbrSender{}
	_ SendAlgorithmWithDebugInfos = &bbrSender{}
)

func NewBBRSender(
	clock Clock,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	initialMaxDatagramSize protocol.ByteCount,
	qlogger qlogwriter.Recorder,
) *bbrSender {
	initial := protocol.ByteCount(bbrMinCwndPackets) * initialMaxDatagramSize
	if initial > 32*initialMaxDatagramSize {
		initial = 32 * initialMaxDatagramSize
	}
	b := &bbrSender{
		clock:            clock,
		rttStats:         rttStats,
		connStats:        connStats,
		qlogger:          qlogger,
		maxDatagramSize:  initialMaxDatagramSize,
		congestionWindow: initial,
		initialCwnd:      initial,
		state:            bbrStartup,
		pacingGain:       bbrStartupGain,
		cwndGain:         bbrStartupGain,
	}
	b.pacer = newPacer(b.pacingBandwidth)
	return b
}

func (b *bbrSender) minRTT() time.Duration {
	if rtt := b.rttStats.MinRTT(); rtt > 0 {
		return rtt
	}
	if rtt := b.rttStats.SmoothedRTT(); rtt > 0 {
		return rtt
	}
	return 100 * time.Millisecond
}

// pacingBandwidth 返回「带宽估计 × 当前 pacing gain」，单位与 Bandwidth 一致（bit/s）。
func (b *bbrSender) pacingBandwidth() Bandwidth {
	bw := b.btlBw
	if bw == 0 {
		// 还没有样本时给一个保守初值，避免 pacer 算出 0 而永久卡住。
		bw = BandwidthFromDelta(b.initialCwnd, b.minRTT())
	}
	gain := b.pacingGain
	if gain <= 0 {
		gain = 1
	}
	return Bandwidth(float64(bw) * gain)
}

func (b *bbrSender) targetCwnd() protocol.ByteCount {
	minRTT := b.minRTT()
	bwBytesPerSec := float64(b.pacingBandwidth()) / float64(BytesPerSecond)
	cwnd := protocol.ByteCount(bwBytesPerSec * minRTT.Seconds() * b.cwndGain)
	minCwnd := protocol.ByteCount(bbrMinCwndPackets) * b.maxDatagramSize
	if cwnd < minCwnd {
		cwnd = minCwnd
	}
	if maxCwnd := b.maxDatagramSize * protocol.MaxCongestionWindowPackets; cwnd > maxCwnd {
		cwnd = maxCwnd
	}
	return cwnd
}

func (b *bbrSender) TimeUntilSend(_ protocol.ByteCount) monotime.Time { return b.pacer.TimeUntilSend() }

func (b *bbrSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *bbrSender) OnPacketSent(sentTime monotime.Time, _ protocol.ByteCount, _ protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	b.pacer.SentPacket(sentTime, bytes)
	if b.startedAt.IsZero() {
		b.startedAt = sentTime
	}
}

func (b *bbrSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.congestionWindow
}

func (b *bbrSender) InRecovery() bool { return false }

func (b *bbrSender) InSlowStart() bool { return b.state == bbrStartup }

func (b *bbrSender) GetCongestionWindow() protocol.ByteCount { return b.congestionWindow }

func (b *bbrSender) MaybeExitSlowStart() {
	if b.state != bbrStartup {
		return
	}
	// 连续 bbrFullBwRounds 轮带宽没有 25% 以上增长，说明已经摸到瓶颈。
	if b.roundCount >= bbrFullBwRounds && float64(b.btlBw) < float64(b.fullBw)*bbrFullBwGrowth {
		b.enterProbeBW()
	}
}

func (b *bbrSender) enterProbeBW() {
	b.state = bbrProbeBW
	b.pacingCycle = 0
	b.pacingGain = bbrPacingCycle[0]
	b.cwndGain = bbrCwndGain
	b.qlogState(qlog.CongestionStateCongestionAvoidance)
}

func (b *bbrSender) OnPacketAcked(_ protocol.PacketNumber, ackedBytes protocol.ByteCount, priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	b.delivered += ackedBytes
	b.updateBandwidth(ackedBytes, eventTime)
	b.updateRound(priorInFlight)
	b.congestionWindow = b.targetCwnd()
}

func (b *bbrSender) updateBandwidth(ackedBytes protocol.ByteCount, eventTime monotime.Time) {
	dt := eventTime.Sub(b.lastAckTime)
	b.lastAckTime = eventTime
	if b.lastAckedBytes == 0 {
		b.lastAckedBytes = ackedBytes
		return
	}
	if dt < time.Millisecond {
		b.lastAckedBytes += ackedBytes
		return
	}
	sample := BandwidthFromDelta(b.lastAckedBytes, dt)
	b.lastAckedBytes = ackedBytes

	if sample > b.btlBw {
		if b.btlBw == 0 || sample > b.lastBw {
			b.lastBw = sample
			b.lastBwSample = eventTime
		}
		b.btlBw = sample
		b.fullBw = maxBandwidth(b.fullBw, sample)
	} else if !b.lastBwSample.IsZero() && eventTime.Sub(b.lastBwSample) > bbrBwDecayWindow {
		// 长时间没有新峰值：允许估计值缓慢下探，避免路径变差后还按旧带宽发。
		b.btlBw = Bandwidth(float64(b.btlBw) * 0.75)
		b.lastBwSample = eventTime
	}
}

func maxBandwidth(a, b Bandwidth) Bandwidth {
	if a > b {
		return a
	}
	return b
}

func (b *bbrSender) updateRound(priorInFlight protocol.ByteCount) {
	// 用「在途字节」判断一轮结束：累计发送超过一个窗口就算换轮，不需要精确的包号。
	if priorInFlight == 0 {
		return
	}
	if b.delivered-b.roundStartDelivered < priorInFlight {
		return
	}
	b.roundStartDelivered = b.delivered
	b.roundCount++
	if b.state == bbrStartup {
		b.congestionWindow = b.targetCwnd()
		return
	}
	b.pacingCycle = (b.pacingCycle + 1) % len(bbrPacingCycle)
	b.pacingGain = bbrPacingCycle[b.pacingCycle]
}

func (b *bbrSender) OnCongestionEvent(_ protocol.PacketNumber, lostBytes, _ protocol.ByteCount) {
	b.connStats.PacketsLost.Add(1)
	b.connStats.BytesLost.Add(uint64(lostBytes))
	// BBR 不因随机丢包缩窗：窗口由带宽×RTT 决定，丢掉的包由重传补上。
}

func (b *bbrSender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	if !packetsRetransmitted {
		return
	}
	b.state = bbrStartup
	b.pacingGain = bbrStartupGain
	b.cwndGain = bbrStartupGain
	b.roundCount = 0
	b.fullBw = 0
	b.btlBw = Bandwidth(float64(b.btlBw) / 2)
	b.congestionWindow = b.initialCwnd
}

func (b *bbrSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if s < b.maxDatagramSize {
		panic(fmt.Sprintf("congestion BUG: decreased max datagram size from %d to %d", b.maxDatagramSize, s))
	}
	minCwndBefore := protocol.ByteCount(bbrMinCwndPackets) * b.maxDatagramSize
	atMin := b.congestionWindow <= minCwndBefore
	b.maxDatagramSize = s
	if atMin {
		b.congestionWindow = protocol.ByteCount(bbrMinCwndPackets) * s
	}
	b.pacer.SetMaxDatagramSize(s)
}

func (b *bbrSender) qlogState(s qlog.CongestionState) {
	if b.qlogger == nil || s == b.lastState {
		return
	}
	b.lastState = s
	b.qlogger.RecordEvent(qlog.CongestionStateUpdated{State: s})
}


