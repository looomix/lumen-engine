package com.lumen.network.core

import java.util.concurrent.atomic.AtomicReference

/**
 * 把 [GoEngine] 的轮询接口封装成 App 侧能用的一条「通道」。
 *
 * 生命周期与 VpnService 对齐：
 *   establish TUN → [start] → 轮询 [snapshot]，等到 CONNECTED 再做探活 → 断开时 [stop]
 *
 * 降级策略放在引擎内部（mode = "auto"：先 H3，失败再 H2，同一个 TUN 内完成）。
 * 引擎整体失败时再交给上层回退到 WARP/WG 通道——那一层需要重建 TUN，属于服务级重连。
 */
class MasqueChannel(
    private val profileJson: String,
    private val onLog: (tag: String, message: String) -> Unit = { _, _ -> },
) {

    enum class Phase { IDLE, CONNECTING, CONNECTED, ERROR }

    data class Snapshot(val phase: Phase, val detail: String)

    private val lastPhase = AtomicReference(Phase.IDLE)
    private var lastDetail = ""

    /** 返回空串表示已启动；否则是错误原因（调用方应把它写进错误状态并结束本次连接）。 */
    fun start(tunFd: Int, mtu: Int = 1280, mode: String = "auto", override: String = ""): String {
        val err = GoEngine.start(tunFd, mtu, mode, profileJson, override)
        if (err.isNotEmpty()) {
            onLog("MASQUE", "启动失败：$err")
            lastPhase.set(Phase.ERROR)
            lastDetail = err
        }
        return err
    }

    /** 拉一次状态。引擎内部直接给出 "phase|detail"，这里只做解析。 */
    fun snapshot(): Snapshot {
        val raw = GoEngine.state()
        val sep = raw.indexOf('|')
        val phase = when (if (sep >= 0) raw.substring(0, sep) else raw) {
            "connecting" -> Phase.CONNECTING
            "connected" -> Phase.CONNECTED
            "error" -> Phase.ERROR
            else -> Phase.IDLE
        }
        val detail = if (sep >= 0) raw.substring(sep + 1) else ""

        if (detail != lastDetail) {
            lastDetail = detail
            if (detail.isNotEmpty()) onLog("MASQUE", detail)
        }
        lastPhase.set(phase)
        return Snapshot(phase, detail)
    }

    /** 把引擎日志搬进 App 的日志面板。建议 500ms 一次，避免高频 IO。 */
    fun pumpLogs() {
        val lines = GoEngine.drainLogs()
        if (lines.isEmpty()) return
        lines.lineSequence().filter { it.isNotBlank() }.forEach { onLog("MASQUE", it) }
    }

    /** 上次成功的入口 IP；非空时建议写入设置，下次启动作为 override 优先尝试。 */
    fun lastGood(): String = GoEngine.lastGood()

    fun stop() {
        GoEngine.stop()
        lastPhase.set(Phase.IDLE)
        lastDetail = ""
    }
}
