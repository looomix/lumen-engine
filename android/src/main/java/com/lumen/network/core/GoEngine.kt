package com.lumen.network.core

/**
 * MASQUE 引擎（MASQUE-H3 / MASQUE-H2）在 JVM 侧的唯一入口。
 *
 * 设计约束：
 * 1. 只有同步方法，没有任何 native → Java 回调。Go 侧不缓存 jclass、不 Attach 线程，
 *    因此不存在引用表泄漏和线程亲和问题。
 * 2. 状态与日志都用「轮询 + 拉取」的方式获取：调用方按帧率需求读 [state] / [drainLogs]，
 *    引擎内部只保留一个环形缓冲，不会因为没人读而无限增长。
 * 3. 所有 native 调用都要放在 IO 线程。[register] 含两次 HTTPS 往返（约 1~3 秒）。
 *
 * 依赖：jniLibs 下的 liblumenengine.so（arm64-v8a / armeabi-v7a / x86_64）。
 */
object GoEngine {

    /** 库加载失败时置 false，调用方据此回退到 WARP/ WG 通道，避免直接崩。 */
    val available: Boolean

    init {
        available = runCatching { System.loadLibrary("lumenengine") }.isSuccess
    }

    /**
     * 注册一台新设备并返回需要持久化的档案 JSON（含设备 id/token/ECDSA 私钥/入口公钥/地址）。
     * 失败时返回以 "ERR: " 开头的字符串。
     */
    fun register(): String {
        if (!available) return "ERR: 引擎未加载"
        return nativeRegister()
    }

    /**
     * 启动隧道。等价于把已经 establish 出来的 TUN fd 交给引擎，引擎内部会 dup 一份，
     * 因此隧道层反复重连不会把 TUN 拆掉（这点决定了连接过程中换入口不会导致系统回收 VpnService）。
     *
     * @param tunFd   VpnService.Builder.establish() 得到的 fd（调用方仍持有原 fd 负责关闭）
     * @param mode    "auto"（先 H3 后 H2，默认）| "h3" | "h2"
     * @param override 可选的入口 IP 覆盖值，空串表示用内置入口池
     * @return "" 表示已启动，否则是拒绝启动的原因
     */
    fun start(tunFd: Int, mtu: Int, mode: String, profileJson: String, override: String = ""): String {
        if (!available) return "引擎未加载"
        return nativeStart(tunFd, mtu, mode, profileJson, override)
    }

    fun stop() {
        if (available) nativeStop()
    }

    /** "phase|detail"，phase 取值 idle / connecting / connected / error。 */
    fun state(): String = if (available) nativeState() else "idle|引擎未加载"

    /** 取走并清空自上次调用以来的日志（每行一条，已带时间戳）。 */
    fun drainLogs(): String = if (available) nativeLogs() else ""

    /** 上次成功连通的入口 IP，调用方持久化后下次作为首选。 */
    fun lastGood(): String = if (available) nativeLastGood() else ""

    private external fun nativeStart(fd: Int, mtu: Int, mode: String, profileJson: String, override: String): String
    private external fun nativeStop()
    private external fun nativeState(): String
    private external fun nativeLogs(): String
    private external fun nativeRegister(): String
    private external fun nativeLastGood(): String
}
