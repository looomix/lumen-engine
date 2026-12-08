# 接入说明（Android 侧）

引擎本体是纯 Go 的 `liblumenengine.so`，通过 7 个 JNI 方法对外提供服务，不做任何 Java 回调。
Kotlin 侧只需要 `GoEngine.kt`（JNI 门面）和一个「传输 socket + 档案解析」文件（本项目里是 `MasqueTransport.kt`）。

## 1. 放置文件

```
app/src/main/jniLibs/
├── arm64-v8a/liblumenengine.so
├── armeabi-v7a/liblumenengine.so
└── x86_64/liblumenengine.so
app/src/main/java/com/lumen/network/core/
├── GoEngine.kt
└── MasqueTransport.kt
```

`app/build.gradle.kts` 里确认：

```kotlin
android {
    defaultConfig {
        minSdk = 24            // .so 按 API 21 编的，21 以上都能跑
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
}
```

不需要 `externalNativeBuild`、不需要 CMake、不需要在 Gradle 里装 NDK——`.so` 已经编好。
`System.loadLibrary("lumenengine")` 建议在 `Application.onCreate` 里预热（本项目用 `LumenApp`）。

## 2. JNI 面

| 方法 | 返回 | 说明 |
| --- | --- | --- |
| `nativeRegister()` | 档案 JSON / `ERR: …` | IO 线程调用，1–3 秒 |
| `nativeStart(tunFd, mtu, mode, profileJson, udpFd, tcpFd, overrideHost)` | `""` 成功 / 错误原因 | mode = `auto` / `h3` / `h2` |
| `nativeStop()` | — | 等 goroutine 收摊，最多约 2 秒 |
| `nativeState()` | JSON | 见下 |
| `nativeLogs()` | 文本 | 取走并清空，每行一条 |
| `nativeStats()` | `"up\|down"` | 字节数 |
| `nativeLastGood()` | 字符串 | 上次成功的入口 IP |

`nativeState()` 返回：

```json
{"phase":"connected","code":2,"info":"h3 162.159.198.1:443"}
```

`phase` 取值 `idle(0) / connecting(1) / connected(2) / error(3)`，`code` 是同一枚举的整数。
早期版本返回 `"phase|info"` 文本，解析器保留了对它的兼容。

## 3. 三个接入点

引擎的用法只有一条线索：**把 establish 出来的 TUN fd 交给它，然后轮询状态**。

### 3.1 建立 TUN 后启动引擎

```kotlin
val pfd = builder.establish() ?: return   // 失败
// udp / tcp 必须是 protect 过的 socket；-1 表示没有（引擎会跳过对应的协议）
val err = GoEngine.nativeStart(pfd.fd, 1280, "auto", profileJson, tr.udpFd, tr.tcpFd, lastGood)
if (err.isNotEmpty()) { /* 本次通道失败，交给上层回退 WG */ }
```

`mode = "auto"` 的含义：H3 首选与 H2 首选**并行竞速**，先出首包者胜；
全灭后按计划串行试剩余入口（H3 每个入口两次，H2 一次）。
过程中不会触发系统 unbindService 把 VpnService 收走。

udpFd / tcpFd 两个都是可选的：只有 UDP 就只可能走 H3，只有 TCP 就只可能走 H2。
已知走 h3 的网络不必拨 TCP，能省掉一次 2 秒的预连。

### 3.2 轮询状态

```kotlin
// 每 300~500ms 一次
val st = GoEngine.state()
when {
    st.connected -> { /* 再做一次隧道内 TLS 探活 */ }
    st.failed    -> { /* 通道失败：回退 WG，或整体报错 */ }
    st.stopped   -> { /* 引擎已收摊 */ }
}
GoEngine.nativeLogs()   // 把引擎日志搬进日志面板
```

### 3.3 断开

```kotlin
GoEngine.nativeStop()    // 先停引擎（主线程调用请挪到后台线程）
pfd.close()              // 再关自己的 TUN fd
```

顺序不能反：先关 TUN 会让引擎的读线程报错退出，日志里会多一条无意义的“tun closed”。

## 4. 首次使用要注册

MASQUE 要求的密钥类型是 `secp256r1`，和 WG 的 `curve25519` 不能共用一台设备，
所以引擎会**独立注册一台设备**并自己做密钥登记：

```kotlin
val json = GoEngine.nativeRegister()
if (json.startsWith("ERR: ")) { /* 网络问题或风控，稍后重试 */ }
else store.set(Keys.masqueProfile, json)
```

注册结果里包含设备 id/token/ECDSA 私钥/入口证书公钥/分配到的 v4 & v6 地址。
失败重试不要频繁（同一 IP 短时间内反复注册会被 Cloudflare 挡），建议间隔 ≥ 30 秒。

## 5. 端口与入口的真实约束

| 项目 | 是否可调 | 说明 |
| --- | --- | --- |
| H3 目标端口 | 否 | Cloudflare 侧固定 UDP 443 |
| H2 目标端口 | 否 | Cloudflare 侧固定 TCP 443 |
| 本地出口端口 | 是 | 由内核随机分配，不固定、不扫描 |
| H3 入口 IP | 是（有限） | 实测 `162.159.198.1`、`162.159.198.2` 可用；`192.1/193.1/193.10/195.1` 的 443 不是 MASQUE 门 |
| H2 入口 IP | 是（单个） | 只有 `162.159.198.2` 通过 |
| 记忆上次成功入口 | 是 | `nativeLastGood()` 返回；本项目按网络指纹（cell/wifi）分别记 |

WG 通道的端口扫描（2408/500/1701/4500/443）不受影响，仍在 `WarpEndpoints` 里。

## 6. 排障

引擎所有日志同时写 logcat，tag = `LumenGo`：

```bash
adb logcat -s LumenGo
```

常见错误：

- `tls handshake failure`：入口 IP 不对（不是 MASQUE 门），或该 IP 在当前网络被拦。
- `access denied`：密钥没登记成功，重新 `register()`。
- `connect-ip(h2) ... EOF`：H2 的 SNI 必须是 `cloudflareaccess.com`，用 `consumer-masque.*` 会被 reset（引擎已处理）。
- `所有入口均不可用`：H3+H2 都没通，按设计应回退 WG，而不是一直重试。
- `race failed` 后面紧跟 `dial ...` 日志是正常的：竞速全灭后会串行兜底。
