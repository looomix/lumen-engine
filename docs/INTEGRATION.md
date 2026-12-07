# 接入说明（Android 侧）

引擎本体是纯 Go 的 `liblumenengine.so`，通过 6 个 JNI 方法对外提供服务，不做任何 Java 回调。
Kotlin 侧只需两个文件：`GoEngine.kt`（桥）和 `MasqueChannel.kt`（通道策略）。

## 1. 放置文件

```
app/src/main/jniLibs/
├── arm64-v8a/liblumenengine.so
├── armeabi-v7a/liblumenengine.so
└── x86_64/liblumenengine.so
app/src/main/java/com/lumen/network/core/
├── GoEngine.kt
└── MasqueChannel.kt
```

`app/build.gradle.kts` 里确认：

```kotlin
android {
    defaultConfig {
        minSdk = 21            // .so 按 API 21 编的，21 以上都能跑
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
    // 默认就带 jniLibs，无需额外 sourceSets
}
```

不需要 `externalNativeBuild`、不需要 CMake、不需要在 Gradle 里装 NDK——`.so` 已经编好。

## 2. 三个接入点

引擎的用法只有一条线索：**把 establish 出来的 TUN fd 交给它，然后轮询状态**。

### 2.1 建立 TUN 后启动引擎

```kotlin
// LumenVpnService 里，原本交给 wireguard-go 的那段
val pfd = builder.establish() ?: run { ...失败...; return }
tunFd = pfd.fd           // 原 fd 仍由 VpnService 负责 close，引擎内部自己 dup

masque = MasqueChannel(profileJson = settings.masqueProfile, onLog = { t, m -> logs.add(t, m) })
val err = masque.start(tunFd = tunFd, mtu = 1280, mode = "auto")
if (err.isNotEmpty()) { /* 本次通道失败，交给上层回退 WG */ }
```

`mode = "auto"` 的含义：先用 H3（QUIC/UDP 443），失败自动在同一块 TUN 内换 H2（TLS/TCP 443）。
过程中不会 setState(DOWN)，所以不会触发系统 unbindService 把 VpnService 收走。

### 2.2 轮询状态

```kotlin
// 每 300~500ms 一次
val snap = masque.snapshot()
when (snap.phase) {
    MasqueChannel.Phase.CONNECTED -> { /* 再做一次隧道内 TLS 探活，见 NetworkProbe */ }
    MasqueChannel.Phase.ERROR     -> { /* 通道失败：回退 WG，或整体报错 */ }
    else -> Unit
}
masque.pumpLogs()   // 把引擎日志搬进日志面板
```

### 2.3 断开

```kotlin
masque.stop()            // 先停引擎
pfd.close()              // 再关自己的 TUN fd
```

顺序不能反：先关 TUN 会让引擎的读线程报错退出，日志里会多一条无意义的“tun closed”。

## 3. 首次使用要注册

MASQUE 要求的密钥类型是 `secp256r1`，和 WG 的 `curve25519` 不能共用一台设备，
所以引擎会**独立注册一台设备**并自己做密钥登记：

```kotlin
// IO 线程调用，约 1~3 秒
val json = GoEngine.register()
if (json.startsWith("ERR: ")) { /* 网络问题或风控，稍后重试 */ }
else settings.masqueProfile = json
```

注册结果里包含设备 id/token/ECDSA 私钥/入口证书公钥/分配到的 v4 & v6 地址。
失败重试不要频繁（同一 IP 短时间内反复注册会被 Cloudflare 挡），建议间隔 ≥ 30 秒。

## 4. 端口与入口的真实约束

| 项目 | 是否可调 | 说明 |
| --- | --- | --- |
| H3 目标端口 | 否 | Cloudflare 侧固定 UDP 443 |
| H2 目标端口 | 否 | Cloudflare 侧固定 TCP 443 |
| 本地出口端口 | 是 | 由内核随机分配，不固定 |
| H3 入口 IP | 是（有限） | 实测 `162.159.198.1`、`162.159.198.2` 可用；`192.1/193.1/193.10/195.1` 的 443 不是 MASQUE 门 |
| H2 入口 IP | 是（单个） | 只有 `162.159.198.2` 通过 |
| 记忆上次成功入口 | 是 | `nativeLastGood()` 返回，写进设置后下次作为首选 |

WG 通道的端口扫描（2408/500/1701/4500/443）不受影响，仍在原有 `WarpEndpoints` 里。

## 5. 排障

引擎所有日志同时写 logcat，tag = `LumenGo`：

```bash
adb logcat -s LumenGo
```

常见错误：

- `tls handshake failure`：入口 IP 不对（不是 MASQUE 门），或该 IP 在当前网络被拦。
- `access denied`：密钥没登记成功，重新 `register()`。
- `connect-ip(h2) ... EOF`：H2 的 SNI 必须是 `cloudflareaccess.com`，用 `consumer-masque.*` 会被 reset（引擎已处理）。
- `所有入口均不可用`：H3+H2 都没通，按设计应回退 WG，而不是一直重试。
