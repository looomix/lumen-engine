# Lumen MASQUE 引擎

给 Lumen Android 客户端内嵌的 Go 网络引擎：**MASQUE-H3（QUIC/UDP 443）** + **MASQUE-H2（TLS/TCP 443）**，
与原有的 WG（wireguard-go）通道并列，构成三条隧道。

产物是 `liblumenengine.so`（arm64-v8a / armeabi-v7a / x86_64），通过 7 个 JNI 方法对上提供服务。
接入方式见 [docs/INTEGRATION.md](docs/INTEGRATION.md)。

## 为什么是这套设计

- **TUN fd 只 dup 不持有**：隧道层反复重连/换协议时关掉的是自己的副本，
  VpnService 的 TUN 本体不受影响。这解决了 1.4.2 阶段真机上「换端点必然被系统回收服务」的问题。
- **H3 → H2 在同一块 TUN 内降级**：两种协议只是换一条传输，不需要重建 TUN，
  因此降级不会让界面闪回断开。
- **不做 JNI 回调**：状态和日志都靠轮询拉取，Go 侧不缓存 jclass、不 Attach 线程，
  没有引用表泄漏，也没有线程亲和问题。
- **H2 的 SNI 修正**：Cloudflare 的 H2 门只接受 `cloudflareaccess.com` 作为 SNI，
  用 `consumer-masque.*` 会被直接 reset（这是实测结果，不是推测）。

## 已验证（真实网络，非模拟）

| 项 | 结果 |
| --- | --- |
| 设备注册 + MASQUE 密钥登记（secp256r1） | 通过，返回 v4/v6 地址 |
| H3 建连 `162.159.198.1:443` | 通过 |
| H3 建连 `162.159.198.2:443` | 通过 |
| H2 建连 `162.159.198.2:443` | 通过（SNI = cloudflareaccess.com） |
| H3 隧道内数据面（TCP SYN → 收到 SYN-ACK） | 通过 |
| H2 隧道内数据面（TCP SYN → 收到 SYN-ACK） | 通过 |

「握手通但数据不通」是这套协议最常见的失败形态，所以验收判据不是 CONNECT 返回 200，
而是在隧道里发一个真实 TCP SYN 并收到 SYN-ACK。复现命令：

```bash
LUMEN_LIVE=1 go test ./engine -run TestLiveTunnel -v -timeout 120s
LUMEN_LIVE=1 LUMEN_SCAN=1 go test ./engine -run TestLiveScan -v -timeout 180s
```

`TestLiveScan` 会逐个拨测候选入口，用来确认内置入口池；当前结论是
`162.159.192.1 / 193.1 / 193.10 / 195.1` 的 443 不是 MASQUE 门（握手直接失败），
只有 `198.1`、`198.2` 可用（H2 仅 `198.2`）。

## 目录

```
engine/            引擎实现（注册、TLS 钉扎、H3/H2 拨号、双向包泵、TUN 适配）
jni.go             7 个 JNI 入口
jni_helpers.c      JNI 字符串编解码垫片（不回调 Java）
android/jniLibs/   预编译的三份 .so
android/.../core   Kotlin 桥（GoEngine / MasqueTransport）
scripts/           NDK 交叉编译脚本
```

## 编译

```bash
ANDROID_NDK_HOME=/path/to/android-ndk-r27 ./scripts/build-android.sh
```

Go 1.26+（quic-go v0.60 / connect-ip-go 需要），依赖全部走公开模块。

## 许可与来源

MASQUE 协议实现依赖 [connect-ip-go](https://github.com/Diniboy1123/connect-ip-go)（MIT）
与 [quic-go](https://github.com/quic-go/quic-go)（MIT）。WARP 私有 API 常量与协议行为参考
[usque](https://github.com/Diniboy1123/usque)（MIT）。

## 已知限制

- Cloudflare 的 MASQUE 门端口固定 443（H3=UDP / H2=TCP），客户端只能随机化本地出口端口、池化入口 IP，
  不能改目标端口。
- MASQUE 设备与 WG 设备不能共用（密钥类型不同），因此 App 会多持有一份设备档案。
- H2 属于 Cloudflare 的 QUIC 被封时的回退路径，在部分网络下会被中间设备 reset，此时应回退 WG。
