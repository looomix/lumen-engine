package engine

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// KeyPairBase64 生成一对 X25519 密钥（WireGuard 用的就是这套曲线），
// 返回 "私钥base64|公钥base64"。
//
// 为什么放在引擎里：Kotlin 侧原来用 wireguard-android 的 KeyPair 类，
// 那个类随 libwg-go 一起被删掉了（两套 Go 运行时不能共存），
// 而 Android 自带的 JCE 在 API 33 之前没有 X25519。
func KeyPairBase64() (string, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", errors.New("生成 X25519 密钥失败: " + err.Error())
	}
	pub := priv.PublicKey().Bytes()
	return base64.StdEncoding.EncodeToString(priv.Bytes()) + "|" +
		base64.StdEncoding.EncodeToString(pub), nil
}
