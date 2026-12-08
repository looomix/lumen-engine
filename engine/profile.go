package engine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// Cloudflare WARP 私有 API 常量，取值与官方 Android 客户端（a-6.35-4471）一致。
const (
	apiURL      = "https://api.cloudflareclient.com"
	apiVersion  = "v0a4471"
	connectSNI  = "consumer-masque.cloudflareclient.com"
	connectURI  = "https://cloudflareaccess.com"
	registerMod = "PC"
	registerLoc = "en_US"

	keyTypeWG     = "curve25519"
	tunTypeWG     = "wireguard"
	keyTypeMasque = "secp256r1"
	tunTypeMasque = "masque"
)

var apiHeaders = map[string]string{
	"User-Agent":        "WARP for Android",
	"CF-Client-Version": "a-6.35-4471",
	"Content-Type":      "application/json; charset=UTF-8",
	"Connection":        "Keep-Alive",
}

// Profile 是 MASQUE 通道所需的全部凭据。首次注册后由 Kotlin 侧持久化，
// 之后每次连接直接复用，不再重复注册（同一设备反复注册会被风控）。
//
// 注意：MASQUE 要求账号密钥类型是 secp256r1，与 WG 的 curve25519 不通用，
// 因此 MASQUE 使用独立设备注册，WG 通道仍用原来的 WG 设备，两者互不影响。
type Profile struct {
	DeviceID string `json:"deviceId"`
	Token    string `json:"token"`
	KeySEC1  string `json:"keySec1"` // base64(SEC1 DER)，ECDSA P-256 私钥
	PeerKey  string `json:"peerKey"` // base64(PKIX DER)，MASQUE 入口证书公钥，用于钉扎
	AddrV4   string `json:"addrV4"`
	AddrV6   string `json:"addrV6"`
	LastGood string `json:"lastGood"` // 上次成功的入口，下次优先尝试
}

func (p *Profile) complete() bool {
	return p.DeviceID != "" && p.Token != "" && p.KeySEC1 != "" && p.PeerKey != ""
}

// parseProfile 解析 Kotlin 侧传来的 JSON；空串表示还没有档案。
func parseProfile(raw string) (*Profile, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("缺少 MASQUE 档案，需要先注册")
	}
	var p Profile
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return nil, fmt.Errorf("解析档案失败: %v", err)
	}
	if !p.complete() {
		return nil, errors.New("MASQUE 档案不完整，需要重新注册")
	}
	return &p, nil
}

func (p *Profile) marshal() string {
	b, _ := json.Marshal(p)
	return string(b)
}

type apiPeer struct {
	PublicKey string `json:"public_key"`
}

type apiAccount struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		ClientID  string `json:"client_id"`
		Peers     []apiPeer
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// newTLSConfig 组装 MASQUE 的 mTLS 配置：
//   - 客户端证书由本地 ECDSA 私钥自签（Cloudflare 只校验公钥与已登记的一致）
//   - 服务端证书用注册响应里的 public_key 钉扎，绕过域名校验（SNI 并非入口域名）
func (p *Profile) newTLSConfig() (*tls.Config, error) {
	priv, err := parseECPrivate(p.KeySEC1)
	if err != nil {
		return nil, err
	}
	peer, err := parseECPublic(p.PeerKey)
	if err != nil {
		return nil, err
	}
	certDER, err := selfSignedCert(priv)
	if err != nil {
		return nil, err
	}

	cfg := &tls.Config{
		Certificates:       []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: priv}},
		ServerName:         connectSNI,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("入口未提供证书，拒绝连接")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			got, ok := c.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				return errors.New("入口证书不是 ECDSA，拒绝连接")
			}
			if !got.Equal(peer) {
				return errors.New("入口证书公钥与注册信息不符，可能存在中间人")
			}
			return nil
		},
	}
	return cfg, nil
}

func selfSignedCert(priv *ecdsa.PrivateKey) ([]byte, error) {
	// 与官方客户端一致：只做密钥绑定，不声明用途，有效期一天（每次连接重建）
	return x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, &x509.Certificate{}, &priv.PublicKey, priv)
}

func parseECPrivate(b64 string) (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("私钥 base64 解码失败: %v", err)
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if ec, ok := k.(*ecdsa.PrivateKey); ok {
			return ec, nil
		}
	}
	return nil, errors.New("私钥格式不受支持")
}

// parseECPublic 兼容三种来源：PEM 文本（API 原始返回）、base64(PKIX DER)、未压缩点。
func parseECPublic(raw string) (*ecdsa.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if blk, _ := pem.Decode([]byte(s)); blk != nil {
		s = base64.StdEncoding.EncodeToString(blk.Bytes)
	}
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("入口公钥 base64 解码失败: %v", err)
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		if ec, ok := k.(*ecdsa.PublicKey); ok {
			return ec, nil
		}
		return nil, errors.New("入口公钥不是 ECDSA")
	}
	if len(der) == 65 && der[0] == 4 {
		curve := elliptic.P256()
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(der[1:33]),
			Y:     new(big.Int).SetBytes(der[33:]),
		}, nil
	}
	return nil, errors.New("入口公钥格式不受支持")
}

// register 走两步：先按 WG 身份注册设备（拿 id/token），再把该设备的密钥
// 换成 secp256r1 + masque（官方客户端启用 MASQUE 时做的就是这个动作）。
func register() (*Profile, error) {
	apiClient := &http.Client{Timeout: 20 * time.Second}

	wgPub := make([]byte, 32)
	serial := make([]byte, 8)
	if _, err := rand.Read(wgPub); err != nil {
		return nil, err
	}
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}

	var acct apiAccount
	body := map[string]string{
		"key":           base64.StdEncoding.EncodeToString(wgPub),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		"model":         registerMod,
		"serial_number": hex.EncodeToString(serial),
		"os_version":    "",
		"key_type":      keyTypeWG,
		"tunnel_type":   tunTypeWG,
		"locale":        registerLoc,
	}
	if err := apiCall(apiClient, http.MethodPost, apiURL+"/"+apiVersion+"/reg", body, "", &acct); err != nil {
		return nil, fmt.Errorf("注册失败: %v", err)
	}
	if acct.ID == "" || acct.Token == "" {
		return nil, errors.New("注册响应缺少设备标识")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}

	var enrolled apiAccount
	upd := map[string]string{
		"key":         base64.StdEncoding.EncodeToString(pubDER),
		"key_type":    keyTypeMasque,
		"tunnel_type": tunTypeMasque,
		"name":        "Lumen",
	}
	url := apiURL + "/" + apiVersion + "/reg/" + acct.ID
	if err := apiCall(apiClient, http.MethodPatch, url, upd, acct.Token, &enrolled); err != nil {
		return nil, fmt.Errorf("登记 MASQUE 密钥失败: %v", err)
	}

	if len(enrolled.Config.Peers) == 0 || enrolled.Config.Peers[0].PublicKey == "" {
		return nil, errors.New("登记响应缺少入口公钥")
	}

	p := &Profile{
		DeviceID: acct.ID,
		Token:    acct.Token,
		KeySEC1:  base64.StdEncoding.EncodeToString(privDER),
		PeerKey:  base64.StdEncoding.EncodeToString(mustPKIX(enrolled.Config.Peers[0].PublicKey)),
		AddrV4:   enrolled.Config.Interface.Addresses.V4,
		AddrV6:   enrolled.Config.Interface.Addresses.V6,
	}
	if p.AddrV4 == "" && p.AddrV6 == "" {
		return nil, errors.New("登记响应缺少设备地址")
	}
	logln("register ok: v4=%s v6=%s", p.AddrV4, p.AddrV6)
	return p, nil
}

// mustPKIX 把 API 返回的公钥（PEM 或 base64 DER）统一成 PKIX DER。
func mustPKIX(raw string) []byte {
	if blk, _ := pem.Decode([]byte(strings.TrimSpace(raw))); blk != nil {
		return blk.Bytes
	}
	if der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw)); err == nil {
		return der
	}
	return nil
}

func apiCall(client *http.Client, method, url string, payload any, token string, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	for k, v := range apiHeaders {
		req.Header.Set(k, v)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, apiErrors(data))
	}
	return json.Unmarshal(data, out)
}

// apiErrors 抽取 Cloudflare 错误结构里的 messages，便于定位（如 1001 公钥非法）。
func apiErrors(body []byte) string {
	var e struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &e); err == nil && len(e.Errors) > 0 {
		parts := make([]string, 0, len(e.Errors))
		for _, item := range e.Errors {
			parts = append(parts, fmt.Sprintf("%d %s", item.Code, item.Message))
		}
		return strings.Join(parts, "; ")
	}
	if len(body) > 200 {
		body = body[:200]
	}
	return string(body)
}

// Register 注册一台新的 MASQUE 设备并返回需要持久化的档案 JSON。
func Register() (string, error) {
	p, err := register()
	if err != nil {
		return "", err
	}
	return p.marshal(), nil
}
