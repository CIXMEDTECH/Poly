package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

func parts(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(",，\n\r\t ", r) })
}
func oneOf(s string, opts ...string) bool { return slices.Contains(opts, s) }
func fallback(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
func (n Node) keySize() int {
	if n.Method == "2022-blake3-aes-128-gcm" {
		return 16
	}
	return 32
}

func keyPair(key string, enc *base64.Encoding) (string, string, error) {
	curve := ecdh.X25519()
	var private *ecdh.PrivateKey
	var err error
	if key == "" {
		private, err = curve.GenerateKey(rand.Reader)
	} else {
		b, e := enc.DecodeString(key)
		if e != nil || len(b) != 32 || slices.Equal(b, make([]byte, 32)) {
			return "", "", errors.New("需要 32 字节 X25519 私钥")
		}
		private, err = curve.NewPrivateKey(b)
	}
	if err != nil {
		return "", "", err
	}
	return enc.EncodeToString(private.Bytes()), enc.EncodeToString(private.PublicKey().Bytes()), nil
}
func (n *Node) options() error {
	p := n.Protocol
	n.Address = strings.TrimSpace(n.Address)
	n.Listen = strings.TrimSpace(n.Listen)
	if p == "naive" {
		n.Address = ""
	}
	if local(p) {
		n.Address = ""
		n.Listen = ""
	}
	if n.Address != "" && !validHost(n.Address) || n.Listen != "" && net.ParseIP(n.Listen) == nil {
		return errors.New("节点地址或监听 IP 无效")
	}
	if strings.ContainsAny(n.Host+n.Path+n.ALPN+n.Username+n.Obfs, "\r\n\x00") {
		return errors.New("参数不能包含换行或空字符")
	}
	if !streamProtocol(p) {
		n.Security = ""
	}
	if n.needsCert() {
		if n.SNI != "" && !validHost(n.SNI) {
			return errors.New("请输入有效的 TLS 服务器名称")
		}
		if !oneOf(n.TLSMin, "", "1.2", "1.3") || !oneOf(n.TLSMax, "", "1.2", "1.3") || n.TLSMin == "1.3" && n.TLSMax == "1.2" || udpOnly(p) && n.TLSMax == "1.2" {
			return errors.New("请检查 TLS 最低与最高版本，QUIC 需要 TLS 1.3")
		}
		if n.ALPN != "" {
			n.ALPN = strings.Join(parts(n.ALPN), ",")
		}
	} else {
		n.ALPN = ""
		n.TLSMin = ""
		n.TLSMax = ""
		if n.Security != "reality" {
			n.SNI = ""
		}
	}
	if p != "hysteria2" {
		n.Obfs = ""
	}
	if p != "wireguard" && n.Security != "reality" {
		n.PrivateKey = ""
		n.PublicKey = ""
		n.Target = ""
		n.ShortID = ""
	}
	if p == "wireguard" {
		n.Security = ""
		n.Transport = "udp"
		var err error
		n.PrivateKey, n.PublicKey, err = keyPair(n.PrivateKey, base64.StdEncoding)
		if err != nil {
			return err
		}
		n.Secret, _, err = keyPair(n.Secret, base64.StdEncoding)
		if err != nil {
			return err
		}
		if n.PrivateKey == n.Secret {
			return errors.New("WireGuard 客户端与服务端私钥不能相同")
		}
		n.PeerIP = fallback(n.PeerIP, "10.66.66.2")
		if net.ParseIP(n.PeerIP).To4() == nil {
			return errors.New("WireGuard 客户端地址需为 IPv4")
		}
		if n.MTU == 0 {
			n.MTU = 1420
		}
		if n.MTU < 576 || n.MTU > 9000 {
			return errors.New("MTU 范围为 576–9000")
		}
		return nil
	}
	if streamProtocol(p) {
		return n.streamOptions()
	}
	n.Security = ""
	n.PrivateKey = ""
	n.PublicKey = ""
	n.Transport = "tcp"
	if udpOnly(p) {
		n.Transport = "quic"
	}
	if local(p) || p == "naive" {
		n.Username = fallback(n.Username, "poly")
		if strings.Contains(n.Username, ":") {
			return errors.New("用户名不能包含冒号")
		}
	}
	switch p {
	case "shadowsocks":
		n.Method = fallback(n.Method, "aes-128-gcm")
		if !oneOf(n.Method, "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305") {
			return errors.New("不支持的 Shadowsocks 加密方式")
		}
	case "ss2022":
		n.Method = fallback(n.Method, "2022-blake3-aes-128-gcm")
		if !oneOf(n.Method, "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305") {
			return errors.New("不支持的 SS 2022 加密方式")
		}
	case "tuic":
		n.ClientID = fallback(n.ClientID, n.ID)
		if _, err := uuid.Parse(n.ClientID); err != nil {
			return errors.New("TUIC UUID 无效")
		}
		n.Congestion = fallback(n.Congestion, "cubic")
		if !oneOf(n.Congestion, "cubic", "new_reno", "bbr") {
			return errors.New("TUIC 拥塞算法无效")
		}
	case "hysteria", "hysteria2":
		if p == "hysteria" && n.Up == 0 && n.Down == 0 {
			n.Up = 100
			n.Down = 100
		}
		if n.Up < 0 || n.Down < 0 || n.Up > 1000000 || n.Down > 1000000 || (n.Up == 0) != (n.Down == 0) {
			return errors.New("请同时设置上行和下行速率，单位 Mbps")
		}
	}
	return nil
}
func (n *Node) streamOptions() error {
	n.Security = fallback(n.Security, "tls")
	if n.KeepAlive < 0 || n.KeepAlive > 86400 {
		return errors.New("TCP 保活间隔应为 0–86400 秒")
	}
	if !oneOf(n.Fingerprint, "", "chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized") {
		return errors.New("不支持的客户端指纹")
	}
	n.Transport = fallback(n.Transport, "tcp")
	switch n.Transport {
	case "tcp":
		n.Path = ""
		n.Host = ""
	case "grpc":
		n.Path = fallback(n.Path, "poly")
	case "ws", "httpupgrade", "xhttp":
		n.Path = fallback(n.Path, "/")
		if !strings.HasPrefix(n.Path, "/") || strings.Contains(n.Path, " ") {
			return errors.New("路径应以 / 开头且不含空格")
		}
	default:
		return errors.New("传输方式无效")
	}
	if n.Transport == "xhttp" {
		n.Mode = fallback(n.Mode, "auto")
		if !oneOf(n.Mode, "auto", "packet-up", "stream-up", "stream-one") {
			return errors.New("XHTTP 模式无效")
		}
	}
	if n.Flow != "" && (n.Flow != "xtls-rprx-vision" || n.Protocol != "vless" || n.Transport != "tcp" || n.Security == "none") {
		return errors.New("Vision 仅适用于 VLESS TCP + TLS 或 REALITY")
	}
	switch n.Security {
	case "tls", "none":
		return nil
	case "reality":
		if !oneOf(n.Transport, "tcp", "grpc", "xhttp") {
			return errors.New("REALITY 请选择 TCP、gRPC 或 XHTTP")
		}
	default:
		return errors.New("安全层无效")
	}
	names := parts(n.SNI)
	if len(names) == 0 {
		return errors.New("请填写 REALITY SNI 域名")
	}
	for _, h := range names {
		if !validHost(h) || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
			return errors.New("SNI 应为完整域名")
		}
	}
	n.SNI = strings.Join(names, ",")
	n.Target = fallback(strings.TrimSpace(n.Target), names[0]+":443")
	host, port, err := net.SplitHostPort(n.Target)
	number, e := strconv.Atoi(port)
	if err != nil || e != nil || number < 1 || number > 65535 || !validHost(host) {
		return errors.New("REALITY 目标格式为 域名:端口")
	}
	n.Fingerprint = fallback(n.Fingerprint, "chrome")
	if n.ShortID == "" {
		n.ShortID = random(8)
	}
	ids := parts(n.ShortID)
	if len(ids) == 0 {
		return errors.New("缺少 Short ID")
	}
	for _, id := range ids {
		if _, err := hex.DecodeString(id); err != nil || len(id) > 16 {
			return errors.New("Short ID 应为 2–16 位偶数长度十六进制")
		}
	}
	n.ShortID = strings.Join(ids, ",")
	n.PrivateKey, n.PublicKey, err = keyPair(n.PrivateKey, base64.RawURLEncoding)
	return err
}

func (n Node) xray(c Config) M {
	in := M{"tag": n.ID, "listen": n.listen(c), "port": n.Port, "protocol": n.Protocol}
	switch n.Protocol {
	case "socks", "http":
		settings := M{"accounts": []M{{"user": n.Username, "pass": n.Secret}}}
		if n.Protocol == "socks" {
			settings["auth"] = "password"
			settings["udp"] = true
		}
		in["settings"] = settings
		return in
	case "shadowsocks", "ss2022":
		in["protocol"] = "shadowsocks"
		in["settings"] = M{"method": n.Method, "password": n.Secret, "network": "tcp,udp"}
		return in
	}
	if n.Protocol == "wireguard" {
		_, pub, _ := keyPair(n.Secret, base64.StdEncoding)
		in["settings"] = M{"secretKey": n.PrivateKey, "mtu": n.MTU, "noKernelTun": true, "peers": []M{{"publicKey": pub, "allowedIPs": []string{n.PeerIP + "/32"}}}}
		return in
	}
	client := M{"id": n.Secret}
	settings := M{"clients": []M{client}}
	if n.Protocol == "vless" {
		client["flow"] = n.Flow
		settings["decryption"] = "none"
	}
	if n.Protocol == "trojan" {
		settings["clients"] = []M{{"password": n.Secret}}
	}
	stream := M{"network": n.Transport, "security": n.Security}
	switch n.Security {
	case "reality":
		stream["realitySettings"] = M{"target": n.Target, "serverNames": parts(n.SNI), "shortIds": parts(n.ShortID), "privateKey": n.PrivateKey}
	case "tls":
		cert := c.certificate(n.Cert)
		tls := M{"certificates": []M{{"certificate": partsPEM(cert.PEM), "key": partsPEM(cert.Key)}}}
		if n.ALPN != "" {
			tls["alpn"] = parts(n.ALPN)
		}
		if n.TLSMin != "" {
			tls["minVersion"] = n.TLSMin
		}
		if n.TLSMax != "" {
			tls["maxVersion"] = n.TLSMax
		}
		if n.RejectUnknown {
			tls["rejectUnknownSni"] = true
		}
		stream["tlsSettings"] = tls
	}
	switch n.Transport {
	case "ws", "httpupgrade", "xhttp":
		t := M{"path": n.Path}
		if n.Host != "" {
			t["host"] = n.Host
		}
		if n.Transport == "xhttp" {
			t["mode"] = n.Mode
		}
		stream[n.Transport+"Settings"] = t
	case "grpc":
		stream["grpcSettings"] = M{"serviceName": n.Path, "authority": n.Host}
	}
	if n.FastOpen || n.KeepAlive > 0 {
		opts := M{}
		if n.FastOpen {
			opts["tcpFastOpen"] = true
		}
		if n.KeepAlive > 0 {
			opts["tcpKeepAliveInterval"] = n.KeepAlive
		}
		stream["sockopt"] = opts
	}
	if n.Sniff || c.Network.BlockBT || c.Network.Sniff {
		in["sniffing"] = M{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": n.RouteOnly || !n.Sniff}
	}
	in["streamSettings"] = stream
	in["settings"] = settings
	return in
}
func partsPEM(s string) []string { return strings.Split(strings.TrimSpace(s), "\n") }

// New values exist only in the draft until the administrator saves.
func generate(n Node, field string) (M, error) {
	switch field {
	case "ShortID":
		return M{field: random(8)}, nil
	case "Obfs":
		return M{field: random(16), "ClearObfs": false}, nil
	case "ClientID":
		return M{field: uuid.NewString()}, nil
	case "Secret":
		if oneOf(n.Protocol, "vless", "vmess") {
			return M{field: uuid.NewString()}, nil
		}
		if n.Protocol == "ss2022" {
			if n.Method == "" {
				n.Method = "2022-blake3-aes-128-gcm"
			}
			b := make([]byte, n.keySize())
			rand.Read(b)
			return M{field: base64.StdEncoding.EncodeToString(b)}, nil
		}
		if n.Protocol == "wireguard" {
			key, _, err := keyPair("", base64.StdEncoding)
			return M{field: key}, err
		}
		return M{field: random(16)}, nil
	case "PrivateKey":
		enc := base64.RawURLEncoding
		if n.Protocol == "wireguard" {
			enc = base64.StdEncoding
		}
		key, pub, err := keyPair("", enc)
		return M{field: key, "PublicKey": pub, "Rotate": false}, err
	}
	return nil, errors.New("该字段不支持自动生成")
}
