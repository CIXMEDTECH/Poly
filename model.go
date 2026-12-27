package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const version = "0.1.0"

type M = map[string]any
type Node struct {
	ID, Name, Protocol, Secret, Cert, Transport, Path string
	Port                                              int
	Enabled                                           bool
}
type Certificate struct {
	ID, Domain, PEM, Key string
	Expires              time.Time
}
type Config struct {
	Revision        int
	Address, Listen string
	Nodes           []Node
	Certs           []Certificate
}

var cores = []string{"xray", "sing-box"}
var protocols = map[string]string{
	"vless": "xray", "vmess": "xray", "trojan": "xray",
	"shadowsocks": "sing-box", "ss2022": "sing-box", "hysteria2": "sing-box", "tuic": "sing-box", "anytls": "sing-box",
	"socks": "sing-box", "http": "sing-box", "mixed": "sing-box",
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func local(p string) bool     { return p == "socks" || p == "http" || p == "mixed" }
func needsCert(p string) bool { return !local(p) && p != "shadowsocks" && p != "ss2022" }
func udpOnly(p string) bool   { return p == "tuic" || p == "hysteria2" }
func (n Node) networks() []string {
	if udpOnly(n.Protocol) {
		return []string{"udp"}
	}
	switch n.Protocol {
	case "shadowsocks", "ss2022":
		return []string{"tcp", "udp"}
	}
	return []string{"tcp"}
}
func (n Node) listen(c Config) string {
	if local(n.Protocol) {
		return "127.0.0.1"
	}
	return c.Listen
}

var hostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !hostname.MatchString(part) {
			return false
		}
	}
	return true
}
func (c Config) certificate(id string) *Certificate {
	for i := range c.Certs {
		if c.Certs[i].ID == id {
			return &c.Certs[i]
		}
	}
	return nil
}
func (c *Certificate) check() error {
	pair, e := tls.X509KeyPair([]byte(c.PEM), []byte(c.Key))
	if e != nil {
		return errors.New("证书或私钥无效，请核对 PEM 格式和配对关系")
	}
	leaf := pair.Leaf
	if !validHost(c.Domain) || leaf.VerifyHostname(c.Domain) != nil {
		return errors.New("证书不包含填写的域名或 IP")
	}
	if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("证书未生效或已过期")
	}
	c.Expires = leaf.NotAfter
	return nil
}
func (n *Node) normalize() error {
	p := n.Protocol
	if protocols[p] == "" {
		return errors.New("不支持的协议")
	}
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" {
		n.Name = strings.ToUpper(p) + " · " + strconv.Itoa(n.Port)
	}
	if len(n.Name) > 120 || strings.ContainsAny(n.Name, "\n\r") {
		return errors.New("名称过长或包含换行")
	}
	if n.Port < 1 || n.Port > 65535 {
		return errors.New("端口应为 1–65535")
	}
	if protocols[p] == "xray" && n.Transport == "ws" {
		if n.Path == "" {
			n.Path = "/"
		}
		if !strings.HasPrefix(n.Path, "/") || strings.ContainsAny(n.Path, " \n\r") {
			return errors.New("WebSocket 路径应以 / 开头且不包含空格")
		}
	} else {
		n.Transport = "tcp"
		n.Path = ""
	}
	if udpOnly(p) {
		n.Transport = "quic"
	}
	if !needsCert(p) {
		n.Cert = ""
	}
	if n.Secret == "" {
		switch p {
		case "vless", "vmess":
			n.Secret = uuid.NewString()
		case "ss2022":
			b := make([]byte, 16)
			rand.Read(b)
			n.Secret = base64.StdEncoding.EncodeToString(b)
		default:
			n.Secret = random(16)
		}
	}
	if p == "vless" || p == "vmess" {
		id, err := uuid.Parse(n.Secret)
		if err != nil {
			return errors.New("请填写有效的 UUID")
		}
		n.Secret = id.String()
	}
	if p == "ss2022" {
		b, err := base64.StdEncoding.DecodeString(n.Secret)
		if err != nil || len(b) != 16 {
			return errors.New("SS2022 需要 16 字节的 Base64 密钥")
		}
	}
	if len(n.Secret) < 12 || len(n.Secret) > 128 || strings.ContainsAny(n.Secret, "\r\n") {
		return errors.New("密码需为 12–128 字节，或留空自动生成")
	}
	return nil
}
func (c Config) validate(panelPort int) error {
	if net.ParseIP(c.Listen) == nil {
		return errors.New("监听地址必须是 IP")
	}
	if c.Address != "" && !validHost(c.Address) {
		return errors.New("地址请填写域名或 IP，不带协议及端口")
	}
	used := map[string]string{fmt.Sprintf("tcp/%d", panelPort): "Poly"}
	for i := range c.Nodes {
		n := &c.Nodes[i]
		if e := n.normalize(); e != nil {
			return e
		}
		if n.Cert != "" && c.certificate(n.Cert) == nil {
			return errors.New("证书仍被节点引用")
		}
		if !n.Enabled {
			continue
		}
		if needsCert(n.Protocol) {
			cert := c.certificate(n.Cert)
			if cert == nil {
				return fmt.Errorf("%s 需要 TLS 证书，可先保存为停用", n.Name)
			}
			if e := cert.check(); e != nil {
				return e
			}
		} else if c.Address == "" && !local(n.Protocol) {
			return errors.New("请先在网络页面设置服务器地址")
		}
		for _, network := range n.networks() {
			k := fmt.Sprintf("%s/%d", network, n.Port)
			if old := used[k]; old != "" {
				return fmt.Errorf("%s 已由 %s 使用", k, old)
			}
			used[k] = n.Name
		}
	}
	return nil
}
func (n Node) endpoint(c Config) string {
	if local(n.Protocol) {
		return "127.0.0.1"
	}
	if cert := c.certificate(n.Cert); cert != nil {
		return cert.Domain
	}
	return c.Address
}
func (n Node) inbound(c Config) M {
	p := n.Protocol
	cert := c.certificate(n.Cert)
	if protocols[p] == "xray" {
		client := M{"id": n.Secret}
		switch p {
		case "vless":
			client["flow"] = ""
		case "trojan":
			client = M{"password": n.Secret}
		}
		settings := M{"clients": []M{client}}
		if p == "vless" {
			settings["decryption"] = "none"
		}
		stream := M{"network": n.Transport, "security": "tls", "tlsSettings": M{"certificates": []M{{"certificate": strings.Split(strings.TrimSpace(cert.PEM), "\n"), "key": strings.Split(strings.TrimSpace(cert.Key), "\n")}}}}
		if n.Transport == "ws" {
			stream["wsSettings"] = M{"path": n.Path}
		}
		return M{"tag": n.ID, "listen": n.listen(c), "port": n.Port, "protocol": p, "settings": settings, "streamSettings": stream}
	}
	in := M{"tag": n.ID, "listen": n.listen(c), "listen_port": n.Port, "type": p}
	user := M{"password": n.Secret}
	switch p {
	case "ss2022", "shadowsocks":
		in["type"] = "shadowsocks"
		in["method"] = "aes-128-gcm"
		if p == "ss2022" {
			in["method"] = "2022-blake3-aes-128-gcm"
		}
		in["password"] = n.Secret
	default:
		if p == "tuic" {
			user["uuid"] = n.ID
		}
		if local(p) {
			user["username"] = "poly"
		}
		in["users"] = []M{user}
	}
	if cert != nil {
		boxTLS := M{"enabled": true, "certificate": strings.Split(strings.TrimSpace(cert.PEM), "\n"), "key": strings.Split(strings.TrimSpace(cert.Key), "\n")}
		if p == "tuic" {
			boxTLS["alpn"] = []string{"h3"}
		}
		in["tls"] = boxTLS
	}
	return in
}
