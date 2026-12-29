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

const version = "0.1.3"

type M = map[string]any
type Node struct {
	PortEnd, DestinationPort, DestinationEnd int
	Destination                              string
	ID, Name, Protocol, Secret, Cert         string
	Port                                     int
	Enabled                                  bool
	Address, Listen                          string

	Transport, Path, Host, Mode                               string
	Security, SNI, ALPN, TLSMin, TLSMax                       string
	Target, PrivateKey, PublicKey, ShortID, Fingerprint, Flow string
	Sniff, RouteOnly, FastOpen, RejectUnknown                 bool
	KeepAlive                                                 int

	Method, Username, Congestion, Obfs, ClientID, PeerIP string
	Up, Down, MTU                                        int
	HasObfs                                              bool
}
type Certificate struct {
	Managed, Auto, Panel bool
	ID, Domain, PEM, Key string
	Expires              time.Time
}
type Config struct {
	Assignment      map[string]string
	Policy          *Policy
	Box             BoxNetwork
	Network         Network
	Revision        int
	Address, Listen string
	Nodes           []Node
	Certs           []Certificate
}

var cores = []string{"xray", "sing-box"}
var protocols = map[string]string{"tunnel": "xray",
	"wireguard": "xray", "naive": "sing-box", "hysteria": "sing-box", "vless": "xray", "vmess": "xray", "trojan": "xray",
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
func local(p string) bool { return p == "socks" || p == "http" || p == "mixed" }
func (n Node) needsCert() bool {
	return n.Protocol != "tunnel" && !local(n.Protocol) && n.Protocol != "wireguard" && n.Protocol != "shadowsocks" && n.Protocol != "ss2022" && n.Security != "reality" && n.Security != "none"
}
func udpOnly(p string) bool {
	return p == "wireguard" || p == "hysteria" || p == "tuic" || p == "hysteria2"
}
func (n Node) networks() []string {
	if udpOnly(n.Protocol) {
		return []string{"udp"}
	}
	if n.Protocol == "tunnel" {
		return parts(n.Transport)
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
	if n.Listen != "" {
		return n.Listen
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
	domain := c.Domain
	if c.Managed && strings.HasPrefix(domain, "*.") {
		domain = "poly." + domain[2:]
	}
	if !validHost(domain) || leaf.VerifyHostname(domain) != nil {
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
	if p == "tunnel" {
		return n.tunnelOptions()
	}
	if err := n.options(); err != nil {
		return err
	}
	if !n.needsCert() {
		n.Cert = ""
	}
	if n.Secret == "" {
		switch p {
		case "vless", "vmess":
			n.Secret = uuid.NewString()
		case "ss2022":
			b := make([]byte, n.keySize())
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
		if err != nil || len(b) != n.keySize() {
			return fmt.Errorf("SS2022 需要 %d 字节的 Base64 密钥", n.keySize())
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
	if err := c.compatibility(); err != nil {
		return err
	}
	if err := c.Box.validate(c); err != nil {
		return err
	}
	if err := c.Network.validate(c, panelPort); err != nil {
		return err
	}
	used := map[string]string{fmt.Sprintf("tcp/%d", panelPort): "Poly"}
	if c.Network.monitored() {
		used[fmt.Sprintf("tcp/%d", c.Network.port())] = "Xray 统计"
	}
	for i := range c.Nodes {
		n := &c.Nodes[i]
		if e := n.normalize(); e != nil {
			return e
		}
		if n.Cert != "" {
			cert := c.certificate(n.Cert)
			if cert == nil {
				return errors.New("证书仍被节点引用")
			}
			if n.SNI == "" && strings.HasPrefix(cert.Domain, "*.") {
				return errors.New("通配符证书请填写实际子域名作为 SNI")
			}
			if n.SNI != "" {
				pair, err := tls.X509KeyPair([]byte(cert.PEM), []byte(cert.Key))
				if err != nil || pair.Leaf.VerifyHostname(n.SNI) != nil {
					return errors.New("节点 SNI 与证书不匹配")
				}
			}
		}
		if !n.Enabled {
			continue
		}
		if n.needsCert() {
			cert := c.certificate(n.Cert)
			if cert == nil {
				return fmt.Errorf("%s 需要 TLS 证书，请选择或导入证书", n.Name)
			}
			if e := cert.check(); e != nil {
				return e
			}
		}
		for _, n := range n.listeners() {
			for _, network := range n.networks() {
				k := fmt.Sprintf("%s/%d", network, n.Port)
				if old := used[k]; old != "" {
					return fmt.Errorf("%s 已由 %s 使用", k, old)
				}
				used[k] = n.Name
			}
		}
	}
	return c.checkLoops()
}
func (n Node) endpoint(c Config) string {
	if local(n.Protocol) {
		return "127.0.0.1"
	}
	if n.Address != "" {
		return n.Address
	}
	if cert := c.certificate(n.Cert); cert != nil {
		return fallback(n.SNI, cert.Domain)
	}
	return c.Address
}
func (n Node) inbound(c Config) M {
	p := n.Protocol
	cert := c.certificate(n.Cert)
	if p == "tunnel" {
		return n.tunnelInbound(c)
	}
	if c.core(p) == "xray" {
		return n.xray(c)
	}
	in := M{"tag": n.ID, "listen": n.listen(c), "listen_port": n.Port, "type": p}
	user := M{"password": n.Secret}
	switch p {
	case "vless", "vmess", "trojan":
		n.boxStream(in)
	case "ss2022", "shadowsocks":
		in["type"] = "shadowsocks"
		in["method"] = n.Method
		in["password"] = n.Secret
	default:
		if p == "tuic" {
			user["uuid"] = n.ClientID
			in["congestion_control"] = n.Congestion
		}
		if p == "hysteria" {
			user = M{"auth_str": n.Secret}
			in["up_mbps"] = n.Up
			in["down_mbps"] = n.Down
		}
		if p == "hysteria2" {
			if n.Up > 0 {
				in["up_mbps"] = n.Up
				in["down_mbps"] = n.Down
			}
			if n.Obfs != "" {
				in["obfs"] = M{"type": "salamander", "password": n.Obfs}
			}
		}
		if local(p) || p == "naive" {
			user["username"] = n.Username
		}
		in["users"] = []M{user}
	}
	if cert != nil {
		boxTLS := M{"enabled": true, "certificate": strings.Split(strings.TrimSpace(cert.PEM), "\n"), "key": strings.Split(strings.TrimSpace(cert.Key), "\n")}
		if n.TLSMin != "" {
			boxTLS["min_version"] = n.TLSMin
		}
		if n.TLSMax != "" {
			boxTLS["max_version"] = n.TLSMax
		}
		if n.ALPN != "" {
			boxTLS["alpn"] = parts(n.ALPN)
		} else if udpOnly(p) {
			boxTLS["alpn"] = []string{"h3"}
		}
		in["tls"] = boxTLS
	}
	return in
}
