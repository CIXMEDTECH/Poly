package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Network struct {
	Freedom, Strategy, Log, ProbeURL, DNSStrategy, Hosts                       string
	Stats, BlockPrivate, BlockBT, Sniff, DisableCache, DisableFallback, Access bool
	MetricsPort, Interval, Idle, Handshake                                     int
	Rules                                                                      []Rule
	Outbounds                                                                  []Outbound
	Balancers                                                                  []Balancer
	DNS                                                                        []Resolver
}
type Rule struct {
	Scope                                                                          string
	Exclude                                                                        []string
	Sets                                                                           string
	Name, Source, Network, Domain, IP, Port, Protocol, Inbound, Target, SourcePort string
	Disabled                                                                       bool
}
type Outbound struct {
	Scope                                                                       string
	Security, Flow, ShortID, Fingerprint                                        string
	Tag, Protocol, Address, Username, Password, Method, PublicKey, LocalIP, SNI string
	Port                                                                        int
}
type Balancer struct{ Tag, Members, Strategy, Fallback string }
type Resolver struct {
	Address, Domains, Strategy, Expected string
	Port                                 int
	SkipFallback                         bool
}

var tagRE = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func (w Network) port() int {
	if w.MetricsPort == 0 {
		return 39109
	}
	return w.MetricsPort
}
func (w Network) metrics() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(w.port())) }
func (w Network) monitored() bool { return w.Stats || w.ProbeURL != "" }
func validDNS(s string) bool      { return oneOf(s, "", "UseIP", "UseIPv4", "UseIPv6") }
func validPorts(s string) bool {
	if s == "" {
		return true
	}
	for _, v := range strings.Split(s, ",") {
		a, b, ok := strings.Cut(v, "-")
		lo, e := strconv.Atoi(a)
		if e != nil || lo < 1 || lo > 65535 {
			return false
		}
		if ok {
			hi, e := strconv.Atoi(b)
			if e != nil || hi < lo || hi > 65535 {
				return false
			}
		}
	}
	return true
}

var privateRanges = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}

func expandIPs(s string) string {
	return strings.ReplaceAll(s, "geoip:private", strings.Join(privateRanges, ","))
}

var geoTag = regexp.MustCompile(`^(geoip|geosite):[a-zA-Z0-9_!@.-]+$`)

func validXrayIPs(s string) bool {
	for _, item := range parts(s) {
		if !(strings.HasPrefix(item, "geoip:") && geoTag.MatchString(item)) && !validIPs(item) {
			return false
		}
	}
	return true
}
func validIPs(s string) bool {
	for _, v := range parts(s) {
		if net.ParseIP(v) == nil {
			if _, _, err := net.ParseCIDR(v); err != nil {
				return false
			}
		}
	}
	return true
}
func (w Network) validate(c Config, panelPort int) error {
	if !oneOf(w.Freedom, "", "AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6") || !oneOf(w.Strategy, "", "AsIs", "IPIfNonMatch", "IPOnDemand") || !oneOf(w.Log, "", "none", "error", "warning", "info", "debug") || !validDNS(w.DNSStrategy) {
		return errors.New("网络策略或日志等级无效")
	}
	if w.Idle < 0 || w.Handshake < 0 || w.Idle > 86400 || w.Handshake > 600 {
		return errors.New("超时设置超出范围")
	}
	if w.monitored() {
		if w.port() < 1024 || w.port() > 65535 || w.port() == panelPort {
			return errors.New("统计端口应在 1024–65535 内且不与面板冲突")
		}
		for _, n := range c.Nodes {
			if n.Enabled && n.Port <= w.port() && w.port() <= n.lastPort() && oneOf("tcp", n.networks()...) {
				return fmt.Errorf("统计端口 TCP/%d 与节点 %s 冲突", w.port(), n.Name)
			}
		}
	}
	if w.ProbeURL != "" {
		u, err := url.Parse(w.ProbeURL)
		if err != nil || u.Scheme != "https" || u.User != nil || !validHost(u.Hostname()) || w.Interval != 0 && (w.Interval < 10 || w.Interval > 86400) {
			return errors.New("出站测试需要 HTTPS URL 和 10–86400 秒间隔")
		}
	}
	tags := map[string]bool{"direct": true, "blocked": true}
	for _, o := range w.Outbounds {
		if !tagRE.MatchString(o.Tag) || tags[o.Tag] {
			return fmt.Errorf("出站标签无效或重复：%s", o.Tag)
		}
		tags[o.Tag] = true
		if !validHost(o.Address) || o.Port < 1 || o.Port > 65535 {
			return fmt.Errorf("出站 %s 地址或端口无效", o.Tag)
		}
		switch o.Protocol {
		case "http", "socks":
			if (o.Username == "") != (o.Password == "") {
				return errors.New("代理用户名和密码须成对填写")
			}
		case "vless":
			if _, err := uuid.Parse(o.Password); err != nil || !oneOf(o.Security, "", "tls", "reality") || !oneOf(o.Flow, "", "xtls-rprx-vision") || o.SNI != "" && !validHost(o.SNI) {
				return errors.New("请检查 VLESS 出站 UUID、安全层与 SNI")
			}
			if o.Security == "reality" {
				key, err := base64.RawURLEncoding.DecodeString(o.PublicKey)
				if err != nil || len(key) != 32 || o.SNI == "" {
					return errors.New("REALITY 出站需要 SNI 和有效公钥")
				}
				if _, err := hex.DecodeString(o.ShortID); err != nil || len(o.ShortID) > 16 {
					return errors.New("REALITY 出站 Short ID 无效")
				}
			}
		case "trojan":
			if o.Password == "" || o.SNI != "" && !validHost(o.SNI) {
				return errors.New("请检查 Trojan 密码和 SNI")
			}
		case "shadowsocks":
			if o.Password == "" || !oneOf(o.Method, "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305") {
				return errors.New("请检查出站加密方式及密码")
			}
		case "wireguard":
			if o.Password == "" {
				return errors.New("请提供 WireGuard 私钥")
			}
			if _, _, err := keyPair(o.Password, base64.StdEncoding); err != nil {
				return err
			}
			if b, err := base64.StdEncoding.DecodeString(o.PublicKey); err != nil || len(b) != 32 {
				return errors.New("WireGuard 对端公钥无效")
			}
			if o.LocalIP == "" || !validIPs(o.LocalIP) {
				return errors.New("WireGuard 本地地址无效")
			}
		default:
			return errors.New("不支持的出站协议")
		}
	}
	groups := map[string]bool{}
	for _, g := range w.Balancers {
		if !tagRE.MatchString(g.Tag) || tags[g.Tag] || groups[g.Tag] || len(parts(g.Members)) == 0 || !oneOf(g.Strategy, "random", "roundRobin", "leastPing") {
			return errors.New("请检查负载均衡标签、成员和策略")
		}
		if (g.Strategy == "leastPing" || g.Fallback != "") && w.ProbeURL == "" {
			return errors.New("备用出站或最低延迟策略需先开启出站测试")
		}
		for _, m := range parts(g.Members) {
			if !tags[m] || m == "blocked" {
				return fmt.Errorf("无效均衡成员 %s", m)
			}
			for t := range tags {
				if t != m && strings.HasPrefix(t, m) {
					return fmt.Errorf("Xray 按前缀选择成员，%s 与 %s 冲突", m, t)
				}
			}
		}
		if g.Fallback != "" && !tags[g.Fallback] {
			return errors.New("备用出站不存在")
		}
		groups[g.Tag] = true
	}
	for i, r := range w.Rules {
		if !tags[r.Target] && !groups[r.Target] || !oneOf(r.Network, "", "tcp", "udp", "tcp,udp") || !validPorts(r.Port) || !validPorts(r.SourcePort) || !validXrayIPs(r.IP) || !validXrayIPs(r.Source) {
			return fmt.Errorf("规则 %d 的目标、网络、IP 或端口无效", i+1)
		}
		for _, id := range parts(r.Inbound) {
			if !c.hasInbound(id, "xray") {
				return fmt.Errorf("规则 %d 的 Xray 入站已失效", i+1)
			}
		}
		if len(r.render(groups)) < 3 {
			return fmt.Errorf("规则 %d 至少需要一个匹配条件", i+1)
		}
		for _, s := range parts(r.Domain) {
			if strings.HasPrefix(s, "geosite:") && !geoTag.MatchString(s) {
				return errors.New("GeoSite 格式错误，例如 geosite:cn")
			}
			if strings.HasPrefix(s, "regexp:") {
				if _, e := regexp.Compile(strings.TrimPrefix(s, "regexp:")); e != nil {
					return e
				}
			}
		}
	}
	for _, d := range w.DNS {
		u, e := url.Parse(d.Address)
		if !(validHost(d.Address) || e == nil && oneOf(u.Scheme, "https", "https+local", "tcp", "tcp+local", "quic+local") && validHost(u.Hostname())) || d.Port < 0 || d.Port > 65535 || !validDNS(d.Strategy) || !validIPs(d.Expected) {
			return errors.New("请检查 DNS 地址、端口、查询策略和期望 IP")
		}
	}
	_, err := w.hosts()
	return err
}
func (w Network) hosts() (map[string][]string, error) {
	h := map[string][]string{}
	for _, line := range strings.Split(w.Hosts, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, ips, _ := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !validHost(name) || len(parts(ips)) == 0 {
			return nil, errors.New("Hosts 每行填写 域名=IP")
		}
		for _, ip := range parts(ips) {
			if net.ParseIP(ip) == nil {
				return nil, errors.New("Hosts 需要有效 IP")
			}
		}
		h[name] = parts(ips)
	}
	return h, nil
}
func (r Rule) render(groups map[string]bool) M {
	m := M{"type": "field", "outboundTag": r.Target}
	if groups[r.Target] {
		delete(m, "outboundTag")
		m["balancerTag"] = r.Target
	}
	for k, v := range map[string]string{"domain": r.Domain, "ip": expandIPs(r.IP), "sourceIP": expandIPs(r.Source), "protocol": r.Protocol, "inboundTag": r.Inbound} {
		if list := parts(v); len(list) > 0 {
			m[k] = list
		}
	}
	for k, v := range map[string]string{"port": r.Port, "sourcePort": r.SourcePort, "network": r.Network} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}
func (o Outbound) render() M {
	server := M{"address": o.Address, "port": o.Port}
	out := M{"tag": o.Tag, "protocol": o.Protocol, "settings": server}
	switch o.Protocol {
	case "socks", "http":
		if o.Username != "" {
			server["user"], server["pass"] = o.Username, o.Password
		}
	case "vless":
		server["id"] = o.Password
		server["encryption"] = "none"
		server["flow"] = o.Flow
		stream := M{"network": "tcp", "security": fallback(o.Security, "tls")}
		if o.Security == "reality" {
			stream["realitySettings"] = M{"serverName": o.SNI, "password": o.PublicKey, "shortId": o.ShortID, "fingerprint": fallback(o.Fingerprint, "chrome")}
		} else {
			stream["tlsSettings"] = M{"serverName": fallback(o.SNI, o.Address)}
		}
		out["streamSettings"] = stream
	case "trojan":
		server["password"] = o.Password
		out["streamSettings"] = M{"security": "tls", "tlsSettings": M{"serverName": fallback(o.SNI, o.Address)}}
	case "shadowsocks":
		server["method"] = o.Method
		server["password"] = o.Password
	case "wireguard":
		out["settings"] = M{"secretKey": o.Password, "address": parts(o.LocalIP), "noKernelTun": true, "peers": []M{{"publicKey": o.PublicKey, "endpoint": net.JoinHostPort(o.Address, strconv.Itoa(o.Port))}}}
	}
	return out
}

func (w Network) apply(cfg M) {
	outs := []M{{"tag": "direct", "protocol": "freedom", "streamSettings": M{"sockopt": M{"domainStrategy": fallback(w.Freedom, "AsIs")}}}, {"tag": "blocked", "protocol": "blackhole"}}
	subjects := []string{"direct"}
	for _, o := range w.Outbounds {
		outs = append(outs, o.render())
		subjects = append(subjects, o.Tag)
	}
	cfg["outbounds"] = outs
	log := M{"loglevel": fallback(w.Log, "warning")}
	if !w.Access {
		log["access"] = "none"
	}
	cfg["log"] = log
	groups := map[string]bool{}
	var balancers, rules []M
	for _, b := range w.Balancers {
		groups[b.Tag] = true
		balancers = append(balancers, M{"tag": b.Tag, "selector": parts(b.Members), "strategy": M{"type": b.Strategy}, "fallbackTag": b.Fallback})
	}
	if w.BlockPrivate {
		rules = append(rules, M{"type": "field", "ip": privateRanges, "outboundTag": "blocked"})
	}
	if w.BlockBT {
		rules = append(rules, M{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "blocked"})
	}
	for _, r := range w.Rules {
		if !r.Disabled {
			rules = append(rules, r.render(groups))
		}
	}
	route := M{"domainStrategy": fallback(w.Strategy, "AsIs")}
	if len(rules) > 0 {
		route["rules"] = rules
	}
	if len(balancers) > 0 {
		route["balancers"] = balancers
	}
	cfg["routing"] = route
	if len(w.DNS) > 0 || w.Hosts != "" || w.DisableCache || w.DisableFallback || w.DNSStrategy != "" {
		hosts, _ := w.hosts()
		var servers []M
		for _, s := range w.DNS {
			d := M{"address": s.Address, "skipFallback": s.SkipFallback}
			if s.Port > 0 {
				d["port"] = s.Port
			}
			if s.Strategy != "" {
				d["queryStrategy"] = s.Strategy
			}
			if s.Domains != "" {
				d["domains"] = parts(s.Domains)
			}
			if s.Expected != "" {
				d["expectIPs"] = parts(s.Expected)
			}
			servers = append(servers, d)
		}
		cfg["dns"] = M{"hosts": hosts, "servers": servers, "queryStrategy": fallback(w.DNSStrategy, "UseIP"), "disableCache": w.DisableCache, "disableFallback": w.DisableFallback}
	}
	policy := M{}
	level := M{}
	if w.Handshake > 0 {
		level["handshake"] = w.Handshake
	}
	if w.Idle > 0 {
		level["connIdle"] = w.Idle
	}
	if len(level) > 0 {
		policy["levels"] = M{"0": level}
	}
	if w.monitored() {
		cfg["metrics"] = M{"listen": w.metrics()}
	}
	if w.Stats {
		cfg["stats"] = M{}
		policy["system"] = M{"statsOutboundUplink": true, "statsOutboundDownlink": true, "statsInboundUplink": true, "statsInboundDownlink": true}
	}
	if len(policy) > 0 {
		cfg["policy"] = policy
	}
	if w.ProbeURL != "" {
		sec := w.Interval
		if sec == 0 {
			sec = 60
		}
		cfg["observatory"] = M{"subjectSelector": subjects, "probeURL": w.ProbeURL, "probeInterval": strconv.Itoa(sec) + "s", "enableConcurrency": true}
	}
}

type counters struct{ Uplink, Downlink int64 }
type probeStatus struct {
	Alive bool
	Delay int64
}
type networkReport struct {
	Stats       struct{ Inbound, Outbound map[string]counters }
	Observatory map[string]probeStatus
}

func (w Network) report() *networkReport {
	client := http.Client{Timeout: 500 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("http://" + w.metrics() + "/debug/vars")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var result networkReport
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&result) != nil {
		return nil
	}
	return &result
}
