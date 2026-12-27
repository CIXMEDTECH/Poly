package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type BoxNetwork struct {
	Rules                             []Rule
	Outbounds                         []Outbound
	Groups                            []Balancer
	Final, Resolver, DNSStrategy, Log string
	Sniff, BlockPrivate, HijackDNS    bool
}

var setPattern = regexp.MustCompile(`^(geoip|geosite)-[a-z0-9][a-z0-9._@-]{0,80}$`)

func (b BoxNetwork) sets() []string {
	var sets []string
	for _, r := range b.Rules {
		if !r.Disabled {
			for _, name := range parts(r.Sets) {
				if !slices.Contains(sets, name) {
					sets = append(sets, name)
				}
			}
		}
	}
	return sets
}
func (b BoxNetwork) validate(c Config) error {
	if !oneOf(b.Log, "", "trace", "debug", "info", "warn", "error", "fatal") || !oneOf(b.DNSStrategy, "", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only") {
		return errors.New("sing-box 日志或 DNS 策略无效")
	}
	if b.Resolver != "" && net.ParseIP(b.Resolver) == nil {
		return errors.New("sing-box DNS 服务器请填写 IP")
	}
	if err := (Network{Outbounds: b.Outbounds}).validate(Config{}, 0); err != nil {
		return err
	}
	tags := map[string]bool{"direct": true}
	for _, o := range b.Outbounds {
		if o.Protocol == "wireguard" {
			return errors.New("sing-box 暂不支持 WireGuard 出站")
		}
		tags[o.Tag] = true
	}
	for _, g := range b.Groups {
		if !tagRE.MatchString(g.Tag) || tags[g.Tag] || g.Tag == "blocked" || len(parts(g.Members)) == 0 || !oneOf(g.Strategy, "selector", "urltest") {
			return errors.New("请检查 sing-box 策略组名称、成员和类型")
		}
		for _, v := range parts(g.Members) {
			if !tags[v] {
				return fmt.Errorf("策略组引用了无效成员 %s", v)
			}
		}
		if g.Strategy == "urltest" {
			u, e := url.Parse(g.Fallback)
			if e != nil || u.Scheme != "https" || !validHost(u.Hostname()) || u.User != nil {
				return errors.New("自动测速组需要 HTTPS URL")
			}
		}
	}
	for _, g := range b.Groups {
		if tags[g.Tag] {
			return errors.New("策略组名称重复")
		}
		tags[g.Tag] = true
	}
	if !tags[fallback(b.Final, "direct")] {
		return errors.New("sing-box 默认出站不存在")
	}
	tags["blocked"] = true
	for i, r := range b.Rules {
		if !tags[r.Target] || !validIPs(r.IP) || !validIPs(r.Source) || !validPorts(r.Port) || !validPorts(r.SourcePort) || !oneOf(r.Network, "", "tcp", "udp") {
			return fmt.Errorf("sing-box 规则 %d 目标、端口、IP 或网络无效", i+1)
		}
		if r.Inbound != "" && !slices.ContainsFunc(c.Nodes, func(n Node) bool { return n.ID == r.Inbound && protocols[n.Protocol] == "sing-box" }) {
			return fmt.Errorf("sing-box 规则 %d 的入站已失效", i+1)
		}
		for _, name := range parts(r.Sets) {
			if !setPattern.MatchString(name) {
				return fmt.Errorf("无效规则集 %s", name)
			}
		}
		for _, d := range parts(r.Domain) {
			if strings.HasPrefix(d, "regexp:") {
				if _, err := regexp.Compile(d[7:]); err != nil {
					return err
				}
			} else if strings.Contains(d, ":") && !strings.HasPrefix(d, "domain:") && !strings.HasPrefix(d, "full:") && !strings.HasPrefix(d, "keyword:") {
				return errors.New("地区和站点分类请填入规则集字段")
			}
		}
		if len(r.boxMatch()) == 0 {
			return fmt.Errorf("sing-box 规则 %d 缺少匹配条件", i+1)
		}
	}
	return nil
}
func (r Rule) boxMatch() M {
	m := M{}
	for k, v := range map[string]string{"inbound": r.Inbound, "network": r.Network, "ip_cidr": r.IP, "source_ip_cidr": r.Source, "protocol": r.Protocol, "rule_set": r.Sets} {
		if a := parts(v); len(a) > 0 {
			m[k] = a
		}
	}
	for k, v := range map[string]string{"port": r.Port, "source_port": r.SourcePort} {
		for _, p := range parts(v) {
			if strings.Contains(p, "-") {
				key := k + "_range"
				a, _ := m[key].([]string)
				m[key] = append(a, strings.Replace(p, "-", ":", 1))
			} else {
				x, _ := strconv.Atoi(p)
				a, _ := m[k].([]int)
				m[k] = append(a, x)
			}
		}
	}
	for _, d := range parts(r.Domain) {
		key := "domain"
		if k, v, ok := strings.Cut(d, ":"); ok {
			key = map[string]string{"full": "domain", "domain": "domain_suffix", "keyword": "domain_keyword", "regexp": "domain_regex"}[k]
			d = v
		}
		a, _ := m[key].([]string)
		m[key] = append(a, d)
	}
	return m
}
func (o Outbound) box() M {
	out := M{"type": o.Protocol, "tag": o.Tag, "server": o.Address, "server_port": o.Port}
	switch o.Protocol {
	case "socks", "http":
		if o.Username != "" {
			out["username"] = o.Username
			out["password"] = o.Password
		}
	case "shadowsocks":
		out["method"] = o.Method
		out["password"] = o.Password
	case "vless", "trojan":
		tls := M{"enabled": true, "server_name": fallback(o.SNI, o.Address)}
		if o.Protocol == "trojan" {
			out["password"] = o.Password
		} else {
			out["uuid"] = o.Password
			out["flow"] = o.Flow
			if o.Security == "reality" {
				tls["utls"] = M{"enabled": true, "fingerprint": fallback(o.Fingerprint, "chrome")}
				tls["reality"] = M{"enabled": true, "public_key": o.PublicKey, "short_id": o.ShortID}
			}
		}
		out["tls"] = tls
	}
	return out
}
func (b BoxNetwork) apply(cfg M) {
	cfg["log"] = M{"level": fallback(b.Log, "warn")}
	outs := []M{{"type": "direct", "tag": "direct"}}
	for _, o := range b.Outbounds {
		outs = append(outs, o.box())
	}
	for _, g := range b.Groups {
		m := M{"tag": g.Tag, "type": g.Strategy, "outbounds": parts(g.Members)}
		if g.Strategy == "urltest" {
			m["url"] = g.Fallback
			m["interval"] = "3m"
		} else {
			m["default"] = parts(g.Members)[0]
		}
		outs = append(outs, m)
	}
	cfg["outbounds"] = outs
	route := M{"final": fallback(b.Final, "direct"), "default_domain_resolver": "resolver"}
	resolver := M{"tag": "resolver", "type": "local"}
	if b.Resolver != "" {
		resolver["type"] = "udp"
		resolver["server"] = b.Resolver
	}
	cfg["dns"] = M{"servers": []M{resolver}, "strategy": b.DNSStrategy}
	var rules []M
	if b.Sniff || b.HijackDNS || slices.ContainsFunc(b.Rules, func(r Rule) bool { return !r.Disabled && r.Protocol != "" }) {
		rules = append(rules, M{"action": "sniff"})
	}
	if b.HijackDNS {
		rules = append(rules, M{"protocol": "dns", "action": "hijack-dns"})
	}
	if b.BlockPrivate {
		rules = append(rules, M{"ip_is_private": true, "action": "reject"})
	}
	for _, r := range b.Rules {
		if r.Disabled {
			continue
		}
		m := r.boxMatch()
		if r.Target == "blocked" {
			m["action"] = "reject"
		} else {
			m["action"] = "route"
			m["outbound"] = r.Target
		}
		rules = append(rules, m)
	}
	if len(rules) > 0 {
		route["rules"] = rules
	}
	var sets []M
	for _, s := range b.sets() {
		sets = append(sets, M{"type": "local", "tag": s, "format": "binary", "path": s + ".srs"})
	}
	if len(sets) > 0 {
		route["rule_set"] = sets
	}
	cfg["route"] = route
}
