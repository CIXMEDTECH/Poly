package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Policy is the editable source. The two native views are compiled together
// before validation so node changes cannot leave stale inbound selections.
type Policy struct {
	Rules     []Rule
	Groups    []Balancer
	Outbounds []Outbound
}

func (c Config) policy() Policy {
	if c.Policy != nil {
		return *c.Policy
	}
	var p Policy
	p.Groups = append(slices.Clone(c.Network.Balancers), c.Box.Groups...)
	add := func(scope string, rules []Rule, out []Outbound) {
		for _, r := range rules {
			r.Scope = scope
			p.Rules = append(p.Rules, r)
		}
		for _, o := range out {
			o.Scope = scope
			p.Outbounds = append(p.Outbounds, o)
		}
	}
	add("xray", c.Network.Rules, c.Network.Outbounds)
	add("sing-box", c.Box.Rules, c.Box.Outbounds)
	return p
}

func (c *Config) compilePolicy() error {
	if c.Policy == nil {
		return nil
	}
	c.Network.Rules = nil
	c.Network.Outbounds = nil
	c.Box.Rules = nil
	c.Box.Outbounds = nil
	c.Network.Balancers = nil
	c.Box.Groups = nil
	for _, g := range c.Policy.Groups {
		switch g.Strategy {
		case "auto":
			g.Strategy = "leastPing"
			g.Fallback = ""
			c.Network.Balancers = append(c.Network.Balancers, g)
			g.Strategy = "urltest"
			g.Fallback = c.Network.ProbeURL
			c.Box.Groups = append(c.Box.Groups, g)
		case "selector", "urltest":
			c.Box.Groups = append(c.Box.Groups, g)
		default:
			c.Network.Balancers = append(c.Network.Balancers, g)
		}
	}
	for _, o := range c.Policy.Outbounds {
		if !oneOf(o.Scope, "", "xray", "sing-box") {
			return errors.New("出站范围无效")
		}
		if o.Scope != "sing-box" {
			c.Network.Outbounds = append(c.Network.Outbounds, o)
		}
		if o.Scope != "xray" {
			c.Box.Outbounds = append(c.Box.Outbounds, o)
		}
	}
	for i, r := range c.Policy.Rules {
		if !oneOf(r.Scope, "", "xray", "sing-box") || r.Inbound != "" && len(r.Exclude) > 0 {
			return fmt.Errorf("规则 %d 的生效范围无效", i+1)
		}
		if r.Inbound != "" && !slices.ContainsFunc(c.Nodes, func(n Node) bool { return n.ID == r.Inbound && (r.Scope == "" || r.Scope == c.core(n.Protocol)) }) {
			for _, n := range c.Nodes {
				if n.ID == r.Inbound {
					return fmt.Errorf("节点 %s 与规则 %d「%s」冲突：该规则仅适用 %s，请先修改适用范围", n.Name, i+1, r.Name, r.Scope)
				}
			}
			return fmt.Errorf("规则 %d 的指定节点已移除", i+1)
		}
		for _, k := range cores {
			if r.Scope != "" && r.Scope != k {
				continue
			}
			v := r
			if r.Inbound != "" || len(r.Exclude) > 0 {
				var ids []string
				for _, n := range c.Nodes {
					if c.core(n.Protocol) == k && (r.Inbound == "" || r.Inbound == n.ID) && !slices.Contains(r.Exclude, n.ID) {
						ids = append(ids, n.ID)
					}
				}
				if len(ids) == 0 {
					continue
				}
				v.Inbound = strings.Join(ids, ",")
			}
			if r.Scope == "" {
				if err := v.adapt(k); err != nil {
					return fmt.Errorf("规则 %d · %s：%w", i+1, k, err)
				}
			} else if k == "xray" && v.Sets != "" {
				return fmt.Errorf("规则 %d 请改用 geoip: 或 geosite: 匹配", i+1)
			}
			switch k {
			case "xray":
				c.Network.Rules = append(c.Network.Rules, v)
			case "sing-box":
				c.Box.Rules = append(c.Box.Rules, v)
			}
		}
	}
	return nil
}

func (r *Rule) adapt(k string) error {
	if r.Sets != "" {
		return errors.New("全局规则请填 geoip: 或 geosite:，独立规则集仅适用于 sing-box")
	}
	if k == "xray" {
		// Xray treats bare domains as substrings. Use exact matches on both cores.
		d := parts(r.Domain)
		for i, h := range d {
			if !strings.Contains(h, ":") {
				d[i] = "full:" + h
			}
		}
		r.Domain = strings.Join(d, ",")
		return nil
	}
	r.Source = expandIPs(r.Source)
	r.IP = expandIPs(r.IP)
	var sets []string
	for _, field := range []*string{&r.IP, &r.Domain} {
		var rest []string
		for _, s := range parts(*field) {
			if geoTag.MatchString(s) {
				if (field == &r.IP) != strings.HasPrefix(s, "geoip:") {
					return errors.New("请检查 GeoIP 和 GeoSite 的字段")
				}
				sets = append(sets, strings.ToLower(strings.Replace(s, ":", "-", 1)))
			} else {
				rest = append(rest, s)
			}
		}
		*field = strings.Join(rest, ",")
	}
	if len(sets) > 0 && (r.IP != "" || r.Domain != "") {
		return errors.New("请拆分地区和普通域名或 IP 条件")
	}
	for _, s := range sets {
		if strings.HasPrefix(s, "geoip-") != strings.HasPrefix(sets[0], "geoip-") {
			return errors.New("请将 GeoIP 和 GeoSite 分为两条规则")
		}
	}
	r.Sets = strings.Join(sets, ",")
	return nil
}
func (c Config) hasInbound(id, k string) bool {
	return slices.ContainsFunc(c.Nodes, func(n Node) bool { return n.ID == id && c.core(n.Protocol) == k })
}
