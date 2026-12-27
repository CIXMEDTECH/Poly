package main

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

func streamProtocol(p string) bool { return oneOf(p, "vless", "vmess", "trojan") }

// Keep wire protocol semantics independent of the runtime selected by the operator.
func supportedCores(p string) []string {
	if streamProtocol(p) || oneOf(p, "tunnel", "shadowsocks", "ss2022", "socks", "http") {
		return []string{"xray", "sing-box"}
	}
	if k := protocols[p]; k != "" {
		return []string{k}
	}
	return nil
}
func (c Config) core(p string) string { return fallback(c.Assignment[p], protocols[p]) }
func (c Config) compatibility() error {
	for p, k := range c.Assignment {
		if !slices.Contains(supportedCores(p), k) {
			return fmt.Errorf("%s 不支持 %s", k, p)
		}
	}
	var conflicts []string
	for _, n := range c.Nodes {
		k := c.core(n.Protocol)
		reject := func(msg string) {
			conflicts = append(conflicts, fmt.Sprintf("%s (%d) · %s 不支持%s", n.Name, n.Port, k, msg))
		}
		if k == "sing-box" && streamProtocol(n.Protocol) {
			if n.Transport == "xhttp" {
				reject(" XHTTP")
			}
			if n.Transport == "grpc" && n.Host != "" {
				reject(" gRPC Authority")
			}
			if n.RejectUnknown && n.Security == "tls" {
				reject("拒绝未知 SNI")
			}
			if n.Security == "reality" && len(parts(n.SNI)) > 1 {
				reject("多个 REALITY SNI")
			}
			if n.Sniff && !n.RouteOnly {
				reject("嗅探改写目标，请改为仅用于路由")
			}
		}
		if k == "xray" && n.Protocol == "shadowsocks" && oneOf(n.Method, "aes-192-gcm", "xchacha20-ietf-poly1305") {
			reject(" " + n.Method)
		}
	}
	if len(conflicts) != 0 {
		return errors.New(strings.Join(conflicts, "；"))
	}
	return nil
}

func (n Node) boxStream(in M) {
	user := M{"uuid": n.Secret}
	if n.Protocol == "trojan" {
		user = M{"password": n.Secret}
	}
	if n.Flow != "" {
		user["flow"] = n.Flow
	}
	in["users"] = []M{user}
	if n.Security == "reality" {
		host, port, _ := net.SplitHostPort(n.Target)
		number, _ := strconv.Atoi(port)
		in["tls"] = M{"enabled": true, "server_name": n.SNI, "reality": M{"enabled": true, "private_key": n.PrivateKey, "short_id": parts(n.ShortID), "handshake": M{"server": host, "server_port": number}}}
	}
	switch n.Transport {
	case "grpc":
		in["transport"] = M{"type": "grpc", "service_name": n.Path}
	case "ws", "httpupgrade":
		t := M{"type": n.Transport, "path": n.Path}
		if n.Host != "" {
			if n.Transport == "ws" {
				t["headers"] = M{"Host": n.Host}
			} else {
				t["host"] = n.Host
			}
		}
		in["transport"] = t
	}
	if n.FastOpen {
		in["tcp_fast_open"] = true
	}
	if n.KeepAlive > 0 {
		in["tcp_keep_alive_interval"] = fmt.Sprintf("%ds", n.KeepAlive)
	}
}

const maxTunnelPorts = 512

func (n Node) lastPort() int {
	if n.Protocol == "tunnel" && n.PortEnd != 0 {
		return n.PortEnd
	}
	return n.Port
}
func (n *Node) tunnelOptions() error {
	n.Transport = fallback(n.Transport, "tcp")
	n.Destination = strings.TrimSpace(n.Destination)
	span := n.lastPort() - n.Port
	if span < 0 || span >= maxTunnelPorts || n.DestinationPort < 1 || n.DestinationPort > 65535-span || n.DestinationEnd != 0 && n.DestinationEnd != n.DestinationPort+span {
		return errors.New("端口应在 1–65535，两个范围长度必须一致，每个 Tunnel 最多 512 个端口")
	}
	if !validHost(n.Destination) || !oneOf(n.Transport, "tcp", "udp", "tcp,udp") || n.Listen != "" && net.ParseIP(n.Listen) == nil {
		return errors.New("请检查中转目标、监听 IP 和网络类型")
	}
	*n = Node{ID: n.ID, Protocol: "tunnel", Name: n.Name, Enabled: n.Enabled, Listen: n.Listen, Port: n.Port, PortEnd: n.PortEnd, Destination: n.Destination, DestinationPort: n.DestinationPort, DestinationEnd: n.DestinationEnd, Transport: n.Transport}
	return nil
}
func (n Node) listeners() []Node {
	items := []Node{n}
	for port := n.Port + 1; port <= n.lastPort() && len(items) < maxTunnelPorts; port++ {
		item := n
		item.ID += "-" + strconv.Itoa(port)
		item.Port = port
		item.DestinationPort += port - n.Port
		items = append(items, item)
	}
	return items
}
func (n Node) tunnelInbound(c Config) M {
	if c.core("tunnel") == "xray" {
		return M{"tag": n.ID, "listen": n.listen(c), "port": n.Port, "protocol": "dokodemo-door", "settings": M{"address": n.Destination, "port": n.DestinationPort, "network": n.Transport}}
	}
	in := M{"tag": n.ID, "listen": n.listen(c), "listen_port": n.Port, "type": "direct", "override_address": n.Destination, "override_port": n.DestinationPort}
	if n.Transport != "tcp,udp" {
		in["network"] = n.Transport
	}
	return in
}

// A range is one logical node in the UI, but each physical port has its own inbound tag.
func (c Config) expandTags(cfg M, k string) {
	tags := map[string][]string{}
	var sniff []string
	for _, n := range c.Nodes {
		if c.core(n.Protocol) != k {
			continue
		}
		if n.Protocol == "tunnel" && n.lastPort() > n.Port {
			for _, v := range n.listeners() {
				tags[n.ID] = append(tags[n.ID], v.ID)
			}
		}
		if n.Enabled && n.Sniff && streamProtocol(n.Protocol) {
			sniff = append(sniff, n.ID)
		}
	}
	section, key := "routing", "inboundTag"
	if k == "sing-box" {
		section, key = "route", "inbound"
	}
	route, _ := cfg[section].(M)
	rules, _ := route["rules"].([]M)
	for _, m := range rules {
		ids, _ := m[key].([]string)
		if len(ids) == 0 {
			continue
		}
		var expanded []string
		for _, id := range ids {
			if list := tags[id]; len(list) > 0 {
				expanded = append(expanded, list...)
			} else {
				expanded = append(expanded, id)
			}
		}
		m[key] = expanded
	}
	if k == "sing-box" && len(sniff) > 0 && (len(rules) == 0 || rules[0]["action"] != "sniff") {
		route["rules"] = append([]M{{"action": "sniff", "inbound": sniff}}, rules...)
	}
}

func (c Config) checkLoops() error {
	if !slices.ContainsFunc(c.Nodes, func(n Node) bool { return n.Enabled && n.Protocol == "tunnel" }) {
		return nil
	}
	localHosts := map[string]bool{"localhost": true}
	if c.Address != "" {
		localHosts[strings.ToLower(c.Address)] = true
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ip, _, err := net.ParseCIDR(a.String()); err == nil {
			localHosts[ip.String()] = true
		}
	}
	edges := map[string]string{}
	for _, n := range c.Nodes {
		if !n.Enabled || n.Protocol != "tunnel" {
			continue
		}
		ip := net.ParseIP(n.Destination)
		if !ip.IsLoopback() && !ip.IsUnspecified() && !localHosts[strings.ToLower(strings.TrimSuffix(n.Destination, "."))] && n.Destination != n.listen(c) {
			continue
		}
		for _, v := range n.listeners() {
			for _, proto := range v.networks() {
				edges[proto+"/"+strconv.Itoa(v.Port)] = proto + "/" + strconv.Itoa(v.DestinationPort)
			}
		}
	}
	done := map[string]bool{}
	for start := range edges {
		path := map[string]bool{}
		for i := start; i != "" && !done[i]; i = edges[i] {
			if path[i] {
				return fmt.Errorf("本机端口转发形成回环：%s", i)
			}
			path[i] = true
		}
		for i := range path {
			done[i] = true
		}
	}
	return nil
}
