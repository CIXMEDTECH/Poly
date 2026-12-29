package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Match the panel's share formats. Only client-facing fields are emitted.
func clientConfig(n Node, host string) string {
	p := n.Protocol
	port := strconv.Itoa(n.Port)
	server := net.JoinHostPort(host, port)
	if local(p) {
		b, _ := json.MarshalIndent(M{"protocol": p, "server": host, "port": n.Port, "username": n.Username, "password": n.Secret}, "", "  ")
		return string(b)
	}
	if p == "wireguard" {
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nMTU = %d\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25", n.Secret, n.PeerIP, n.MTU, n.PublicKey, server)
	}
	sni, _, _ := strings.Cut(fallback(n.SNI, host), ",")
	sid, _, _ := strings.Cut(n.ShortID, ",")
	if p == "vmess" {
		v := M{"v": "2", "ps": n.Name, "add": host, "port": port, "id": n.Secret, "aid": "0", "scy": "auto", "net": n.Transport, "type": "none", "host": fallback(n.Host, host), "path": n.Path, "tls": n.Security, "sni": sni}
		if n.Security == "none" {
			v["tls"] = ""
			v["sni"] = ""
		}
		if n.Security == "reality" {
			v["pbk"] = n.PublicKey
			v["sid"] = sid
			v["fp"] = n.Fingerprint
		}
		if n.Transport == "xhttp" {
			v["mode"] = n.Mode
		}
		if n.ALPN != "" {
			v["alpn"] = n.ALPN
		}
		b, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	u := url.URL{Scheme: p, User: url.User(n.Secret), Host: server, Fragment: n.Name}
	q := url.Values{}
	switch p {
	case "naive":
		u.Scheme = "naive+https"
		u.User = url.UserPassword(n.Username, n.Secret)
	case "shadowsocks", "ss2022":
		u.Scheme = "ss"
		u.User = url.User(base64.RawURLEncoding.EncodeToString([]byte(n.Method + ":" + n.Secret)))
	case "hysteria":
		u.User = nil
		q.Set("auth", n.Secret)
		q.Set("peer", sni)
		q.Set("upmbps", strconv.Itoa(n.Up))
		q.Set("downmbps", strconv.Itoa(n.Down))
		q.Set("alpn", fallback(n.ALPN, "h3"))
	default:
		if n.Security != "none" {
			q.Set("sni", sni)
			if n.ALPN != "" {
				q.Set("alpn", n.ALPN)
			}
		}
		if streamProtocol(p) {
			q.Set("security", n.Security)
			q.Set("type", n.Transport)
			if p == "vless" {
				q.Set("encryption", "none")
			}
			if n.Flow != "" {
				q.Set("flow", n.Flow)
			}
			if n.Fingerprint != "" && n.Security != "none" {
				q.Set("fp", n.Fingerprint)
			}
			if n.Security == "reality" {
				q.Set("pbk", n.PublicKey)
				q.Set("sid", sid)
			}
			switch n.Transport {
			case "grpc":
				q.Set("serviceName", n.Path)
				if n.Host != "" {
					q.Set("authority", n.Host)
				}
			case "ws", "xhttp", "httpupgrade":
				q.Set("path", n.Path)
				if n.Host != "" || n.Transport == "ws" {
					q.Set("host", fallback(n.Host, sni))
				}
				if n.Transport == "xhttp" {
					q.Set("mode", n.Mode)
				}
			}
		}
		if p == "tuic" {
			u.User = url.UserPassword(n.ClientID, n.Secret)
			q.Set("alpn", fallback(n.ALPN, "h3"))
			q.Set("congestion_control", n.Congestion)
		}
		if p == "hysteria2" && n.Obfs != "" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", n.Obfs)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}
