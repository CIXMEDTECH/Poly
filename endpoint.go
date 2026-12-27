package main

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func public(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !(ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1]>>6 == 1)
}
func discoverIP() string {
	addrs, _ := net.InterfaceAddrs()
	ipv6 := ""
	for _, a := range addrs {
		ip, _, _ := net.ParseCIDR(a.String())
		if public(ip) {
			if ip.To4() != nil {
				return ip.String()
			}
			ipv6 = ip.String()
		}
	}
	if ipv6 != "" {
		return ipv6
	}
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("https://api64.ipify.org")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	ip := net.ParseIP(strings.TrimSpace(string(data)))
	if resp.StatusCode == 200 && err == nil && public(ip) {
		return ip.String()
	}
	return ""
}
func (a *app) detectAddress() {
	for {
		a.mu.Lock()
		skip := a.c.Address != "" || a.panelDomain() != ""
		a.mu.Unlock()
		if !skip {
			if ip := discoverIP(); ip != "" {
				a.mu.Lock()
				a.publicIP = ip
				a.mu.Unlock()
			}
		}
		select {
		case <-a.done:
			return
		case <-time.After(30 * time.Minute):
		}
	}
}
func (a *app) address() string {
	return fallback(a.c.Address, fallback(a.panelDomain(), a.publicIP))
}
func (a *app) panelDomain() string {
	if a.settings.AutoDomain != "" {
		return a.settings.AutoDomain
	}
	for _, cert := range a.c.Certs {
		if cert.Panel && validHost(cert.Domain) && strings.Contains(cert.Domain, ".") && cert.Domain != "localhost" && !net.ParseIP(cert.Domain).IsLoopback() {
			return cert.Domain
		}
	}
	return ""
}

// Preserve the hostname of an existing TLS certificate when panel HTTPS
// changes. Naive uses the actual connection host for certificate verification.
func (a *app) clientHost(n Node) string {
	if local(n.Protocol) || n.Protocol == "naive" || n.Address != "" {
		return n.endpoint(a.c)
	}
	if a.c.Address != "" {
		return a.c.Address
	}
	if n.needsCert() && n.Cert != "" {
		return n.endpoint(a.c)
	}
	return a.address()
}
