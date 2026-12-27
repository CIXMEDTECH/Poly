package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRealityLifecycle(t *testing.T) {
	a := testApp(t)
	n := Node{Protocol: "vless", Transport: "tcp", Security: "reality", Address: "192.0.2.1", Port: 443, Flow: "xtls-rprx-vision", SNI: "site.example.org,cdn.example.org"}
	if err := a.change(request{Action: "save", Node: n}); err != nil {
		t.Fatal(err)
	}
	old := a.c.Nodes[0]
	if old.Cert != "" || old.Target != "site.example.org:443" || len(old.ShortID) != 16 || old.PrivateKey == "" || old.PublicKey == "" || old.PrivateKey == old.PublicKey {
		t.Fatal("REALITY defaults")
	}
	view := a.view()["Config"].(Config)
	edit := view.Nodes[0]
	if edit.PrivateKey != "" || edit.Secret != "" {
		t.Fatal("leaked credentials")
	}
	edit.Name = "new"
	req := request{Action: "save", Revision: 1, Node: edit, ID: old.ID}
	if err := a.change(req); err != nil || a.c.Nodes[0].PrivateKey != old.PrivateKey || a.c.Nodes[0].Secret != old.Secret {
		t.Fatal("key preservation", err)
	}
	req.Rotate = true
	req.Revision++
	if err := a.change(req); err != nil || a.c.Nodes[0].PublicKey == old.PublicKey {
		t.Fatal("rotation", err)
	}
	for _, mutate := range []func(*Node){func(n *Node) { n.Transport = "ws"; n.Flow = "" }, func(n *Node) { n.SNI = "" }, func(n *Node) { n.Target = "bad" }, func(n *Node) { n.ShortID = "abc" }, func(n *Node) { n.PrivateKey = "bad" }, func(n *Node) { n.Transport = "grpc" }} {
		bad := old
		mutate(&bad)
		if bad.normalize() == nil {
			t.Fatal("invalid REALITY accepted")
		}
	}
}
func TestNetworkReferences(t *testing.T) {
	a := testApp(t)
	w := Network{Outbounds: []Outbound{{Tag: "exit", Protocol: "socks", Address: "127.0.0.1", Port: 1081, Username: "u", Password: "secret-value"}}, Rules: []Rule{{Target: "exit", Network: "udp"}}}
	if err := a.change(request{Action: "network", Network: &w, Listen: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	shown := a.view()["Config"].(Config).Network
	if shown.Outbounds[0].Password != "" {
		t.Fatal("outbound credential exposure")
	}
	req := request{Action: "network", Revision: 1, Network: &shown, Listen: "127.0.0.1"}
	if err := a.change(req); err != nil || a.c.Network.Outbounds[0].Password != "secret-value" {
		t.Fatal("outbound credential lost", err)
	}
	shown.Outbounds = nil
	req.Revision++
	if err := a.change(req); err == nil || a.c.Revision != 2 {
		t.Fatal("dangling route reference")
	}
}
func TestAdvancedProtocols(t *testing.T) {
	cert := fixture(t)
	c := Config{Address: "127.0.0.1", Listen: "127.0.0.1", Certs: []Certificate{cert}}
	add := func(n Node) {
		n.ID = uuid.NewString()
		n.Port = 37400 + len(c.Nodes)
		n.Enabled = true
		if n.needsCert() {
			n.SNI = cert.Domain
			n.TLSMin = "1.2"
			n.TLSMax = "1.3"
			n.KeepAlive = 30
			n.Cert = cert.ID
		}
		c.Nodes = append(c.Nodes, n)
	}
	for _, p := range []string{"vmess", "trojan", "vless"} {
		for _, tr := range []string{"tcp", "xhttp", "grpc", "httpupgrade", "ws"} {
			for _, sec := range []string{"tls", "reality", "none"} {
				if sec == "reality" && oneOf(tr, "httpupgrade", "ws") {
					continue
				}
				n := Node{Protocol: p, Security: sec, Transport: tr, SNI: "site.example.org", Target: "127.0.0.1:49445", Host: "test.example.org", Sniff: true, FastOpen: true}
				if p == "vless" && tr == "tcp" && sec != "none" {
					n.Flow = "xtls-rprx-vision"
				}
				add(n)
			}
		}
	}
	for _, m := range []string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} {
		p := "shadowsocks"
		if strings.HasPrefix(m, "2022") {
			p = "ss2022"
		}
		add(Node{Protocol: p, Method: m})
	}
	add(Node{Protocol: "tuic", Congestion: "bbr"})
	add(Node{Protocol: "tuic", Congestion: "new_reno"})
	add(Node{Protocol: "hysteria2", Obfs: "testing-password", Up: 100, Down: 200})
	add(Node{Protocol: "wireguard"})
	add(Node{Protocol: "naive"})
	add(Node{Protocol: "hysteria"})
	priv, _, _ := keyPair("", base64.StdEncoding)
	_, pub, _ := keyPair("", base64.StdEncoding)
	c.Network = Network{Freedom: "UseIPv4", Strategy: "IPIfNonMatch", BlockBT: true, BlockPrivate: true, Stats: true, MetricsPort: 37996, Handshake: 10, Idle: 120,
		DNS: []Resolver{{Address: "localhost"}, {Address: "https://example.org/dns-query", Domains: "domain:test.org", Expected: "192.0.2.0/24", SkipFallback: true}}, Hosts: "test.org=127.0.0.1",
		Outbounds: []Outbound{{Tag: "relay", Protocol: "socks", Address: "127.0.0.1", Port: 1080, Username: "user", Password: "pass"}, {Tag: "proxy", Protocol: "http", Address: "127.0.0.1", Port: 8080}, {Tag: "ss", Protocol: "shadowsocks", Method: "aes-256-gcm", Address: "127.0.0.1", Password: "secret", Port: 1081}, {Tag: "tj", Protocol: "trojan", Address: "127.0.0.1", Port: 443, Password: "password"}, {Tag: "wg", Protocol: "wireguard", Address: "127.0.0.1", Port: 51229, LocalIP: "10.0.0.2/32", Password: priv, PublicKey: pub}},
		Balancers: []Balancer{{Tag: "pool", Strategy: "roundRobin", Members: "direct,relay"}},
		Rules:     []Rule{{Name: "one", Inbound: c.Nodes[0].ID, Source: "127.0.0.1", Network: "tcp", Port: "80,443", Target: "pool"}, {Target: "blocked", Domain: "domain:example.org"}}}
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	raw := render(c, "xray")
	if bytes.Contains(raw, []byte("geoip:private")) || !bytes.Contains(raw, []byte(`"balancerTag":"pool"`)) {
		t.Fatal("routing")
	}
	bin := os.Getenv("POLY_TEST_CORES")
	if bin == "" {
		return
	}
	a := testApp(t)
	a.eng.bin = bin
	for _, k := range cores {
		body := render(c, k)
		path := filepath.Join(t.TempDir(), "check.json")
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"check", "-c", path}
		if k == "xray" {
			args = []string{"run", "-test", "-c", path}
		}
		if output, err := exec.Command(a.eng.path(k), args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %s", k, output)
		}
	}
	if err := a.eng.apply(a.c, c); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if !a.eng.running["sing-box"].alive() || !a.eng.running["xray"].alive() {
		t.Fatal("cores exited")
	}
	report := c.Network.report()
	if report == nil || len(report.Stats.Outbound) == 0 {
		t.Fatal("missing counters")
	}
	c.Network.ProbeURL = "https://example.org/"
	c.Network.Balancers[0].Fallback = "direct"
	c.Network.Balancers[0].Strategy = "leastPing"
	if err := a.eng.check("xray", render(c, "xray")); err != nil {
		t.Fatal(err)
	}
}

// Exercise a full REALITY handshake without using a public target or DNS.
func TestLoopbackReality(t *testing.T) {
	for _, k := range cores {
		t.Run(k, func(t *testing.T) { loopbackReality(t, k) })
	}
}
func loopbackReality(t *testing.T, k string) {
	bin := os.Getenv("POLY_TEST_CORES")
	if bin == "" {
		t.Skip("set POLY_TEST_CORES")
	}
	a := testApp(t)
	a.eng.bin = bin
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.EnableHTTP2 = true
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	target.StartTLS()
	defer target.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			w.WriteHeader(204)
			return
		}
		if r.Host != "check.invalid:80" {
			w.WriteHeader(403)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		rw.Flush()
		if _, err = http.ReadRequest(rw.Reader); err == nil {
			rw.WriteString("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			rw.Flush()
		}
	}))
	defer site.Close()
	c := Config{Address: "127.0.0.1", Listen: "127.0.0.1", Nodes: []Node{{ID: uuid.NewString(), Name: "local", Protocol: "vless", Security: "reality", Flow: "xtls-rprx-vision", SNI: "example.com", Target: target.Listener.Addr().String(), Enabled: true, Port: 37791}}}
	// Route a reserved .invalid hostname to our mock HTTP proxy. Xray's
	// default direct outbound deliberately blocks loopback destinations.

	c.Network.Outbounds = []Outbound{{Tag: "mock", Protocol: "http", Address: "127.0.0.1", Port: site.Listener.Addr().(*net.TCPAddr).Port}}
	c.Network.Rules = []Rule{{Domain: "full:check.invalid", Target: "mock"}, {Network: "tcp,udp", Target: "blocked"}}
	c.Assignment = map[string]string{"vless": k}
	c.Policy = &Policy{Rules: c.Network.Rules, Outbounds: c.Network.Outbounds}
	if err := c.compilePolicy(); err != nil {
		t.Fatal(err)
	}
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	if err := a.eng.apply(a.c, c); err != nil {
		t.Fatal(err)
	}
	n := c.Nodes[0]
	o := Outbound{Tag: "loopback", Protocol: "vless", Address: c.Address, Port: n.Port, SNI: n.SNI, Security: n.Security, Flow: n.Flow, Password: n.Secret, PublicKey: n.PublicKey, ShortID: n.ShortID}
	if err := (Network{Outbounds: []Outbound{o}}).validate(c, 20530); err != nil {
		t.Fatal(err)
	}
	w := Network{Outbounds: []Outbound{o}, ProbeURL: site.URL}
	for _, tag := range []string{"direct", o.Tag} {
		if tag == o.Tag {
			w.ProbeURL = "http://check.invalid/"
		}
		status, err := a.eng.testOutbound(t.Context(), w, tag)
		if err != nil || !status.Alive {
			t.Fatalf("%s failed: %+v %v", tag, status, err)
		}
	}
}

func TestLegacyPanelConfig(t *testing.T) {
	a := testApp(t)
	cert := fixture(t)
	id := uuid.NewString()
	raw, err := json.Marshal(M{"Revision": 7, "Listen": "127.0.0.1", "Certs": []Certificate{cert}, "Nodes": []M{
		{"ID": id, "Protocol": "vless", "Transport": "ws", "Path": "/test", "Secret": id, "Cert": cert.ID, "Port": 2443, "Enabled": true},
		{"ID": id + "2", "Protocol": "shadowsocks", "Secret": "old-password", "Port": 2444},
		{"ID": uuid.NewString(), "Protocol": "tuic", "Secret": "old-password", "Port": 2445},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.eng.db.Exec("INSERT OR REPLACE INTO config VALUES(1,?)", raw); err != nil {
		t.Fatal(err)
	}
	eng, c, err := openEngine(a.eng.dir, a.eng.bin)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.close()
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	if c.Revision != 7 || c.Nodes[0].Security != "tls" || c.Nodes[0].Secret != id || c.Nodes[1].Method != "aes-128-gcm" || c.Nodes[2].ClientID != c.Nodes[2].ID {
		t.Fatal("legacy defaults lost")
	}
	if !bytes.Contains(render(c, "xray"), []byte(`"path":"/test"`)) {
		t.Fatal("legacy WS path lost")
	}
}
