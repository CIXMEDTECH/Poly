package main

import (
	"bytes"
	"encoding/json"
	"github.com/google/uuid"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSharedPolicy(t *testing.T) {
	a := testApp(t)
	a.c.Nodes = []Node{{ID: "a", Protocol: "vless", Security: "none", Port: 30401}, {ID: "b", Protocol: "mixed", Port: 30402}, {ID: "c", Protocol: "http", Port: 30403}}
	proxy := Outbound{Tag: "egress", Protocol: "socks", Address: "127.0.0.1", Port: 1080, Username: "alice", Password: "first-secret"}
	a.c.Network.Outbounds = []Outbound{proxy}
	proxy.Password = "second-secret"
	a.c.Box.Outbounds = []Outbound{proxy}
	policy := a.view()["Config"].(Config).Policy
	policy.Rules = []Rule{{Name: "shared", Target: "egress", Network: "udp", Exclude: []string{"b"}}, {Inbound: "a", Target: "blocked"}}
	if err := a.change(request{Action: "network", Policy: policy, Listen: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if a.c.Box.Rules[0].Inbound != "c" || a.c.Network.Rules[0].Inbound != "a" || len(a.c.Box.Rules) != 1 {
		t.Fatal("scope")
	}
	if a.c.Network.Outbounds[0].Password != "first-secret" || a.c.Box.Outbounds[0].Password != "second-secret" {
		t.Fatal("credentials crossed")
	}
	b, _ := json.Marshal(a.view())
	if bytes.Contains(b, []byte("-secret")) {
		t.Fatal("secret in state")
	}
	assignment := maps.Clone(protocols)
	assignment["vless"] = "sing-box"
	if err := os.WriteFile(filepath.Join(a.eng.bin, "sing-box"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.change(request{Action: "assign", Revision: 1, Assignment: assignment}); err != nil {
		t.Fatal(err)
	}
	if len(a.c.Network.Rules) != 0 || a.c.Box.Rules[1].Inbound != "a" {
		t.Fatal("rule did not move")
	}
	a.c.Nodes[0].Transport = "xhttp"
	if err := a.c.compatibility(); err == nil || !strings.Contains(err.Error(), "XHTTP") {
		t.Fatal("XHTTP")
	}
}
func TestCertificateLibrary(t *testing.T) {
	a := testApp(t)
	dir := a.eng.dir
	cert := fixture(t)
	s := Settings{HTTPS: true, AutoDomain: cert.Domain, Cert: []byte(cert.PEM), Key: []byte(cert.Key), Bind: "0.0.0.0", Port: 20530}
	file := filepath.Join(dir, "admin.json")
	if err := atomicJSON(file, s); err != nil {
		t.Fatal(err)
	}
	if err := loadLibrary(dir, s, &a.c); err != nil {
		t.Fatal(err)
	}
	t1 := a.c.Certs[0]
	if !t1.Panel || !t1.Auto {
		t.Fatal("missing association")
	}
	if err := a.change(request{Action: "removeCert", ID: t1.ID}); err == nil {
		t.Fatal("removed active panel cert")
	}
	if err := a.change(request{Action: "save", Node: Node{Protocol: "trojan", Cert: t1.ID, Port: 443}}); err != nil {
		t.Fatal(err)
	}
	if _, err := admin(file, []string{"local"}); err != nil {
		t.Fatal(err)
	}
	next := fixture(t)
	if err := renewArchived(dir, cert.Domain, []byte(next.PEM), []byte(next.Key)); err != nil {
		t.Fatal(err)
	}
	e, c, err := openEngine(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	if err = loadLibrary(dir, Settings{}, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Certs) != 1 || c.Certs[0].Panel || c.Certs[0].PEM != next.PEM || c.Nodes[0].endpoint(c) != cert.Domain || c.Nodes[0].Cert != t1.ID {
		t.Fatal("lost renewal")
	}
}
func TestTunnelValidation(t *testing.T) {
	n := Node{ID: "forward", Protocol: "tunnel", Enabled: true, Port: 14000, PortEnd: 14002, Destination: "192.0.2.2", DestinationPort: 42000, Transport: "tcp,udp"}
	c := Config{Listen: "127.0.0.1", Nodes: []Node{n}, Policy: &Policy{Rules: []Rule{{Inbound: "forward", Target: "direct"}}}}
	if err := c.compilePolicy(); err != nil {
		t.Fatal(err)
	}
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(render(c, "xray"), []byte("42002")) || !bytes.Contains(render(c, "xray"), []byte("forward-14001")) {
		t.Fatal("range")
	}
	if c.validate(14001) == nil {
		t.Fatal("panel conflict")
	}
	c.Nodes[0].DestinationEnd = 42001
	if c.validate(20530) == nil {
		t.Fatal("mismatch")
	}
	c.Nodes[0].DestinationEnd = 0
	c.Nodes[0].Destination = "127.0.0.1"
	c.Nodes[0].DestinationPort = 14000
	if c.validate(20530) == nil {
		t.Fatal("loop")
	}
}
func TestDualAdapters(t *testing.T) {
	bin := os.Getenv("POLY_TEST_CORES")
	if bin == "" {
		t.Skip("set POLY_TEST_CORES")
	}
	a := testApp(t)
	a.eng.bin = bin
	cert := fixture(t)
	c := Config{Listen: "127.0.0.1", Certs: []Certificate{cert}, Assignment: maps.Clone(protocols)}
	for _, p := range []string{"shadowsocks", "ss2022", "http", "socks", "trojan", "vmess", "vless", "vless", "vmess", "trojan"} {
		n := Node{ID: uuid.NewString(), Name: p, Enabled: true, Port: 35820 + len(c.Nodes), Protocol: p, Cert: cert.ID}
		if streamProtocol(p) {
			c.Assignment[p] = "sing-box"
			n.Transport = []string{"ws", "httpupgrade", "tcp", "grpc", "ws", "tcp"}[len(c.Nodes)-4]
			if p == "vless" && n.Transport == "tcp" {
				n.Security = "reality"
				n.SNI = "example.org"
				n.Flow = "xtls-rprx-vision"
			}
		} else {
			c.Assignment[p] = "xray"
		}
		c.Nodes = append(c.Nodes, n)
	}
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	if err := a.eng.apply(a.c, c); err != nil {
		t.Fatal(err)
	}
}
func TestNativeTunnel(t *testing.T) {
	bin := os.Getenv("POLY_TEST_CORES")
	if bin == "" {
		t.Skip("set POLY_TEST_CORES")
	}
	for _, k := range cores {
		t.Run(k, func(t *testing.T) {
			a := testApp(t)
			a.eng.bin = bin
			c := Config{Listen: "127.0.0.1", Assignment: map[string]string{"tunnel": k}, Nodes: []Node{{ID: "tunnel", Protocol: "tunnel", Port: 35470, PortEnd: 35471, Transport: "tcp,udp", Destination: "127.0.0.1", DestinationPort: 35570, Enabled: true}}}
			if err := c.validate(20530); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				addr := "127.0.0.1:" + strconv.Itoa(35570+i)
				listener, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				packet, err := net.ListenPacket("udp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer packet.Close()
				go func() {
					if conn, err := listener.Accept(); err == nil {
						defer conn.Close()
						conn.Write([]byte{byte(i + 1)})
					}
				}()
				go func() {
					if _, peer, err := packet.ReadFrom(make([]byte, 8)); err == nil {
						packet.WriteTo([]byte{byte(i + 1)}, peer)
					}
				}()
			}
			if err := a.eng.apply(a.c, c); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				for _, network := range []string{"tcp", "udp"} {
					conn, err := net.DialTimeout(network, "127.0.0.1:"+strconv.Itoa(35470+i), time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(2 * time.Second))
					conn.Write([]byte("hello"))
					b := make([]byte, 8)
					if _, err = conn.Read(b); err != nil || int(b[0]) != i+1 {
						t.Errorf("%s[%d] %v %v", network, i, b, err)
					}
				}
			}
		})
	}
}

func TestAddressAndDraft(t *testing.T) {
	a := testApp(t)
	if err := loadLibrary(a.eng.dir, a.settings, &a.c); err != nil {
		t.Fatal(err)
	}
	view := a.view()["Config"].(Config)
	if view.Certs == nil || view.Nodes == nil {
		t.Fatal("empty lists become null")
	}
	n := Node{Protocol: "vless", Security: "reality", SNI: "target.example.org", Port: 4444, Enabled: true}
	if err := (Config{Nodes: []Node{n}, Listen: "127.0.0.1"}).validate(20530); err != nil {
		t.Fatal(err)
	}
	if a.clientHost(n) != "" {
		t.Fatal("reality target leaked")
	}
	a.publicIP = "203.0.113.45"
	if a.clientHost(n) != a.publicIP {
		t.Fatal("IP fallback")
	}
	a.settings.AutoDomain = "panel.example.org"
	if a.clientHost(n) != a.settings.AutoDomain {
		t.Fatal("default domain")
	}
	a.c.Address = "override.example.org"
	if a.clientHost(n) != a.c.Address {
		t.Fatal("override")
	}
	for _, field := range []string{"Secret", "ShortID", "PrivateKey", "ClientID", "Obfs"} {
		one, err := generate(n, field)
		if err != nil {
			t.Fatal(err)
		}
		two, err := generate(n, field)
		if err != nil || one[field] == two[field] {
			t.Fatal("regeneration", field)
		}
	}
	if a.c.Revision != 0 {
		t.Fatal("draft persisted")
	}
}

func TestRejectWholeMigration(t *testing.T) {
	a := testApp(t)
	if err := os.WriteFile(filepath.Join(a.eng.bin, "sing-box"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	a.c.Nodes = []Node{{Name: "A", Protocol: "vless", Transport: "tcp", Port: 33430, Enabled: true}, {Name: "B", Protocol: "vless", Transport: "xhttp", Port: 33431}, {Name: "C", Protocol: "vless", Transport: "grpc", Host: "example.org", Port: 33432}}
	assignment := maps.Clone(protocols)
	assignment["vless"] = "sing-box"
	err := a.change(request{Action: "assign", Assignment: assignment})
	if err == nil || !strings.Contains(err.Error(), "XHTTP") || !strings.Contains(err.Error(), "Authority") || a.c.core("vless") != "xray" || a.c.Revision != 0 {
		t.Fatalf("migration not blocked: %v", err)
	}
}
