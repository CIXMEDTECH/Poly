package main

import (
	"bytes"
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"testing"
)

func boxFixture() Config {
	id := uuid.NewString()
	return Config{Listen: "127.0.0.1", Nodes: []Node{{Protocol: "socks", Port: 36842, ID: id, Enabled: true}},
		Box: BoxNetwork{Resolver: "127.0.0.1", DNSStrategy: "prefer_ipv4", Sniff: true, BlockPrivate: true, HijackDNS: true, Final: "pool",
			Outbounds: []Outbound{{Tag: "up", Protocol: "socks", Address: "127.0.0.1", Port: 11080, Username: "user", Password: "pass"}, {Tag: "web", Protocol: "http", Address: "127.0.0.1", Port: 8000}, {Tag: "ss", Protocol: "shadowsocks", Method: "aes-128-gcm", Address: "127.0.0.1", Port: 11811, Password: "secret"}, {Tag: "tls", Protocol: "trojan", Address: "127.0.0.1", Port: 8443, Password: "secret"}, {Tag: "vision", Protocol: "vless", Address: "127.0.0.1", Port: 8443, Password: uuid.NewString(), Flow: "xtls-rprx-vision"}},
			Groups:    []Balancer{{Tag: "pool", Strategy: "selector", Members: "direct,up"}},
			Rules:     []Rule{{Target: "blocked", Domain: "domain:example.org,full:abc.test,regexp:^hello,keyword:test", Port: "80,443,1000-2000", Network: "tcp", Source: "127.0.0.1", Protocol: "tls,http", Inbound: id}, {Target: "up", IP: "192.0.2.1/32"}}}}
}
func TestBoxRouting(t *testing.T) {
	a := testApp(t)
	c := boxFixture()
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	raw := render(c, "sing-box")
	for _, s := range []string{"domain_suffix", "domain_regex", "1000:2000", "reject", "selector", "xtls-rprx-vision"} {
		if !bytes.Contains(raw, []byte(s)) {
			t.Fatal(s)
		}
	}
	a.c = c
	if a.view()["Config"].(Config).Box.Outbounds[0].Password != "" || a.c.Box.Outbounds[0].Password == "" {
		t.Fatal("credential redaction")
	}
	if bin := os.Getenv("POLY_TEST_CORES"); bin != "" {
		a.eng.bin = bin
		if err := a.eng.apply(Config{}, c); err != nil {
			t.Fatal(err)
		}
		c.Box.Groups[0] = Balancer{Tag: "pool", Strategy: "urltest", Members: "direct,up", Fallback: "https://example.org/"}
		if err := a.eng.checkTemplate("sing-box", c); err != nil {
			t.Fatal(err)
		}
	}
	c.Box.Rules[0].Target = "missing"
	if c.validate(20530) == nil {
		t.Fatal("missing outbound")
	}
}
func TestLiveAssets(t *testing.T) {
	if os.Getenv("POLY_LIVE_ASSETS") == "" {
		t.Skip("opt-in upstream downloads")
	}
	a := testApp(t)
	e := a.eng
	e.bin = os.Getenv("POLY_TEST_CORES")
	for _, k := range []string{"geo", "xray", "sing-box"} {
		tag := map[string]string{"xray": "v26.12.22", "sing-box": "v1.14.11"}[k]
		p, err := stage(t.Context(), e.dir, k, tag, []string{"geoip-cn", "geosite-cn"}, packageInfo{})
		if err != nil {
			t.Fatal(k, err)
		}
		t.Log(k, p.Version)
		c := boxFixture()
		c.Box.Rules[0].Sets = "geoip-cn,geosite-cn"
		c.Network.Rules = []Rule{{Domain: "geosite:cn", Target: "blocked"}, {IP: "geoip:cn", Target: "direct"}}
		if err := c.validate(20530); err != nil {
			t.Fatal(err)
		}
		if err := e.activate(k, p, c); err != nil {
			t.Fatal(err)
		}
		if err := e.checkTemplate("xray", c); err != nil {
			t.Fatal(err)
		}
		if err := e.checkTemplate("sing-box", c); err != nil {
			t.Fatal(err)
		}
	}
}
func TestUpdateFailure(t *testing.T) {
	a := testApp(t)
	e := a.eng
	if err := os.WriteFile(filepath.Join(e.bin, "sing-box"), []byte("#!/bin/sh\nif [ \"$1\" = check ];then exit 0;fi\nexec sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c := boxFixture()
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	if err := e.launch("sing-box", c); err != nil {
		t.Fatal(err)
	}
	p := packageInfo{ID: random(12), Version: "v1.2.3"}
	if err := os.MkdirAll(p.folder(e.dir), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.folder(e.dir), "sing-box")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n[ \"$1\" = check ]\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.activate("sing-box", p, c); err == nil || !e.running["sing-box"].alive() || e.path("sing-box") == path {
		t.Fatal("core rollback failed")
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nif [ \"$1\" = check ];then exit 0;fi\nexec sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.activate("sing-box", p, c); err != nil {
		t.Fatal(err)
	}
	if err := e.loadManaged(); err != nil || e.path("sing-box") != path {
		t.Fatal("persistence", err)
	}
	if err := e.activate("sing-box", e.managed.Previous["sing-box"], c); err != nil || e.path("sing-box") == path {
		t.Fatal("restore bundled", err)
	}
}
func TestPanelRecovery(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "poly.db")
	s := panelState{Active: packageInfo{Version: "v0.1.1"}, Pending: packageInfo{ID: random(12), Version: "v0.1.2"}}
	if err := os.WriteFile(db, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.prepare(dir); err != nil || !s.Trial {
		t.Fatal(err)
	}
	os.WriteFile(db, []byte("changed"), 0600)
	s, err := readPanel(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.prepare(dir); err != nil || s.Trial || s.Pending.Version != "" {
		t.Fatal(err)
	}
	data, err := os.ReadFile(db)
	if err != nil || string(data) != "old" {
		t.Fatal("restore", err)
	}
	if !newer("v0.1.10", "v0.1.2") || newer("v0.1.1", "v0.1.1") {
		t.Fatal("version order")
	}
}

func TestGeoScheduleAndReferences(t *testing.T) {
	a := testApp(t)
	q := updateRequest{Action: "schedule", Target: "geo", Auto: true, Hours: 6}
	if err := a.startUpdate(q); err != nil {
		t.Fatal(err)
	}
	if err := a.eng.loadManaged(); err != nil || !a.eng.managed.Auto || a.eng.managed.Hours != 6 {
		t.Fatal("lost schedule", err)
	}
	q.Hours = 0
	if a.startUpdate(q) == nil {
		t.Fatal("invalid interval")
	}
	if a.startUpdate(updateRequest{Action: "install", Target: "geo", Sets: "../../x"}) == nil {
		t.Fatal("invalid set")
	}
	a.c = boxFixture()
	a.c.Box.Rules[0].Sets = "geoip-cn"
	if a.eng.checkGeo(a.c) == nil {
		t.Fatal("missing assets")
	}
	if a.startUpdate(updateRequest{Action: "install", Target: "geo", Sets: "geoip-us"}) == nil {
		t.Fatal("removing active ruleset")
	}
	if a.startUpdate(updateRequest{Action: "install", Target: "xray", Tag: "../../server"}) == nil {
		t.Fatal("not a tag")
	}
	if a.startUpdate(updateRequest{Action: "rollback", Target: "xray"}) == nil {
		t.Fatal("no previous version")
	}
}
func TestBoxEditing(t *testing.T) {
	a := testApp(t)
	c := boxFixture()
	c.Nodes[0].Enabled = false
	a.c = c
	shown := a.view()["Config"].(Config)
	shown.Box.Rules = append([]Rule(nil), shown.Box.Rules...)
	shown.Box.Rules[0].Disabled = true
	if err := a.change(request{Action: "network", Box: &shown.Box, Listen: c.Listen}); err != nil {
		t.Fatal(err)
	}
	if a.c.Box.Outbounds[0].Password != "pass" || !a.c.Box.Rules[0].Disabled {
		t.Fatal("sing-box credential or edit lost")
	}
	n := a.c.Nodes[0]
	n.Protocol = "vless"
	n.Secret = ""
	if err := a.change(request{Action: "save", ID: n.ID, Node: n, Revision: 1}); err == nil {
		t.Fatal("orphaned sing-box inbound")
	}
}
