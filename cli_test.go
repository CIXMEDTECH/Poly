package main

import (
	"bytes"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRandomNodePort(t *testing.T) {
	a := testApp(t)
	a.c.Network.Stats = true
	for i := 10000; i < 30000; i += 500 {
		a.c.Nodes = append(a.c.Nodes, Node{Protocol: "tunnel", Port: i, PortEnd: i + 499})
	}
	prev := 31000
	for range 20 {
		port, err := a.suggestPort(prev, 2)
		if err != nil || port < 30000 || port+2 >= 60000 || port == prev || port <= 39109 && 39109 <= port+2 {
			t.Fatalf("port %d · %v", port, err)
		}
		prev = port
	}
	if _, err := a.suggestPort(0, maxTunnelPorts); err == nil {
		t.Fatal("allowed invalid range")
	}
}

func TestWebSwitch(t *testing.T) {
	a := testApp(t)
	a.settings.Bind = "127.0.0.1"
	a.token = "invalidate-me"
	defer a.stopWeb()
	dir := a.eng.dir
	if _, err := a.webMode("off"); err != nil || !webDisabled(dir) || a.token != "" {
		t.Fatal("disable", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a.settings.Port = l.Addr().(*net.TCPAddr).Port
	if _, err = a.webMode("on"); err == nil || !webDisabled(dir) {
		t.Fatal("failed bind must keep web disabled")
	}
	l.Close()
	if _, err = a.webMode("on"); err != nil || webDisabled(dir) {
		t.Fatal("enable", err)
	}
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if _, err = a.webMode("off"); err != nil {
		t.Fatal(err)
	}
	if conn, err = net.Dial("tcp", l.Addr().String()); err == nil {
		conn.Close()
		t.Fatal("web still listening")
	}
}

func TestLocalControl(t *testing.T) {
	a := testApp(t)
	// Keep the Unix socket pathname under the macOS limit even on long TMPDIRs.
	dir, err := os.MkdirTemp("/tmp", "poly-cli-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket, err := listenControl(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if f, e := os.Stat(filepath.Join(dir, "control.sock")); e != nil || f.Mode().Perm() != 0600 {
		t.Fatal("socket permissions", e)
	}
	if other, e := listenControl(dir); e == nil {
		other.Close()
		t.Fatal("replaced active socket")
	}
	a.c.Address = "node.example.org"
	n := Node{Name: "before", Protocol: "vless", Security: "reality", SNI: "one.example.org", Port: 27777, Flow: "xtls-rprx-vision"}
	if err = a.change(request{Action: "save", Node: n}); err != nil {
		t.Fatal(err)
	}
	n = a.c.Nodes[0]
	go a.acceptControl(socket)
	snapshot := func() Config {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.c
	}
	run := func(cmd string, inputs ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runCLI(dir, []string{"nodes", cmd}, strings.NewReader(strings.Join(inputs, "\n")+"\n"), &out); err != nil {
			t.Fatal(cmd, err)
		}
		return out.String()
	}
	if out := run("list"); strings.Contains(out, n.Secret) || strings.Contains(out, n.PrivateKey) {
		t.Fatal("leaked credentials")
	}
	run("edit", "1", "after", "", "", "", "", "", "two.example.org", "", "", "", "", "y")
	got := snapshot().Nodes[0]
	if got.Name != "after" || got.Target != "two.example.org:443" || got.Enabled || got.Secret != n.Secret || got.PrivateKey != n.PrivateKey {
		t.Fatal("edit lost settings")
	}
	exported := run("export", "1", "y")
	_, link, ok := strings.Cut(exported, "\nvless://")
	if !ok || strings.Contains(exported, n.PrivateKey) {
		t.Fatal("unsafe or missing export")
	}
	u, e := url.Parse("vless://" + strings.TrimSpace(link))
	if e != nil || u.Query().Get("flow") != n.Flow || u.Query().Get("pbk") != n.PublicKey || u.Query().Get("sni") != "two.example.org" || u.Port() != strconv.Itoa(n.Port) {
		t.Fatal("client link")
	}
	if _, err := localRequest(dir, request{Action: "delete", ID: n.ID, Revision: 1}); err == nil {
		t.Fatal("stale update accepted")
	}
	run("delete", "1", "q")
	if len(snapshot().Nodes) != 1 {
		t.Fatal("ignored cancel")
	}
	run("delete", "1", "y")
	if len(snapshot().Nodes) != 0 {
		t.Fatal("delete failed")
	}
}

func TestCLIProtocolChoices(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range protocolOrder {
		if protocols[p] == "" || seen[p] {
			t.Fatal(p)
		}
		seen[p] = true
	}
	if len(seen) != len(protocols) {
		t.Fatal("missing protocol")
	}
}

func TestCLIUpgrade(t *testing.T) {
	dir := t.TempDir()
	old := packageInfo{ID: random(12), Version: "v0.1.2"}
	state := panelState{Active: old, Previous: old, Pending: old}
	if err := state.prepareService(dir); err != nil {
		t.Fatal(err)
	}
	saved, err := readPanel(dir)
	if err != nil || saved.Active.ID != "" || saved.Active.Version != "v"+version || saved.Trial || saved.Pending.Version != "" || saved.Previous.Version != "" {
		t.Fatal("legacy web-only service selected", err)
	}
	state.Active = packageInfo{ID: random(12), Version: "v0.2.0"}
	if err := state.prepareService(dir); err != nil || state.Active.Version != "v0.2.0" {
		t.Fatal("newer service overwritten", err)
	}
}
