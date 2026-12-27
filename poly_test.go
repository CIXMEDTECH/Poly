package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(12), DNSNames: []string{"box.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := x509.MarshalPKCS8PrivateKey(k)
	return Certificate{ID: uuid.NewString(), Domain: tpl.DNSNames[0], PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}
}
func testApp(t *testing.T) *app {
	t.Helper()
	dir := t.TempDir()
	eng, c, err := openEngine(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.close)
	h, _ := bcrypt.GenerateFromPassword([]byte("testpass"), bcrypt.MinCost)
	return &app{eng: eng, c: c, settings: Settings{Port: 20530, Hash: string(h)}}
}
func TestPanelAuthAndLifecycle(t *testing.T) {
	a := testApp(t)
	var ck *http.Cookie
	call := func(code int, path string, payload M) string {
		t.Helper()
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest("POST", "/api/"+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Poly", "1")
		if ck != nil {
			req.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		a.api(w, req)
		if w.Code != code {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if path == "login" && code == 200 {
			ck = w.Result().Cookies()[0]
			if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
				t.Fatal("session cookie")
			}
		}
		return w.Body.String()
	}
	call(401, "state", M{})
	call(401, "login", M{"Username": "admin", "Password": "wrong"})
	call(200, "login", M{"Username": "admin", "Password": "testpass"})
	call(200, "change", M{"Action": "network", "Listen": "127.0.0.1", "Address": "box.example.org"})
	call(400, "change", M{"Action": "network", "Listen": "127.0.0.1", "Revision": 0})
	call(200, "change", M{"Action": "save", "Revision": 1, "Node": Node{Protocol: "ss2022", Port: 12444}})
	n := a.c.Nodes[0]
	if n.Secret == "" || strings.Contains(call(200, "state", M{}), n.Secret) {
		t.Fatal("unexpected secret")
	}
	if !strings.Contains(call(200, "export", M{"ID": n.ID}), n.Secret) {
		t.Fatal("missing export")
	}
	call(400, "change", M{"Action": "toggle", "ID": n.ID, "Revision": 2})
	if a.c.Nodes[0].Enabled || a.c.Revision != 2 {
		t.Fatal("failed change was committed")
	}
	n.Secret = ""
	n.Name = "edited"
	call(200, "change", M{"Action": "save", "ID": n.ID, "Node": n, "Revision": 2})
	eng, saved, e := openEngine(a.eng.dir, a.eng.bin)
	if e != nil {
		t.Fatal(e)
	}
	defer eng.close()
	if saved.Nodes[0].Name != "edited" || saved.Nodes[0].Secret != a.c.Nodes[0].Secret {
		t.Fatal("persistence")
	}
	call(200, "change", M{"Action": "delete", "ID": n.ID, "Revision": 3})
	call(200, "logout", M{})
	call(401, "state", M{})
}
func TestCertificate(t *testing.T) {
	a := testApp(t)
	cert := fixture(t)
	other := fixture(t)
	other.Key = cert.Key
	if other.check() == nil {
		t.Fatal("accepted wrong key")
	}
	if err := a.change(request{Action: "certificate", Cert: cert}); err != nil {
		t.Fatal(err)
	}
	id := a.c.Certs[0].ID
	if err := a.change(request{Action: "save", Node: Node{Protocol: "vless", Cert: id, Port: 443}, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if err := a.change(request{Action: "removeCert", ID: id, Revision: 2}); err == nil {
		t.Fatal("removed referenced cert")
	}
	if err := a.change(request{Action: "certificate", ID: id, Cert: fixture(t), Revision: 2}); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(a.view())
	if bytes.Contains(b, []byte("PRIVATE KEY")) || a.c.Certs[0].ID != id {
		t.Fatal("certificate replacement")
	}
}
func TestPortsAndSettings(t *testing.T) {
	c := Config{Listen: "0.0.0.0", Nodes: []Node{{Protocol: "socks", Enabled: true, Port: 1080}, {Protocol: "mixed", Enabled: true, Port: 1080}}}
	if c.validate(20530) == nil {
		t.Fatal("port collision")
	}
	c.Nodes = c.Nodes[:1]
	if c.validate(1080) == nil {
		t.Fatal("panel collision")
	}
	if (Settings{Bind: "0.0.0.0", Port: 1234}).verify() == nil {
		t.Fatal("public plaintext panel")
	}
	if (Settings{Bind: "127.0.0.1", Port: 1234}).verify() != nil {
		t.Fatal("loopback")
	}
}
func TestProtocols(t *testing.T) {
	cert := fixture(t)
	c := Config{Listen: "127.0.0.1", Address: cert.Domain, Certs: []Certificate{cert}}
	for p := range protocols {
		n := Node{ID: uuid.NewString(), Protocol: p, Port: 35200 + len(c.Nodes), Enabled: true, Cert: cert.ID}
		if p == "tunnel" {
			n.Destination = "127.0.0.1"
			n.DestinationPort = 31001
		}
		c.Nodes = append(c.Nodes, n)
		if streamProtocol(p) && protocols[p] == "xray" {
			n.ID = uuid.NewString()
			n.Port++
			n.Transport = "ws"
			c.Nodes = append(c.Nodes, n)
		}
	}
	if err := c.validate(20530); err != nil {
		t.Fatal(err)
	}
	a := testApp(t)
	for _, k := range cores {
		if !json.Valid(render(c, k)) {
			t.Fatal(k)
		}
	}
	bin := os.Getenv("POLY_TEST_CORES")
	if bin == "" {
		t.Log("native executables not supplied")
		return
	}
	a.eng.bin = bin
	if err := a.eng.apply(a.c, c); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	for _, k := range cores {
		if !a.eng.running[k].alive() {
			t.Fatal(k)
		}
	}
}
func TestDBRollback(t *testing.T) {
	a := testApp(t)
	a.eng.db.Close()
	if a.change(request{Action: "network", Listen: "127.0.0.1"}) == nil || a.c.Revision != 0 || a.c.Listen != "0.0.0.0" {
		t.Fatal("rollback failed")
	}
}
func TestCoreRollback(t *testing.T) {
	a := testApp(t)
	code := "#!/bin/sh\nif [ \"$1\" = check ]; then exit 0; fi\nif grep -q force-failure \"$3\"; then exit 1; fi\nexec sleep 30\n"
	if err := os.WriteFile(filepath.Join(a.eng.bin, "sing-box"), []byte(code), 0700); err != nil {
		t.Fatal(err)
	}
	n := Node{ID: uuid.NewString(), Protocol: "socks", Port: 36987, Enabled: true}
	old := Config{Listen: "127.0.0.1", Nodes: []Node{n}}
	if err := old.validate(20530); err != nil {
		t.Fatal(err)
	}
	if err := a.eng.launch("sing-box", old); err != nil {
		t.Fatal(err)
	}
	before := a.eng.running["sing-box"]
	n.Secret = "force-failure"
	candidate := Config{Listen: old.Listen, Nodes: []Node{n}}
	if a.eng.apply(old, candidate) == nil {
		t.Fatal("bad process accepted")
	}
	if a.eng.running["sing-box"] == before || !a.eng.running["sing-box"].alive() {
		t.Fatal("old process not restored")
	}
}

func TestAutomaticPanelTLS(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "admin.json")
	chain, key := filepath.Join(dir, "chain"), filepath.Join(dir, "key")
	write := func(path string, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(file, `{"Bind":"127.0.0.1","Port":20531,"Hash":"keep"}`)
	cert := fixture(t)
	write(chain, cert.PEM)
	write(key, cert.Key)
	run := func(args ...string) Settings {
		t.Helper()
		s, err := admin(file, args)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := admin(file, []string{"auto-https", chain, key, "other.example.org"}); err == nil || run("serve").HTTPS {
		t.Fatal("incorrect domain should not change settings")
	}
	s := run("auto-https", chain, key, cert.Domain)
	if !s.HTTPS || s.Bind != "0.0.0.0" || s.url() != "https://box.example.org:20531" || s.Hash != "keep" {
		t.Fatal("incorrect automatic HTTPS settings")
	}
	if _, err := admin(file, []string{"port", "80"}); err == nil {
		t.Fatal("must reserve HTTP challenge port")
	}
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	run("renew", chain, key, cert.Domain)
	after, err := os.Stat(file)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("unchanged certificate was rewritten")
	}
	next := fixture(t)
	write(chain, next.PEM)
	if _, err := admin(file, []string{"renew", chain, key, cert.Domain}); err == nil || string(run("serve").Cert) != cert.PEM {
		t.Fatal("mismatched renewal should preserve original")
	}
	write(key, next.Key)
	run("renew", chain, key, cert.Domain)
	if s = run("serve"); string(s.Cert) != next.PEM || s.AutoDomain != cert.Domain || s.Port != 20531 {
		t.Fatal("renewal did not persist")
	}
	if run("https", chain, key).AutoDomain != "" {
		t.Fatal("manual import must disable renewal")
	}
	if _, err := admin(file, []string{"renew", chain, key, cert.Domain}); err == nil {
		t.Fatal("stale renewal replaced manual certificate")
	}
	run("auto-https", chain, key, cert.Domain)
	if s = run("local"); s.HTTPS || s.Bind != "127.0.0.1" || s.AutoDomain != "" || s.Key != nil {
		t.Fatal("local mode did not clear HTTPS")
	}
}
