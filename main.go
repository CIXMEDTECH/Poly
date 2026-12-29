package main

import (
	"bytes"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed web/dist
var assets embed.FS

type Settings struct {
	Bind       string
	Port       int
	Hash       string
	HTTPS      bool
	AutoDomain string
	Cert, Key  []byte
}

func (s Settings) url() string {
	scheme := "http"
	if s.HTTPS {
		scheme = "https"
	}
	host := s.Bind
	if s.AutoDomain != "" && !net.ParseIP(s.Bind).IsLoopback() {
		host = s.AutoDomain
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(s.Port))
}
func (s Settings) verify() error {
	ip := net.ParseIP(s.Bind)
	if ip == nil || s.Port < 1 || s.Port > 65535 {
		return errors.New("无效 IP 或端口")
	}
	if !s.HTTPS && !ip.IsLoopback() {
		return errors.New("公开面板之前请先启用 HTTPS")
	}
	if s.HTTPS {
		if s.AutoDomain != "" && s.Port == 80 {
			return errors.New("自动签发与续期需要 TCP 80，请选择其他面板端口")
		}
		_, e := tls.X509KeyPair(s.Cert, s.Key)
		return e
	}
	return nil
}
func showSettings(dir string, s Settings) {
	fmt.Print("Poly v" + installedVersion(dir) + " ")
	if webDisabled(dir) {
		fmt.Println("纯命令行模式 · 网页面板已关闭")
	} else {
		fmt.Println(s.url(), "管理员 admin")
	}
}
func admin(file string, args []string) (Settings, error) {
	var s Settings
	data, err := os.ReadFile(file)
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	if cmd == "init" {
		if !os.IsNotExist(err) {
			return s, errors.New("设置已存在或不可访问")
		}
		s = Settings{Bind: "127.0.0.1", Port: 20530}
	} else {
		if err != nil {
			return s, errors.New("请先运行 init 初始化")
		}
		if err = json.Unmarshal(data, &s); err != nil {
			return s, err
		}
	}
	dir := filepath.Dir(file)
	if oneOf(cmd, "local", "auto-https", "https") && s.HTTPS {
		if err := remember(dir, s); err != nil {
			return s, err
		}
	}
	var pwd string
	switch cmd {
	case "serve":
		return s, nil // Web settings are checked when the listener starts.
	case "info":
		showSettings(dir, s)
		fmt.Println("面板绑定设置", s.Bind, s.Port)
		if s.AutoDomain != "" {
			fmt.Println("自动续期域名", s.AutoDomain)
		}
		return s, nil
	case "auto-domains":
		return s, listDomains(dir, s)
	case "auto-domain":
		fmt.Println(s.AutoDomain)
		return s, nil
	case "init", "reset":
		pwd = random(12)
		hash, e := bcrypt.GenerateFromPassword([]byte(pwd), 12)
		if e != nil {
			return s, e
		}
		s.Hash = string(hash)
	case "port", "bind":
		if len(args) != 2 {
			return s, errors.New("请提供端口或绑定地址")
		}
		if cmd == "port" {
			s.Port, _ = strconv.Atoi(args[1])
		} else {
			s.Bind = args[1]
		}
	case "https", "auto-https", "renew", "renew-extra":
		if (cmd == "https" && len(args) != 3) || (cmd != "https" && len(args) != 4) {
			return s, errors.New("请提供证书链、私钥及自动签发所需的域名")
		}
		old := s
		if s.Cert, err = os.ReadFile(args[1]); err != nil {
			return s, err
		}
		if s.Key, err = os.ReadFile(args[2]); err != nil {
			return s, err
		}
		if cmd == "renew-extra" {
			if old.AutoDomain == args[3] {
				return old, errors.New("当前面板证书应使用 renew")
			}
			return old, renewArchived(dir, args[3], s.Cert, s.Key)
		}
		s.AutoDomain = ""
		if cmd != "https" {
			domain := args[3]
			if net.ParseIP(domain) != nil || !strings.Contains(domain, ".") || !validHost(domain) {
				return s, errors.New("请输入完整域名")
			}
			cert := Certificate{Domain: domain, PEM: string(s.Cert), Key: string(s.Key)}
			if err := cert.check(); err != nil {
				return s, err
			}
			if cmd == "renew" {
				if !old.HTTPS || old.AutoDomain != domain {
					return s, errors.New("面板证书设置已变化，取消续期")
				}
				if bytes.Equal(old.Cert, s.Cert) && bytes.Equal(old.Key, s.Key) {
					return old, nil
				}
			} else if net.ParseIP(s.Bind).IsLoopback() {
				s.Bind = "0.0.0.0"
			}
			s.AutoDomain = domain
		}
		s.HTTPS = true
	case "local":
		s.AutoDomain = ""
		s.HTTPS = false
		s.Bind = "127.0.0.1"
		s.Key = nil
		s.Cert = nil
	default:
		return s, errors.New("serve | init | info | reset | port | bind | https | local | version")
	}
	if err = s.verify(); err != nil {
		return s, err
	}
	if !webDisabled(dir) && oneOf(cmd, "port", "bind", "init") {
		l, e := net.Listen("tcp", net.JoinHostPort(s.Bind, strconv.Itoa(s.Port)))
		if e != nil {
			return s, e
		}
		l.Close()
	}
	if s.HTTPS && oneOf(cmd, "auto-https", "https", "renew") {
		if err := remember(dir, s); err != nil {
			return s, err
		}
	}
	b, _ := json.Marshal(s)
	if err = os.WriteFile(file+".tmp", b, 0600); err != nil {
		return s, err
	}
	if err = os.Rename(file+".tmp", file); err != nil {
		return s, err
	}
	showSettings(dir, s)
	if pwd != "" {
		fmt.Println("新密码", pwd)
	}
	return s, nil
}

// The launcher stays at the bundled version across panel upgrades.
func installedVersion(dir string) string {
	if s, err := readPanel(dir); err == nil && s.Active.ID != "" && stableTag.MatchString(s.Active.Version) {
		return strings.TrimPrefix(s.Active.Version, "v")
	}
	return version
}

func main() {
	syscall.Umask(0077)
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	dir := os.Getenv("POLY_DATA")
	if dir == "" {
		dir = "data"
	}
	dir, _ = filepath.Abs(dir)
	if len(os.Args) > 1 && os.Args[1] == "current" {
		fmt.Println(installedVersion(dir))
		return
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		log.Fatal(e)
	}
	if len(os.Args) > 1 && oneOf(os.Args[1], "web", "nodes") {
		if err := runCLI(dir, os.Args[1:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "supervise" {
		if err := supervise(dir); err != nil {
			log.Fatal(err)
		}
		return
	}
	s, e := admin(filepath.Join(dir, "admin.json"), os.Args[1:])
	if e != nil {
		log.Fatal(e)
	}
	if len(os.Args) > 1 && os.Args[1] != "serve" {
		return
	}
	bin := os.Getenv("POLY_BIN")
	if bin == "" {
		bin = "/usr/local/lib/poly"
	}
	eng, c, e := openEngine(dir, bin)
	if e != nil {
		log.Fatal(e)
	}
	defer eng.close()
	if err := loadLibrary(dir, s, &c); err != nil {
		log.Fatal(err)
	}
	a := &app{settings: s, eng: eng, c: c, done: make(chan struct{})}
	defer close(a.done)
	a.panel, e = readPanel(dir)
	if e != nil {
		log.Fatal(e)
	}
	sock, err := listenControl(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer sock.Close()
	a.event("Poly v" + version + " 已启动")
	for _, k := range cores {
		one := c
		one.Nodes = nil
		if k != "xray" {
			one.Network = Network{}
		} else {
			one.Box = BoxNetwork{}
		}
		for _, n := range c.Nodes {
			if c.core(n.Protocol) == k {
				one.Nodes = append(one.Nodes, n)
			}
		}
		if err := one.validate(s.Port); err != nil {
			a.event(k + " · " + err.Error())
			continue
		}
		if err := eng.check(k, render(one, k)); err != nil {
			a.event(err.Error())
			continue
		}
		if err := eng.launch(k, one); err != nil {
			a.event(err.Error())
		}
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	a.mu.Lock()
	var webErr error
	if !webDisabled(dir) {
		webErr = a.startWeb()
		if webErr != nil {
			a.event("网页启动失败，请用 poly 检查配置 · " + webErr.Error())
		}
	}
	if a.web == nil {
		log.Println("网页面板已关闭")
	} else {
		log.Println("Poly", s.url())
	}
	if os.Getenv("POLY_SUPERVISED") == "1" {
		ready := os.NewFile(3, "readiness")
		healthy := webErr == nil
		for _, n := range c.Nodes {
			if n.Enabled && !eng.running[c.core(n.Protocol)].alive() {
				healthy = false
			}
		}
		if healthy {
			_ = json.NewEncoder(ready).Encode("v" + version)
		}
		ready.Close()
		if a.panel.Trial {
			a.panel.Previous = a.panel.Active
			a.panel.Active = a.panel.Pending
			a.panel.Message = "面板已切换到 v" + version
			a.panel.Trial = false
			a.panel.Pending = packageInfo{}
		}
		a.restart = func() { time.Sleep(time.Second); stop <- syscall.SIGTERM }
	}
	a.mu.Unlock()
	go a.detectAddress()
	go a.scheduleGeo()
	go a.acceptControl(sock)
	<-stop
	sock.Close()
	a.mu.Lock()
	a.stopWeb()
}

func (a *app) startWeb() error {
	s := a.settings
	if err := s.verify(); err != nil {
		return err
	}
	root, _ := fs.Sub(assets, "web/dist")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", a.api)
	mux.Handle("/", http.FileServerFS(root))
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 50 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	l, e := net.Listen("tcp", net.JoinHostPort(s.Bind, strconv.Itoa(s.Port)))
	if e != nil {
		return e
	}
	if s.HTTPS {
		pair, _ := tls.X509KeyPair(s.Cert, s.Key)
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	}
	a.web = &srv
	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Print(err)
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.web == &srv {
				a.stopWeb()
			}
		}
	}()
	return nil
}
func (a *app) stopWeb() {
	if a.web != nil {
		a.web.Close()
		a.web = nil
	}
	a.token = ""
}
