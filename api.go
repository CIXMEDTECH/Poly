package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

type app struct {
	mu              sync.Mutex
	eng             *engine
	settings        Settings
	c               Config
	token           string
	expires, window time.Time
	failures        int
	events          []M
	stats           metrics
}
type request struct {
	Username, Password, Action, ID, Address, Listen string
	Revision                                        int
	Node                                            Node
	Cert                                            Certificate
}

func (a *app) event(msg string) {
	log.Print(msg)
	a.events = append([]M{{"Time": time.Now(), "Message": msg}}, a.events...)
	if len(a.events) > 100 {
		a.events = a.events[:100]
	}
}
func (a *app) view() M {
	c := a.c
	c.Certs = slices.Clone(c.Certs)
	c.Nodes = slices.Clone(c.Nodes)
	for i := range c.Certs {
		c.Certs[i].Key = ""
		c.Certs[i].PEM = ""
	}
	for i := range c.Nodes {
		c.Nodes[i].Secret = ""
	}
	status := M{}
	for _, k := range cores {
		state := "未安装"
		if a.eng.installed(k) {
			state = "待机"
		}
		if a.eng.running[k].alive() {
			state = "运行中"
		} else if slices.ContainsFunc(c.Nodes, func(n Node) bool { return n.Enabled && protocols[n.Protocol] == k }) {
			state = "异常"
		}
		status[k] = state
	}
	return M{"Config": c, "Cores": status, "Version": version, "Events": a.events, "Panel": a.settings.url(), "Stats": a.stats.sample()}
}
func (a *app) change(q request) error {
	if q.Revision != a.c.Revision {
		return errors.New("配置已更新，请刷新后重试")
	}
	c := a.c
	c.Nodes = slices.Clone(c.Nodes)
	c.Certs = slices.Clone(c.Certs)
	idx := slices.IndexFunc(c.Nodes, func(n Node) bool { return n.ID == q.ID })
	msg := ""
	switch q.Action {
	case "save":
		n := q.Node
		if q.ID == "" {
			n.ID = uuid.NewString()
			c.Nodes = append(c.Nodes, n)
			msg = "已创建节点"
		} else {
			if idx < 0 {
				return errors.New("节点不存在")
			}
			o := c.Nodes[idx]
			n.ID = o.ID
			if n.Protocol == o.Protocol && n.Secret == "" {
				n.Secret = o.Secret
			}
			c.Nodes[idx] = n
			msg = "已修改节点"
		}
	case "toggle", "delete":
		if idx < 0 {
			return errors.New("节点不存在")
		}
		if q.Action == "toggle" {
			c.Nodes[idx].Enabled = !c.Nodes[idx].Enabled
			msg = "已切换节点状态"
		} else {
			c.Nodes = slices.Delete(c.Nodes, idx, idx+1)
			msg = "已删除节点"
		}
	case "network":
		c.Address = strings.TrimSpace(q.Address)
		c.Listen = strings.TrimSpace(q.Listen)
		msg = "已更新网络设置"
	case "certificate":
		cert := q.Cert
		cert.Domain = strings.TrimSpace(cert.Domain)
		if err := cert.check(); err != nil {
			return err
		}
		cert.ID = uuid.NewString()
		msg = "已导入证书"
		if q.ID != "" {
			i := slices.IndexFunc(c.Certs, func(v Certificate) bool { return v.ID == q.ID })
			if i < 0 || c.Certs[i].Domain != cert.Domain {
				return errors.New("替换证书时域名必须一致")
			}
			cert.ID = q.ID
			c.Certs[i] = cert
			msg = "已替换证书"
		} else {
			c.Certs = append(c.Certs, cert)
		}
	case "removeCert":
		if c.certificate(q.ID) == nil {
			return errors.New("证书不存在")
		}
		c.Certs = slices.DeleteFunc(c.Certs, func(v Certificate) bool { return v.ID == q.ID })
		msg = "已移除证书"
	case "retry":
		msg = "已重新检查运行状态"
	default:
		return errors.New("未知操作")
	}
	c.Revision++
	if err := c.validate(a.settings.Port); err != nil {
		return err
	}
	if err := a.eng.apply(a.c, c); err != nil {
		return err
	}
	a.c = c
	a.event(fmt.Sprintf("%s · #%d", msg, c.Revision))
	return nil
}
func (a *app) api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	out := json.NewEncoder(w)
	fail := func(code int, msg string) { w.WriteHeader(code); out.Encode(M{"error": msg}) }
	if r.Method != "POST" || r.Header.Get("X-Poly") != "1" || r.Header.Get("Content-Type") != "application/json" {
		fail(403, "无效请求")
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		fail(403, "仅允许同源操作")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host && origin != "http://"+r.Host {
		fail(403, "来源不匹配")
		return
	}
	var q request
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&q) != nil {
		fail(400, "请求内容或大小不正确")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cookie := func(value string, age int) {
		http.SetCookie(w, &http.Cookie{Name: "poly", Value: value, Path: "/api/", HttpOnly: true, Secure: a.settings.HTTPS, SameSite: http.SameSiteStrictMode, MaxAge: age})
	}
	if r.URL.Path == "/api/login" {
		if time.Since(a.window) > time.Minute {
			a.failures = 0
			a.window = time.Now()
		}
		if a.failures >= 6 {
			fail(429, "尝试过于频繁，请稍后再试")
			return
		}
		if bcrypt.CompareHashAndPassword([]byte(a.settings.Hash), []byte(q.Password)) != nil || q.Username != "admin" {
			a.failures++
			fail(401, "账号或密码错误")
			return
		}
		a.token = random(32)
		a.expires = time.Now().Add(12 * time.Hour)
		a.failures = 0
		cookie(a.token, 43200)
		a.event("管理员已登录")
		out.Encode(a.view())
		return
	}
	ck, err := r.Cookie("poly")
	if err != nil || a.token == "" || ck.Value != a.token || time.Now().After(a.expires) {
		fail(401, "请登录")
		return
	}
	switch r.URL.Path {
	case "/api/logout":
		a.token = ""
		cookie("", -1)
		out.Encode(M{})
		return
	case "/api/change":
		if err := a.change(q); err != nil {
			fail(400, err.Error())
			return
		}
	case "/api/export":
		for _, n := range a.c.Nodes {
			if n.ID == q.ID {
				if n.endpoint(a.c) == "" || needsCert(n.Protocol) && n.Cert == "" {
					fail(400, "请先配置服务器地址或证书")
					return
				}
				out.Encode(M{"Node": n, "Host": n.endpoint(a.c)})
				return
			}
		}
		fail(404, "节点不存在")
		return
	case "/api/state":
	default:
		fail(404, "页面不存在")
		return
	}
	out.Encode(a.view())
}
