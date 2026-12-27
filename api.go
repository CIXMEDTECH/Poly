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
	job             job
	panel           panelState
	restart         func()
	done            chan struct{}
	probing         bool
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
	Box                                             *BoxNetwork
	Update                                          updateRequest
	Network                                         *Network
	Rotate, ClearObfs                               bool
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
		c.Nodes[i].PrivateKey = ""
		c.Nodes[i].HasObfs = c.Nodes[i].Obfs != ""
		c.Nodes[i].Obfs = ""
	}
	c.Box.Outbounds = slices.Clone(c.Box.Outbounds)
	for i := range c.Box.Outbounds {
		c.Box.Outbounds[i].Password = ""
	}
	c.Network.Outbounds = slices.Clone(c.Network.Outbounds)
	for i := range c.Network.Outbounds {
		c.Network.Outbounds[i].Password = ""
	}
	var report *networkReport
	if c.Network.monitored() && a.eng.running["xray"].alive() {
		report = c.Network.report()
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
	return M{"Maintenance": a.maintenanceView(), "Report": report, "Config": c, "Cores": status, "Version": version, "Events": a.events, "Panel": a.settings.url(), "Stats": a.stats.sample()}
}
func mergeOutbounds(next, previous []Outbound) []Outbound {
	next = slices.Clone(next)
	for i, o := range next {
		if o.Password != "" {
			continue
		}
		for _, old := range previous {
			if old.Tag == o.Tag && old.Protocol == o.Protocol && old.Username == o.Username && old.Address == o.Address && old.Port == o.Port {
				next[i].Password = old.Password
				break
			}
		}
	}
	return next
}
func (a *app) change(q request) error {
	if a.job.Busy {
		return errors.New("正在维护，请稍后再保存配置")
	}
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
		n.HasObfs = false
		if q.Rotate {
			n.PrivateKey = ""
		}
		if q.ClearObfs {
			n.Obfs = ""
		}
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
			if n.Protocol == o.Protocol {
				if n.PrivateKey == "" && !q.Rotate && (n.Security == "reality" && o.Security == "reality" || n.Protocol == "wireguard") {
					n.PrivateKey = o.PrivateKey
				}
				if n.Obfs == "" && !q.ClearObfs {
					n.Obfs = o.Obfs
				}
			}
			if n.Protocol == o.Protocol && n.Secret == "" && !(n.Protocol == "ss2022" && n.Method != "" && n.Method != o.Method) {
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
		if q.Box != nil {
			b := *q.Box
			b.Outbounds = mergeOutbounds(b.Outbounds, c.Box.Outbounds)
			c.Box = b
		}
		if q.Network != nil {
			w := *q.Network
			w.Outbounds = mergeOutbounds(w.Outbounds, c.Network.Outbounds)
			c.Network = w
		}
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
	if err := a.eng.checkGeo(c); err != nil {
		return err
	}
	if q.Action == "network" {
		for _, k := range cores {
			if a.eng.installed(k) && render(c, k) == nil {
				if err := a.eng.checkTemplate(k, c); err != nil {
					return err
				}
			}
		}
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
	case "/api/versions":
		a.mu.Unlock()
		list, err := versions(r.Context(), q.Update.Target)
		a.mu.Lock()
		if err != nil {
			fail(400, err.Error())
			return
		}
		out.Encode(list)
		return
	case "/api/update":
		if err := a.startUpdate(q.Update); err != nil {
			fail(400, err.Error())
			return
		}
		out.Encode(a.maintenanceView())
		return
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
	case "/api/probe":
		if a.job.Busy || a.probing || q.Revision != a.c.Revision {
			fail(409, "正在测试或配置已变化，请稍后刷新")
			return
		}
		a.probing = true
		network := a.c.Network
		a.mu.Unlock()
		result, err := a.eng.testOutbound(r.Context(), network, q.ID)
		a.mu.Lock()
		a.probing = false
		if err != nil {
			fail(400, err.Error())
			return
		}
		out.Encode(result)
		return
	case "/api/export":
		for _, n := range a.c.Nodes {
			if n.ID == q.ID {
				if n.endpoint(a.c) == "" || n.needsCert() && n.Cert == "" {
					fail(400, "请先配置服务器地址或证书")
					return
				}
				n.PrivateKey = ""
				if t := a.c.certificate(n.Cert); t != nil && n.SNI == "" {
					n.SNI = t.Domain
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
