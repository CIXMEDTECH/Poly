package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type maintenance struct {
	Active, Previous map[string]packageInfo
	Auto             bool
	Hours            int
	Checked          time.Time
	GeoError         string
}
type job struct {
	Busy            bool
	Target, Message string
	Failed          bool
}
type updateRequest struct {
	Action, Target, Tag, Sets string
	Auto                      bool
	Hours                     int
}

var idPattern = regexp.MustCompile("^[0-9a-f]{24}$")

func atomicJSON(file string, v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	tmp, e := os.CreateTemp(filepath.Dir(file), ".save-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(data)
	if e == nil {
		e = tmp.Sync()
	}
	e = errors.Join(e, tmp.Close())
	if e != nil {
		return e
	}
	return os.Rename(tmp.Name(), file)
}
func readJSON(file string, v any) error {
	data, e := os.ReadFile(file)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	return json.Unmarshal(data, v)
}
func (e *engine) loadManaged() error {
	w := maintenance{Hours: 24, Active: map[string]packageInfo{}, Previous: map[string]packageInfo{}}
	if err := readJSON(filepath.Join(e.dir, "managed.json"), &w); err != nil {
		return err
	}
	if w.Active == nil || w.Previous == nil || w.Hours < 1 || w.Hours > 168 {
		return errors.New("更新记录无效")
	}
	for _, m := range []map[string]packageInfo{w.Active, w.Previous} {
		for k, v := range m {
			if !oneOf(k, "xray", "sing-box", "geo") || v.ID != "" && !idPattern.MatchString(v.ID) {
				return errors.New("组件记录无效")
			}
		}
	}
	e.managed = w
	return nil
}
func (e *engine) persist(w maintenance) error {
	if err := atomicJSON(filepath.Join(e.dir, "managed.json"), w); err != nil {
		return err
	}
	e.managed = w
	return nil
}
func (e *engine) prepare(cmd *exec.Cmd) {
	cmd.Dir = e.dir
	if p := e.managed.Active["geo"]; p.ID != "" {
		cmd.Dir = p.folder(e.dir)
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+cmd.Dir)
	}
}
func (e *engine) checkTemplate(k string, c Config) error {
	body := render(c, k)
	if body == nil {
		cfg := M{}
		if k == "xray" {
			c.Network.apply(cfg)
		} else {
			c.Box.apply(cfg)
		}
		body, _ = json.Marshal(cfg)
	}
	return e.check(k, body)
}
func (e *engine) checkGeo(c Config) error {
	p := e.managed.Active["geo"]
	for _, s := range c.Box.sets() {
		if !slices.Contains(p.Sets, s) {
			return fmt.Errorf("请先在设置 → 地理数据库下载 %s", s)
		}
	}
	if p.ID == "" {
		for _, r := range c.Network.Rules {
			if !r.Disabled && (strings.Contains(r.Domain, "geosite:") || strings.Contains(expandIPs(r.IP+r.Source), "geoip:")) {
				return errors.New("请先在设置中下载 GeoIP 和 GeoSite")
			}
		}
	}
	return nil
}
func (e *engine) activate(k string, p packageInfo, c Config) error {
	w := e.managed
	w.Active = maps.Clone(w.Active)
	w.Previous = maps.Clone(w.Previous)
	old := w.Active[k]
	obsolete := w.Previous[k]
	if old.ID == p.ID {
		return nil
	}
	w.Previous[k] = old
	w.Active[k] = p
	candidate := *e
	candidate.managed = w
	targets := []string{k}
	if k == "geo" {
		targets = []string{"xray"}
		if err := candidate.checkGeo(c); err != nil {
			return err
		}
		if len(c.Box.sets()) > 0 {
			targets = append(targets, "sing-box")
		}
		if candidate.installed("xray") {
			test := M{}
			Network{Rules: []Rule{{IP: "geoip:cn", Target: "direct"}, {Domain: "geosite:cn", Target: "direct"}}}.apply(test)
			b, _ := json.Marshal(test)
			if err := candidate.check("xray", b); err != nil {
				return fmt.Errorf("Geo 数据验证失败: %w", err)
			}
		}
		if candidate.installed("sing-box") && len(p.Sets) > 0 {
			test := M{}
			BoxNetwork{Rules: []Rule{{Target: "direct", Sets: strings.Join(p.Sets, ",")}}}.apply(test)
			b, _ := json.Marshal(test)
			if err := candidate.check("sing-box", b); err != nil {
				return err
			}
		}
	}
	for _, core := range targets {
		if k == "geo" && !candidate.installed(core) {
			continue
		}
		if err := candidate.checkTemplate(core, c); err != nil {
			return err
		}
	}
	var changed []string
	restore := func(err error) error {
		for _, core := range changed {
			e.stop(core)
			err = errors.Join(err, e.launch(core, c))
		}
		return err
	}
	for _, core := range targets {
		if render(c, core) == nil {
			continue
		}
		changed = append(changed, core)
		e.stop(core)
		if err := candidate.launch(core, c); err != nil {
			return restore(err)
		}
	}
	if err := e.persist(w); err != nil {
		return restore(err)
	}
	if obsolete.ID != "" && obsolete.ID != old.ID && obsolete.ID != p.ID {
		os.RemoveAll(obsolete.folder(e.dir))
	}
	return nil
}

func (a *app) maintenanceView() M {
	e := a.eng
	result := M{}
	for _, k := range cores {
		current := e.managed.Active[k].Version
		if current == "" {
			current = e.bundled[k]
		}
		prev, can := e.managed.Previous[k]
		if can && prev.ID == "" {
			prev.Version = e.bundled[k]
		}
		result[k] = M{"Version": current, "Previous": prev.Version, "CanRollback": can && prev.Version != ""}
	}
	g := e.managed.Active["geo"]
	result["geo"] = M{"Version": g.Version, "Sets": g.Sets, "Installed": g.Installed, "Checked": e.managed.Checked, "Auto": e.managed.Auto, "Hours": e.managed.Hours, "Error": e.managed.GeoError}
	result["job"] = a.job
	result["panel"] = M{"Version": "v" + version, "Enabled": a.restart != nil, "Previous": a.panel.Previous.Version, "Message": a.panel.Message}
	return result
}
func (a *app) startUpdate(q updateRequest) error {
	if a.job.Busy || a.probing {
		return errors.New("有其他维护任务正在执行")
	}
	e := a.eng
	k := q.Target
	if q.Action == "schedule" && k == "geo" {
		if q.Hours < 1 || q.Hours > 168 {
			return errors.New("更新间隔应为 1–168 小时")
		}
		w := e.managed
		w.Auto = q.Auto
		w.Hours = q.Hours
		return e.persist(w)
	}
	if !oneOf(k, "xray", "sing-box", "geo", "panel") || !oneOf(q.Action, "install", "rollback") {
		return errors.New("更新操作无效")
	}
	if k == "panel" && a.restart == nil {
		return errors.New("请使用新版安装包的受管服务启用面板 OTA")
	}
	if q.Action == "rollback" {
		if k == "panel" {
			if a.panel.Previous.Version == "" {
				return errors.New("没有可回退版本")
			}
		} else if prev, ok := e.managed.Previous[k]; !ok || k == "geo" || (prev.ID == "" && e.bundled[k] == "") {
			return errors.New("没有可回退版本")
		}
	}
	sets := parts(strings.ToLower(q.Sets))
	slices.Sort(sets)
	sets = slices.Compact(sets)
	if len(sets) > 24 {
		return errors.New("每次最多管理 24 个规则集")
	}
	for _, s := range sets {
		if !setPattern.MatchString(s) {
			return errors.New("规则集示例：geoip-cn,geosite-cn")
		}
	}
	if k == "geo" {
		for _, s := range a.c.Box.sets() {
			if !slices.Contains(sets, s) {
				return fmt.Errorf("规则正在使用 %s，请保留", s)
			}
		}
	}
	if k != "geo" && q.Tag != "" && q.Tag != "latest" && !stableTag.MatchString(q.Tag) {
		return errors.New("版本格式应为 vX.Y.Z")
	}
	a.job = job{Busy: true, Target: k, Message: "正在核对版本和下载摘要"}
	go a.update(q, sets)
	return nil
}
func (a *app) update(q updateRequest, sets []string) {
	a.mu.Lock()
	e, k := a.eng, q.Target
	old := e.managed.Active[k]
	if old.ID == "" {
		old.Version = e.bundled[k]
	}
	p := e.managed.Previous[k]
	if k == "panel" {
		p = a.panel.Previous
	}
	a.mu.Unlock()
	var err error
	if q.Action != "rollback" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		p, err = stage(ctx, e.dir, k, q.Tag, sets, old)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := false
	if err == nil && q.Action != "rollback" && p.ID != "" && p.ID != old.ID {
		defer func() {
			if !keep {
				os.RemoveAll(p.folder(e.dir))
			}
		}()
	}
	msg := "已切换到 " + p.Version
	if err == nil {
		switch {
		case k == "panel":
			err = a.queuePanel(p, q.Action == "rollback")
			if err == nil {
				keep = true
				a.job.Message = "面板即将重启，请稍后重新登录"
				a.event(a.job.Message)
				go a.restart()
				return
			}
		case q.Action == "install" && p.ID == old.ID:
			msg = "已是当前版本"
		default:
			err = e.activate(k, p, a.c)
			keep = err == nil
			if p.ID == "" {
				msg = "已恢复安装包内核"
			}
		}
	}
	if k == "geo" {
		w := e.managed
		w.Checked = time.Now()
		w.GeoError = ""
		if err != nil {
			w.GeoError = err.Error()
		}
		err = errors.Join(err, e.persist(w))
	}
	if err != nil {
		msg = err.Error()
	}
	a.job = job{Target: k, Message: msg, Failed: err != nil}
	a.event(k + " · " + msg)
}
func (a *app) scheduleGeo() {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-a.done:
			return
		case <-timer.C:
			a.mu.Lock()
			w := a.eng.managed
			next := w.Checked.Add(time.Duration(w.Hours) * time.Hour)
			if w.GeoError != "" {
				next = w.Checked.Add(time.Hour)
			}
			if w.Auto && time.Now().After(next) && !a.job.Busy && !a.probing {
				_ = a.startUpdate(updateRequest{Action: "install", Target: "geo", Sets: strings.Join(w.Active["geo"].Sets, ",")})
			}
			a.mu.Unlock()
			timer.Reset(time.Minute)
		}
	}
}
