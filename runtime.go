package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	_ "modernc.org/sqlite"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

type process struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func (p *process) alive() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}
func (p *process) stop() {
	if !p.alive() {
		return
	}
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
}

type engine struct {
	managed  maintenance
	bundled  map[string]string
	dir, bin string
	db       *sql.DB
	running  map[string]*process
}

func openEngine(dir, bin string) (*engine, Config, error) {
	c := Config{Listen: "0.0.0.0", Nodes: []Node{}, Certs: []Certificate{}}
	db, e := sql.Open("sqlite", filepath.Join(dir, "poly.db"))
	if e != nil {
		return nil, c, e
	}
	db.SetMaxOpenConns(1)
	_, e = db.Exec("CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY, body BLOB NOT NULL)")
	if e != nil {
		return nil, c, e
	}
	var raw []byte
	e = db.QueryRow("SELECT body FROM config WHERE id=1").Scan(&raw)
	if e == nil {
		e = json.Unmarshal(raw, &c)
		// Backfill fields absent from v0.1.0 before comparing native configs.
		if e == nil {
			for i := range c.Nodes {
				if c.Nodes[i].Protocol != "tunnel" {
					_ = c.Nodes[i].options()
				}
			}
		}
	} else if e == sql.ErrNoRows {
		e = nil
	}
	if e != nil {
		db.Close()
		return nil, c, e
	}
	bin, e = filepath.Abs(bin)
	if e != nil {
		db.Close()
		return nil, c, e
	}
	eng := &engine{dir: dir, bin: bin, db: db, running: map[string]*process{}, bundled: map[string]string{}}
	if e = eng.loadManaged(); e != nil {
		db.Close()
		return nil, c, e
	}
	for _, k := range cores {
		eng.bundled[k] = programVersion(filepath.Join(bin, k))
	}
	return eng, c, nil
}
func (e *engine) path(k string) string {
	if p := e.managed.Active[k]; p.ID != "" {
		return filepath.Join(p.folder(e.dir), k)
	}
	return filepath.Join(e.bin, k)
}
func (e *engine) installed(k string) bool {
	s, err := os.Stat(e.path(k))
	return err == nil && s.Mode().IsRegular() && s.Mode()&0111 != 0
}
func render(c Config, k string) []byte {
	var ins []M
	for _, n := range c.Nodes {
		if n.Enabled && c.core(n.Protocol) == k {
			for _, item := range n.listeners() {
				ins = append(ins, item.inbound(c))
			}
		}
	}
	if len(ins) == 0 {
		return nil
	}
	cfg := M{"inbounds": ins}
	if k == "xray" {
		c.Network.apply(cfg)
	} else {
		c.Box.apply(cfg)
	}
	c.expandTags(cfg, k)
	b, _ := json.Marshal(cfg)
	return b
}
func (e *engine) check(k string, body []byte) error {
	if body == nil {
		return nil
	}
	if !e.installed(k) {
		return fmt.Errorf("未安装 %s，请先安装内核或停用节点后保存", k)
	}
	f, err := os.CreateTemp(e.dir, "check-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(body)
	f.Close()
	if err != nil {
		return err
	}
	args := []string{"check", "-c", f.Name()}
	if k == "xray" {
		args = []string{"run", "-test", "-config", f.Name()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.path(k), args...)
	e.prepare(cmd)
	if cmd.Run() != nil {
		return fmt.Errorf("%s 未通过配置校验，请检查内核版本、协议和证书", k)
	}
	return nil
}
func (e *engine) launch(k string, c Config) error {
	body := render(c, k)
	if body == nil {
		return nil
	}
	file := filepath.Join(e.dir, k+".json")
	if err := os.WriteFile(file, body, 0600); err != nil {
		return err
	}
	args := []string{"run", "-c", file}
	if k == "xray" {
		args = []string{"run", "-config", file}
	}
	cmd := exec.Command(e.path(k), args...)
	e.prepare(cmd)
	if k == "xray" {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	p := &process{cmd, make(chan struct{})}
	e.running[k] = p
	go func() { cmd.Wait(); close(p.done) }()
	select {
	case <-p.done:
		return fmt.Errorf("%s 启动失败，请检查端口占用与监听地址", k)
	case <-time.After(450 * time.Millisecond):
	}
	return nil
}
func (e *engine) stop(k string) {
	e.running[k].stop()
	delete(e.running, k)
	os.Remove(filepath.Join(e.dir, k+".json"))
}
func (e *engine) close() {
	for _, k := range cores {
		e.stop(k)
	}
	e.db.Close()
}
func probe(c Config, active map[string]*process, old Config) error {
	for _, n := range c.Nodes {
		if !n.Enabled {
			continue
		}
		for _, n := range n.listeners() {
			for _, proto := range n.networks() {
				owned := slices.ContainsFunc(old.Nodes, func(o Node) bool {
					return o.Enabled && active[old.core(o.Protocol)].alive() && o.Port <= n.Port && n.Port <= o.lastPort() && o.listen(old) == n.listen(c) && slices.Contains(o.networks(), proto)
				})
				if owned {
					continue
				}
				addr := net.JoinHostPort(n.listen(c), strconv.Itoa(n.Port))
				if proto == "tcp" {
					l, err := net.Listen(proto, addr)
					if err == nil {
						l.Close()
						continue
					}
				} else {
					l, err := net.ListenPacket(proto, addr)
					if err == nil {
						l.Close()
						continue
					}
				}
				return fmt.Errorf("%s %s 无法监听，请检查地址、权限或端口占用", proto, addr)
			}
		}
	}
	return nil
}

// Prepare all candidates before interrupting any running process. Commit last.
func (e *engine) apply(old, c Config) error {
	var changed, previous []string
	for _, k := range cores {
		next := render(c, k)
		if !slices.Equal(render(old, k), next) || next != nil && !e.running[k].alive() {
			if err := e.check(k, next); err != nil {
				return err
			}
			changed = append(changed, k)
			if e.running[k].alive() {
				previous = append(previous, k)
			}
		}
	}
	if err := probe(c, e.running, old); err != nil {
		return err
	}
	rollback := func(cause error) error {
		for _, k := range changed {
			e.stop(k)
		}
		for _, k := range previous {
			cause = errors.Join(cause, e.launch(k, old))
		}
		return cause
	}
	for _, k := range changed {
		e.stop(k)
	}
	for _, k := range changed {
		if err := e.launch(k, c); err != nil {
			return rollback(err)
		}
	}
	raw, err := encodeConfig(c)
	if err == nil {
		_, err = e.db.Exec("INSERT OR REPLACE INTO config VALUES (1,?)", raw)
	}
	if err != nil {
		return rollback(err)
	}
	return nil
}
