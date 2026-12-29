package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Local management and web requests share the same lock and revision checks.
// The socket is owned by the service user inside its private state directory.
type controlReply struct {
	Error, Address, Web string
	Config              *Config
	Cores               map[string]string
	Port                int
	Node                *Node
}

func webDisabled(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, "web.disabled"))
	return !os.IsNotExist(err)
}
func (a *app) webMode(action string) (string, error) {
	path := filepath.Join(a.eng.dir, "web.disabled")
	switch action {
	case "off":
		if err := atomicJSON(path, true); err != nil {
			return "", err
		}
		a.stopWeb()
		a.event("已关闭网页面板")
	case "on":
		if a.web == nil {
			if err := a.startWeb(); err != nil {
				return "", err
			}
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				a.stopWeb()
				return "", err
			}
			a.event("已开启网页面板")
		}
	case "status":
		if a.web == nil && !webDisabled(a.eng.dir) {
			return "", errors.New("网页面板启动失败，请用 poly logs 检查或用 poly web on 重试")
		}
	default:
		return "", errors.New("用法 poly web [on|off|status]")
	}
	if a.web == nil {
		return "网页面板已关闭", nil
	}
	return "网页面板已开启 · " + a.settings.url(), nil
}

func listenControl(dir string) (net.Listener, error) {
	path := filepath.Join(dir, "control.sock")
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("控制套接字路径被占用")
		}
		conn, e := net.DialTimeout("unix", path, time.Second)
		if e == nil {
			conn.Close()
			return nil, errors.New("已有 Poly 服务运行中")
		}
		if !errors.Is(e, syscall.ECONNREFUSED) {
			return nil, e
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
func (a *app) acceptControl(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(90 * time.Second))
			var q request
			if json.NewDecoder(io.LimitReader(conn, 256<<10)).Decode(&q) != nil {
				return
			}
			var result controlReply
			if err := a.control(q, &result); err != nil {
				result = controlReply{Error: err.Error()}
			}
			_ = json.NewEncoder(conn).Encode(result)
		}()
	}
}
func (a *app) control(q request, out *controlReply) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var err error
	switch q.Action {
	case "web":
		out.Web, err = a.webMode(q.ID)
	case "list":
		c := a.redacted()
		out.Cores = a.coreStates()
		c.Assignment = map[string]string{}
		for p := range protocols {
			c.Assignment[p] = a.c.core(p)
		}
		out.Config = &Config{Revision: c.Revision, Nodes: c.Nodes, Certs: c.Certs, Listen: c.Listen, Address: c.Address, Assignment: c.Assignment}
		out.Address = a.address()
	case "port":
		out.Port, err = a.suggestPort(q.Node.Port, q.Node.lastPort()-q.Node.Port)
	case "export":
		out.Node, out.Address, err = a.exportNode(q.ID)
	case "save", "delete", "toggle", "network", "assign":
		err = a.change(q)
	default:
		err = errors.New("不支持的操作")
	}
	return err
}

func localRequest(dir string, q request) (controlReply, error) {
	var reply controlReply
	conn, err := net.DialTimeout("unix", filepath.Join(dir, "control.sock"), 3*time.Second)
	if err != nil {
		return reply, fmt.Errorf("无法连接 Poly，请检查 poly status 和安装版本 · %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(90 * time.Second))
	if err = json.NewEncoder(conn).Encode(q); err != nil {
		return reply, err
	}
	if err = json.NewDecoder(io.LimitReader(conn, 16<<20)).Decode(&reply); err != nil {
		return reply, err
	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
}
