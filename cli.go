package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/term"
)

type console struct {
	color    bool
	dir      string
	input    *bufio.Scanner
	output   io.Writer
	terminal *os.File
	err      error
}

var cancelled = errors.New("已取消")

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
}

func (c *console) ask(label, def string) string {
	if c.err != nil {
		return def
	}
	fmt.Fprint(c.output, label)
	if def != "" {
		fmt.Fprintf(c.output, " [%s]", printable(def))
	}
	fmt.Fprint(c.output, c.paint("36", " › "))
	if !c.input.Scan() {
		c.err = c.input.Err()
		if c.err == nil {
			c.err = io.EOF
		}
		return def
	}
	v := strings.TrimSpace(c.input.Text())
	if v == "q" {
		c.err = cancelled
		return def
	}
	if v == "-" {
		return ""
	}
	return fallback(v, def)
}
func (c *console) choose(label, def string, items []string) string {
	if c.err != nil {
		return def
	}
	c.heading(label)
	for i, s := range items {
		mark := " "
		if s == def {
			mark = c.paint("32", "●")
		}
		fmt.Fprintf(c.output, " %s %d  %s\n", mark, i+1, printable(s))
	}
	for c.err == nil {
		v := c.ask("选择编号或名称", def)
		if n, e := strconv.Atoi(v); e == nil && n >= 1 && n <= len(items) {
			return items[n-1]
		}
		for _, s := range items {
			if strings.EqualFold(s, v) {
				return s
			}
		}
		if c.err == nil {
			fmt.Fprintln(c.output, "请输入编号或选项名称")
		}
	}
	return def
}
func (c *console) number(label string, def, min, max int) int {
	for c.err == nil {
		s := c.ask(label, strconv.Itoa(def))
		if s == "" && min == 0 {
			return 0
		}
		if v, err := strconv.Atoi(s); err == nil && v >= min && v <= max {
			return v
		}
		fmt.Fprintf(c.output, "请输入 %d–%d 之间的整数\n", min, max)
	}
	return def
}
func (c *console) secret(edit bool) string {
	if c.err != nil {
		return ""
	}
	hint := "回车自动生成"
	if edit {
		hint = "回车保留，输入 * 重新生成"
	}
	label := "客户端密码或密钥（" + hint + "）"
	if c.terminal == nil {
		return c.ask(label, "")
	}
	fmt.Fprint(c.output, label, " › ")
	b, err := term.ReadPassword(int(c.terminal.Fd()))
	fmt.Fprintln(c.output)
	if err != nil {
		c.err = err
	}
	if string(b) == "q" {
		c.err = cancelled
	}
	return string(b)
}
func runCLI(dir string, args []string, in io.Reader, out io.Writer) error {
	c := console{dir: dir, input: bufio.NewScanner(in), output: out}
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		c.terminal = f
	}
	if f, ok := out.(*os.File); ok {
		_, plain := os.LookupEnv("NO_COLOR")
		c.color = term.IsTerminal(int(f.Fd())) && !plain && os.Getenv("TERM") != "dumb"
	}
	if len(args) > 2 {
		return errors.New("用法 poly nodes [list|add|edit|toggle|delete|export|address|cores|assign] 或 poly web [status|on|off]")
	}
	if args[0] == "web" {
		action := "status"
		if len(args) == 2 {
			action = args[1]
		}
		r, err := localRequest(dir, request{Action: "web", ID: action})
		if err == nil {
			fmt.Fprintln(out, r.Web)
		}
		return err
	}
	for {
		r, err := localRequest(dir, request{Action: "list"})
		if err != nil {
			return err
		}
		if r.Config == nil || r.Cores == nil {
			return errors.New("请检查服务与命令行版本")
		}
		cfg := *r.Config
		if len(args) == 1 || !oneOf(args[1], "assign", "cores", "add", "address") {
			c.overview(r)
		}
		action := ""
		if len(args) == 2 {
			action = args[1]
		} else {
			c.heading("节点操作")
			fmt.Fprintln(out, "  1 新建节点    2 修改节点    3 启用 / 停用\n  4 删除节点    5 导出配置")
			c.heading("网络与内核")
			fmt.Fprintln(out, "  6 默认地址    7 协议与内核\n  8 刷新列表    0 返回上级")
			action = map[string]string{"1": "add", "2": "edit", "3": "toggle", "4": "delete", "5": "export", "6": "address", "7": "assign", "8": "list", "0": "exit"}[c.ask("请选择", "0")]
			if c.err == io.EOF || c.err == cancelled || action == "exit" && c.err == nil {
				return nil
			}
			if c.err != nil {
				return c.err
			}
		}
		if action == "" && len(args) == 1 {
			fmt.Fprintln(out, "请输入 0–8 的菜单编号")
			continue
		}
		if title := actionTitles[action]; title != "" && action != "list" {
			c.heading("Poly / " + title)
		}
		if oneOf(action, "add", "edit", "address") {
			fmt.Fprintln(out, "回车采用括号内的值    - 清空可选项    q 取消")
		}
		err = c.operation(action, cfg)
		if c.err != nil {
			err = c.err
			c.err = nil
		}
		if err == io.EOF {
			return errors.New("输入已结束，操作未保存")
		}
		if err == cancelled {
			fmt.Fprintln(out, "已取消")
			err = nil
		}
		if len(args) == 2 {
			return err
		}
		if err != nil {
			fmt.Fprintln(out, c.paint("31", "操作失败 · "+printable(err.Error())))
		}
	}
}

var protocolOrder = []string{"vless", "vmess", "trojan", "shadowsocks", "ss2022", "hysteria", "hysteria2", "tuic", "anytls", "naive", "wireguard", "socks", "http", "mixed", "tunnel"}

func (c *console) operation(action string, cfg Config) error {
	q := request{Action: action, Revision: cfg.Revision}
	confirm := "保存配置"
	switch action {
	case "list":
		return nil
	case "address":
		q.Action = "network"
		q.Listen = c.ask("全局监听 IP", cfg.Listen)
		q.Address = c.ask("客户端地址（空值自动检测）", cfg.Address)
		confirm = "保存默认地址"
		fmt.Fprintf(c.output, "监听 %s → %s\n连接 %s → %s\n", cfg.Listen, printable(q.Listen), fallback(cfg.Address, "自动"), printable(fallback(q.Address, "自动")))
	case "cores":
		c.protocolTable(cfg)
		return nil
	case "assign":
		return c.assign(cfg)
	case "add", "edit", "toggle", "delete", "export":
		if action != "add" {
			if len(cfg.Nodes) == 0 {
				return errors.New("请先新建节点")
			}
			idx := c.number("节点编号（0 返回）", 0, 0, len(cfg.Nodes))
			if idx == 0 {
				return cancelled
			}
			if c.err != nil {
				return c.err
			}
			q.Node = cfg.Nodes[idx-1]
			q.ID = q.Node.ID
			name := printable(q.Node.Name)
			c.heading(fmt.Sprintf("%s · %s · %s · 端口 %d", name, q.Node.Protocol, cfg.core(q.Node.Protocol), q.Node.Port))
			switch action {
			case "delete":
				confirm = "永久删除 " + name
			case "toggle":
				confirm = "启用 " + name
				if q.Node.Enabled {
					confirm = "停用 " + name
				}
			case "export":
				if q.Node.Protocol == "tunnel" {
					return errors.New("端口中转无需客户端配置")
				}
				if !c.confirm("在终端显示 " + name + " 的客户端凭据") {
					return cancelled
				}
				r, err := localRequest(c.dir, q)
				if err != nil {
					return err
				}
				fmt.Fprintln(c.output)
				fmt.Fprintln(c.output, clientConfig(*r.Node, r.Address))
				return nil
			}
		}
		if action == "add" || action == "edit" {
			q.Action = "save"
			if err := c.node(&q, cfg); err != nil {
				return err
			}
			if c.err != nil {
				return c.err
			}
			confirm = actionTitles[action] + " " + printable(fallback(q.Node.Name, q.Node.Protocol))
			c.heading("确认配置")
			state := "保持停用"
			if q.Node.Enabled {
				state = "启用"
			}
			n := q.Node
			fmt.Fprintf(c.output, "%s · %s · %s\n", n.Protocol, cfg.core(n.Protocol), state)
			fmt.Fprintf(c.output, "监听  %s  端口 %d", printable(n.listen(cfg)), n.Port)
			if n.PortEnd > 0 {
				fmt.Fprintf(c.output, "–%d", n.PortEnd)
			}
			fmt.Fprintln(c.output)
			if n.Protocol == "tunnel" {
				fmt.Fprintf(c.output, "转发  %s → %s  起始端口 %d\n", n.Transport, printable(n.Destination), n.DestinationPort)
			} else if streamProtocol(n.Protocol) {
				fmt.Fprintf(c.output, "传输  %s · %s  %s\n", n.Transport, n.Security, n.Flow)
				if n.Security == "reality" {
					fmt.Fprintf(c.output, "SNI   %s → %s\n", printable(n.SNI), printable(n.Target))
				}
			}
			if n.needsCert() {
				if cert := cfg.certificate(n.Cert); cert != nil {
					fmt.Fprintln(c.output, "证书 ", cert.Domain)
				}
			}
			if n.Secret != "" && n.ID != "" {
				fmt.Fprintln(c.output, "客户端凭据将更新，请重新导出配置。")
			}
		}
	default:
		return errors.New("可用操作 list / add / edit / toggle / delete / export / address / cores / assign")
	}
	if !c.confirm(confirm) {
		return cancelled
	}
	if _, err := localRequest(c.dir, q); err != nil {
		return err
	}
	c.success(confirm + " · 已生效")
	return nil
}

func (c *console) node(q *request, cfg Config) error {
	n := &q.Node
	if n.ID == "" {
		n.Protocol = c.selectProtocol(cfg, "vless")
		n.Enabled = true
	}
	if c.err != nil {
		return c.err
	}
	p := n.Protocol
	c.heading(p + " · " + cfg.core(p) + " / 基本设置")
	n.Name = c.ask("节点名称（可自动命名）", n.Name)
	for c.err == nil {
		if n.Port == 0 {
			r, err := localRequest(c.dir, request{Action: "port", Node: *n})
			if err != nil {
				fmt.Fprintln(c.output, err)
			} else {
				n.Port = r.Port
			}
		}
		v := c.ask("监听端口（r 重新随机）", strconv.Itoa(n.Port))
		if v == "r" {
			r, err := localRequest(c.dir, request{Action: "port", Node: *n})
			if err != nil {
				return err
			}
			if n.PortEnd != 0 {
				n.PortEnd += r.Port - n.Port
			}
			n.Port = r.Port
			continue
		}
		port, err := strconv.Atoi(v)
		if err == nil && port > 0 && port <= 65535 {
			if n.PortEnd != 0 {
				n.PortEnd += port - n.Port
			}
			n.Port = port
			break
		}
		fmt.Fprintln(c.output, "请输入 1–65535 之间的端口")
	}
	if !local(p) {
		n.Listen = c.ask("监听 IP（空值继承 "+cfg.Listen+"）", n.Listen)
	}
	if p == "tunnel" {
		n.PortEnd = c.number("结束端口（0 为单端口）", n.PortEnd, 0, 65535)
		n.Transport = c.choose("网络", fallback(n.Transport, "tcp"), []string{"tcp", "udp", "tcp,udp"})
		n.Destination = c.ask("目标主机", n.Destination)
		n.DestinationPort = c.number("目标起始端口", n.DestinationPort, 1, 65535)
		n.DestinationEnd = 0
		fmt.Fprintln(c.output, "中转无需认证，请确认监听范围和防火墙设置")
		return c.err
	}
	if !local(p) && p != "naive" {
		n.Address = c.ask("客户端连接地址（空值自动）", n.Address)
	}
	if streamProtocol(p) {
		c.stream(n, cfg.core(p))
	}
	if c.err != nil {
		return c.err
	}
	if n.needsCert() {
		if len(cfg.Certs) == 0 {
			return errors.New("未找到证书，请先用 poly https 签发或导入证书")
		}
		selected := 1
		for i, t := range cfg.Certs {
			if t.ID == n.Cert {
				selected = i + 1
			}
			fmt.Fprintf(c.output, "%d. %s · 到期 %s\n", i+1, t.Domain, t.Expires.Format("2006-01-02"))
		}
		n.Cert = cfg.Certs[c.number("证书编号", selected, 1, len(cfg.Certs))-1].ID
		n.SNI = c.ask("SNI（默认使用证书域名）", n.SNI)
	}
	switch p {
	case "shadowsocks":
		methods := []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
		if cfg.core(p) == "sing-box" {
			methods = append(methods, "aes-192-gcm", "xchacha20-ietf-poly1305")
		}
		n.Method = c.choose("加密方式", fallback(n.Method, methods[0]), methods)
	case "ss2022":
		methods := []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}
		n.Method = c.choose("加密方式", fallback(n.Method, methods[0]), methods)
	case "socks", "http", "mixed", "naive":
		n.Username = c.ask("用户名", fallback(n.Username, "poly"))
	case "wireguard":
		n.PeerIP = c.ask("客户端 IPv4", fallback(n.PeerIP, "10.66.66.2"))
		if n.MTU == 0 {
			n.MTU = 1420
		}
		n.MTU = c.number("MTU", n.MTU, 576, 9000)
	case "tuic":
		n.ClientID = c.ask("客户端 UUID（空值自动）", n.ClientID)
		n.Congestion = c.choose("拥塞算法", fallback(n.Congestion, "cubic"), []string{"cubic", "bbr", "new_reno"})
	case "hysteria", "hysteria2":
		n.Up = c.number("上行 Mbps（0 自动）", n.Up, 0, 1000000)
		n.Down = c.number("下行 Mbps（0 自动）", n.Down, 0, 1000000)
	}
	n.Secret = c.secret(n.ID != "")
	if n.Secret == "*" {
		v, err := generate(*n, "Secret")
		if err != nil {
			return err
		}
		n.Secret = v["Secret"].(string)
	}
	return c.err
}

func defaultTarget(sni string) string {
	names := parts(sni)
	if len(names) == 0 {
		return ""
	}
	return names[0] + ":443"
}
func (c *console) stream(n *Node, core string) {
	security := n.Security
	if security == "" && n.Protocol == "vless" {
		security = "reality"
	}
	n.Security = c.choose("安全层", fallback(security, "tls"), []string{"reality", "tls", "none"})
	if n.Security != security {
		n.SNI = ""
		n.Target = ""
	}
	transports := []string{"tcp", "grpc"}
	if n.Security != "reality" {
		transports = append(transports, "ws", "httpupgrade")
	}
	if core == "xray" {
		transports = append(transports, "xhttp")
	}
	if !slices.Contains(transports, n.Transport) {
		n.Transport = "tcp"
	}
	n.Transport = c.choose("传输方式", n.Transport, transports)
	if n.Transport != "tcp" {
		n.Path = c.ask("路径或服务名", n.Path)
		if core == "sing-box" && n.Transport == "grpc" {
			n.Host = ""
		} else {
			n.Host = c.ask("Host / Authority", n.Host)
		}
	}
	if n.Security == "reality" {
		auto := n.Target == "" || n.Target == defaultTarget(n.SNI)
		n.SNI = c.ask("REALITY SNI", n.SNI)
		if auto {
			n.Target = defaultTarget(n.SNI)
		}
		n.Target = c.ask("目标地址", n.Target)
		n.ShortID = c.ask("Short ID（空值自动）", n.ShortID)
	}
	if n.Security == "none" {
		fmt.Fprintln(c.output, "传输未加密，仅建议用于受保护的网络")
	}
	if n.Protocol == "vless" && n.Security != "none" && n.Transport == "tcp" {
		def := "off"
		if n.Flow != "" || n.ID == "" && n.Security == "reality" {
			def = "xtls-rprx-vision"
		}
		n.Flow = c.choose("Flow", def, []string{"xtls-rprx-vision", "off"})
		if n.Flow == "off" {
			n.Flow = ""
		}
	} else {
		n.Flow = ""
	}
}
