package main

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
)

var actionTitles = map[string]string{
	"list": "节点列表", "add": "新建节点", "edit": "修改节点", "toggle": "启用或停用节点", "delete": "删除节点", "export": "导出客户端配置", "address": "默认网络地址", "assign": "切换协议内核", "cores": "协议与内核",
}

func (c *console) paint(code, s string) string {
	if !c.color {
		return s
	}
	return "\033[1;" + code + "m" + s + "\033[0m"
}
func (c *console) heading(title string) {
	if c.err == nil {
		fmt.Fprintln(c.output, "\n"+c.paint("36", "── "+title+" ──"))
	}
}
func (c *console) success(msg string) { fmt.Fprintln(c.output, c.paint("32", "✓ "+msg)) }
func (c *console) overview(r controlReply) {
	cfg := r.Config
	enabled := 0
	for _, n := range cfg.Nodes {
		if n.Enabled {
			enabled++
		}
	}
	c.heading(fmt.Sprintf("Poly / 节点管理    已启用 %d / %d", enabled, len(cfg.Nodes)))
	fmt.Fprintf(c.output, "监听 %s    连接 %s\n", cfg.Listen, fallback(r.Address, "自动检测中"))
	for _, k := range cores {
		var names []string
		for _, p := range protocolOrder {
			if cfg.core(p) == k {
				names = append(names, p)
			}
		}
		fmt.Fprintf(c.output, "%s · %s  %s\n", c.paint("36", k), r.Cores[k], fallback(strings.Join(names, ", "), "无分配协议"))
	}
	if len(cfg.Nodes) == 0 {
		fmt.Fprintln(c.output, "\n暂无节点。选 1 新建，选 7 查看或调整协议内核。")
		return
	}
	fmt.Fprintln(c.output, "\n编号  状态  协议          内核      端口         名称")
	for i, n := range cfg.Nodes {
		state := "停用"
		if n.Enabled {
			state = c.paint("32", "启用")
			if r.Cores[cfg.core(n.Protocol)] == "异常" {
				state = c.paint("31", "异常")
			}
		}
		ports := strconv.Itoa(n.Port)
		if n.lastPort() != n.Port {
			ports += "-" + strconv.Itoa(n.lastPort())
		}
		fmt.Fprintf(c.output, "%4d  %s  %-12s  %-8s  %-11s  %s\n", i+1, state, n.Protocol, cfg.core(n.Protocol), ports, printable(n.Name))
	}
}
func (c *console) protocolTable(cfg Config) {
	counts := map[string]int{}
	for _, n := range cfg.Nodes {
		counts[n.Protocol]++
	}
	fmt.Fprintln(c.output, "编号  协议          当前内核  节点数  可切换到")
	for i, p := range protocolOrder {
		other := "固定"
		for _, k := range supportedCores(p) {
			if k != cfg.core(p) {
				other = k
			}
		}
		fmt.Fprintf(c.output, "%4d  %-12s  %s  %6d  %s\n", i+1, p, c.paint("36", fmt.Sprintf("%-8s", cfg.core(p))), counts[p], other)
	}
}
func (c *console) selectProtocol(cfg Config, def string) string {
	c.protocolTable(cfg)
	for c.err == nil {
		v := strings.ToLower(c.ask("协议编号或名称（0 返回）", def))
		if v == "0" || v == "" {
			c.err = cancelled
			break
		}
		if i, e := strconv.Atoi(v); e == nil && i >= 1 && i <= len(protocolOrder) {
			return protocolOrder[i-1]
		}
		if protocols[v] != "" {
			return v
		}
		fmt.Fprintln(c.output, "请输入表中的编号或协议名称")
	}
	return ""
}
func (c *console) assign(cfg Config) error {
	p := c.selectProtocol(cfg, "")
	if c.err != nil {
		return c.err
	}
	old := cfg.core(p)
	keys := supportedCores(p)
	if len(keys) == 1 {
		fmt.Fprintf(c.output, "%s 仅支持 %s，无需切换。\n", p, old)
		return nil
	}
	total, on := 0, 0
	for _, n := range cfg.Nodes {
		if n.Protocol == p {
			total++
			if n.Enabled {
				on++
			}
		}
	}
	c.heading(fmt.Sprintf("%s · 当前 %s · 已启用 %d / %d", p, old, on, total))
	next := c.choose("目标内核（回车保持）", old, keys)
	if c.err != nil {
		return c.err
	}
	if next == old {
		fmt.Fprintf(c.output, "未修改，%s 仍使用 %s。\n", p, old)
		return nil
	}
	fmt.Fprintf(c.output, "\n%s   %s → %s\n", p, old, next)
	if total == 0 {
		fmt.Fprintln(c.output, "暂无此协议节点。新建时将使用 "+next+"。")
	} else {
		fmt.Fprintf(c.output, "将迁移全部 %d 个 %s 节点。\n", total, p)
		if on > 0 {
			fmt.Fprintln(c.output, "相关内核将重载，现有连接可能短暂中断。")
		}
	}
	if !c.confirm("应用切换") {
		return cancelled
	}
	assignment := maps.Clone(cfg.Assignment)
	assignment[p] = next
	if _, err := localRequest(c.dir, request{Action: "assign", Assignment: assignment, Revision: cfg.Revision}); err != nil {
		return err
	}
	r, err := localRequest(c.dir, request{Action: "list"})
	if err != nil {
		return fmt.Errorf("已提交，无法核实当前内核，请用 poly nodes cores 查看 · %w", err)
	}
	if r.Config == nil || r.Cores == nil || r.Config.core(p) != next {
		return fmt.Errorf("未能确认 %s 已切换到 %s，请刷新协议表", p, next)
	}
	c.success(fmt.Sprintf("已保存并核实 · %s  %s → %s · 配置 #%d", p, old, next, r.Config.Revision))
	return nil
}
func (c *console) confirm(label string) bool {
	for c.err == nil {
		switch strings.ToLower(c.ask(label+"？[y/N]", "")) {
		case "y", "yes":
			return true
		case "", "n", "no", "0":
			return false
		}
		fmt.Fprintln(c.output, "输入 y 确认，回车取消")
	}
	return false
}
