package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type metrics struct {
	total, idle, rx, tx float64
	last                time.Time
	previous            M
}

func fields(path string) []string { b, _ := os.ReadFile(path); return strings.Split(string(b), "\n") }
func num(s string) float64        { v, _ := strconv.ParseFloat(s, 64); return v }
func (m *metrics) sample() M {
	if time.Since(m.last) < time.Second {
		return m.previous
	}
	host, _ := os.Hostname()
	st := M{"Host": host, "OS": runtime.GOOS + " / " + runtime.GOARCH, "Time": time.Now()}
	var disk syscall.Statfs_t
	if syscall.Statfs("/", &disk) == nil && disk.Blocks != 0 {
		st["Disk"] = 100 * (1 - float64(disk.Bfree)/float64(disk.Blocks))
	}
	f := strings.Fields(fields("/proc/stat")[0])
	if len(f) >= 9 {
		total := 0.0
		for _, s := range f[1:9] {
			total += num(s)
		}
		idle := num(f[4]) + num(f[5])
		if m.total > 0 && total > m.total {
			st["CPU"] = 100 * (1 - (idle-m.idle)/(total-m.total))
		}
		m.total, m.idle = total, idle
	}
	mem := map[string]float64{}
	for _, line := range fields("/proc/meminfo") {
		v := strings.Fields(line)
		if len(v) > 1 {
			mem[v[0]] = num(v[1])
		}
	}
	if mem["MemTotal:"] > 0 {
		st["Memory"] = 100 * (1 - mem["MemAvailable:"]/mem["MemTotal:"])
	}
	var rx, tx float64
	found := false
	for _, line := range fields("/proc/net/dev") {
		v := strings.Fields(line)
		if len(v) >= 17 && v[0] != "lo:" {
			found = true
			rx += num(v[1])
			tx += num(v[9])
		}
	}
	if found && !m.last.IsZero() {
		sec := time.Since(m.last).Seconds()
		st["Rx"] = max(0, (rx-m.rx)/sec)
		st["Tx"] = max(0, (tx-m.tx)/sec)
	}
	m.rx, m.tx, m.last, m.previous = rx, tx, time.Now(), st
	return st
}
