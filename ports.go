package main

import (
	"crypto/rand"
	"errors"
	"math/big"
	"net"
	"strconv"
)

// Suggest a port usable after switching protocol. Saving still rechecks the
// actual listener since another process can bind between preview and save.
func (a *app) suggestPort(previous, span int) (int, error) {
	if span < 0 || span >= maxTunnelPorts {
		return 0, errors.New("请检查端口范围")
	}
	used := map[int]bool{previous: true, a.settings.Port: true}
	if a.c.Network.monitored() {
		used[a.c.Network.port()] = true
	}
	for _, n := range a.c.Nodes {
		for p := max(10000, n.Port); p <= min(59999, n.lastPort()); p++ {
			used[p] = true
		}
	}
	for i := 0; i < 64; i++ {
		r, err := rand.Int(rand.Reader, big.NewInt(int64(50000-span)))
		if err != nil {
			return 0, err
		}
		start := 10000 + int(r.Int64())
		ok := true
		for p := start; p <= start+span; p++ {
			if used[p] || !portFree(p) {
				ok = false
				break
			}
		}
		if ok {
			return start, nil
		}
	}
	return 0, errors.New("未找到合适的空闲端口，请手动填写")
}
func portFree(port int) bool {
	addr := ":" + strconv.Itoa(port)
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	udp.Close()
	return true
}
