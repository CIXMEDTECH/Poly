package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"time"
)

// Isolate a one-shot observatory from the live routing table. The temporary
// instance has no proxy listeners and only probes the selected saved outbound.
func (e *engine) testOutbound(ctx context.Context, w Network, tag string) (probeStatus, error) {
	var empty probeStatus
	if !e.installed("xray") {
		return empty, errors.New("未安装 Xray")
	}
	if w.ProbeURL == "" {
		return empty, errors.New("请先在基础配置中保存出站测试 URL")
	}
	config := M{}
	w.apply(config)
	var selected M
	for _, o := range config["outbounds"].([]M) {
		if o["tag"] == tag && tag != "blocked" {
			selected = o
			break
		}
	}
	if selected == nil {
		return empty, errors.New("请先保存有效出站")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return empty, err
	}
	w.MetricsPort = listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	settings := M{"outbounds": []M{selected}, "metrics": M{"listen": w.metrics()}, "observatory": M{"subjectSelector": []string{tag}, "probeURL": w.ProbeURL, "probeInterval": "1m"}}
	if v, ok := config["dns"]; ok {
		settings["dns"] = v
	}
	file, err := os.CreateTemp(e.dir, "probe-*.json")
	if err != nil {
		return empty, err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(settings)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return empty, errors.New("无法写入测试配置")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.path("xray"), "run", "-config", file.Name())
	e.prepare(cmd)
	if err := cmd.Start(); err != nil {
		return empty, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return empty, errors.New("出站测试超时")
		case <-done:
			return empty, errors.New("测试内核未能启动")
		case <-ticker.C:
			if report := w.report(); report != nil {
				if result, ok := report.Observatory[tag]; ok {
					return result, nil
				}
			}
		}
	}
}
