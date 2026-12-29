package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// Only the unprivileged service account runs downloaded programs. The system
// launcher and administrative CLI remain owned by root and outside OTA.
type panelState struct {
	Active, Previous, Pending packageInfo
	Trial                     bool
	Message                   string
}

func readPanel(dir string) (panelState, error) {
	var s panelState
	err := readJSON(filepath.Join(dir, "panel.json"), &s)
	for _, p := range []packageInfo{s.Active, s.Previous, s.Pending} {
		if p.ID != "" && !idPattern.MatchString(p.ID) {
			return s, errors.New("面板版本记录无效")
		}
	}
	return s, err
}
func (s panelState) save(dir string) error { return atomicJSON(filepath.Join(dir, "panel.json"), s) }
func panelPath(dir, base string, p packageInfo) string {
	if p.ID == "" {
		return base
	}
	return filepath.Join(p.folder(dir), "panel")
}
func newer(tag, current string) bool {
	var a, b [3]int
	if !stableTag.MatchString(tag) || !stableTag.MatchString(current) {
		return false
	}
	fmt.Sscanf(tag, "v%d.%d.%d", &a[0], &a[1], &a[2])
	fmt.Sscanf(current, "v%d.%d.%d", &b[0], &b[1], &b[2])
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}
func (a *app) queuePanel(p packageInfo, rollback bool) error {
	if !rollback && !newer(p.Version, "v"+version) {
		return errors.New("已是当前版本或所选版本更旧，请使用回退功能")
	}
	next := a.panel
	next.Pending = p
	next.Message = "等待切换 " + p.Version
	return next.save(a.eng.dir)
}
func copyDatabase(from, to string) error {
	src, e := os.Open(from)
	if e != nil {
		return e
	}
	defer src.Close()
	f, e := os.CreateTemp(filepath.Dir(to), ".database-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = io.Copy(f, src)
	if e == nil {
		e = f.Sync()
	}
	if err := errors.Join(e, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), to)
}
func (s *panelState) recover(dir string) error {
	path := filepath.Join(dir, "poly.db")
	if s.Trial {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if err := copyDatabase(path+".before-ota", path); err != nil {
			return err
		}
	}
	s.Trial = false
	s.Message = "面板升级失败，已恢复 " + s.Active.Version
	s.Pending = packageInfo{}
	return s.save(dir)
}
func (s *panelState) prepare(dir string) error {
	if s.Trial {
		return s.recover(dir)
	}
	if s.Pending.Version == "" {
		return nil
	}
	path := filepath.Join(dir, "poly.db")
	if err := copyDatabase(path, path+".before-ota"); err != nil {
		log.Print(err)
		return s.recover(dir)
	}
	s.Trial = true
	return s.save(dir)
}
func (s *panelState) accept(dir string) error {
	obsolete := s.Previous
	s.Previous, s.Active = s.Active, s.Pending
	s.Trial = false
	s.Pending = packageInfo{}
	s.Message = "面板已切换到 " + s.Active.Version
	if err := s.save(dir); err != nil {
		return err
	}
	if obsolete.ID != "" && obsolete.ID != s.Active.ID && obsolete.ID != s.Previous.ID {
		os.RemoveAll(obsolete.folder(dir))
	}
	return nil
}

// A full install upgrades the launcher too. Do not launch an older OTA
// executable that would ignore web.disabled or lack the control socket.
func (s *panelState) prepareService(dir string) error {
	if s.Trial {
		if err := s.recover(dir); err != nil {
			return err
		}
	}
	old := func(p packageInfo) bool { return p.Version != "" && newer("v0.1.3", p.Version) }
	if old(s.Active) || old(s.Previous) || old(s.Pending) {
		if old(s.Active) {
			s.Active = packageInfo{Version: "v" + version}
		}
		if old(s.Previous) {
			s.Previous = packageInfo{}
		}
		if old(s.Pending) {
			s.Pending = packageInfo{}
		}
		s.Message = "已切换到支持命令行管理的服务版本"
		if err := s.save(dir); err != nil {
			return err
		}
	}
	if s.Active.ID == "" {
		s.Active.Version = "v" + version
	}
	return s.prepare(dir)
}

func supervise(dir string) error {
	if os.Geteuid() == 0 {
		return errors.New("请使用独立的 poly 服务账户")
	}
	base, err := os.Executable()
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	for {
		state, err := readPanel(dir)
		if err != nil {
			return err
		}
		if err = state.prepareService(dir); err != nil {
			return err
		}
		selected := state.Active
		if state.Trial {
			selected = state.Pending
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			return err
		}
		cmd := exec.Command(panelPath(dir, base, selected), "serve")
		cmd.Env = append(os.Environ(), "POLY_SUPERVISED=1")
		cmd.ExtraFiles = []*os.File{pw}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		err = cmd.Start()
		pw.Close()
		if err != nil {
			pr.Close()
			if !state.Trial {
				return err
			}
			if err = state.recover(dir); err != nil {
				return err
			}
			continue
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		ready := make(chan string, 1)
		go func() { var v string; _ = json.NewDecoder(pr).Decode(&v); pr.Close(); ready <- v }()
		if state.Trial {
			select {
			case got := <-ready:
				if got == selected.Version {
					if err = state.accept(dir); err != nil {
						cmd.Process.Signal(syscall.SIGTERM)
						<-done
						return err
					}
				}
			case <-time.After(75 * time.Second):
			case <-stop:
				cmd.Process.Signal(syscall.SIGTERM)
				<-done
				return nil
			}
			if state.Trial {
				cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-done:
				case <-time.After(12 * time.Second):
					cmd.Process.Kill()
					<-done
				}
				if err = state.recover(dir); err != nil {
					return err
				}
				continue
			}
		}
		select {
		case <-stop:
			cmd.Process.Signal(syscall.SIGTERM)
			<-done
			return nil
		case err = <-done:
			if err != nil {
				return err
			}
			next, err := readPanel(dir)
			if err != nil {
				return err
			}
			if next.Pending.Version == "" {
				return errors.New("面板进程意外退出")
			}
		}
	}
}
