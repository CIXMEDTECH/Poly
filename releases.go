package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var repositories = map[string]string{"panel": "CIXMEDTECH/Poly", "xray": "XTLS/Xray-core", "sing-box": "SagerNet/sing-box", "geo": "Loyalsoldier/v2ray-rules-dat"}
var stableTag = regexp.MustCompile(`^v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
var geoVersion = regexp.MustCompile(`^[0-9]{8,15}$`)

type asset struct {
	Name, Digest string
	Size         int64
}
type release struct {
	Tag               string `json:"tag_name"`
	Prerelease, Draft bool
	Assets            []asset
}
type packageInfo struct {
	ID, Version string
	Installed   time.Time
	Sets        []string
	Hashes      map[string]string
}

func (p packageInfo) folder(dir string) string { return filepath.Join(dir, "packages", p.ID) }

var releaseClient = &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if len(via) > 6 || req.URL.Scheme != "https" || !(req.URL.Host == "github.com" || strings.HasSuffix(req.URL.Host, ".githubusercontent.com")) {
		return errors.New("非预期的下载重定向")
	}
	return nil
}}

func fetch(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Poly/"+version)
	resp, err := releaseClient.Do(req)
	if err != nil {
		return nil, errors.New("连接 GitHub 失败，请检查网络或稍后再试")
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub HTTP %d，请检查版本、规则集名称或请求限额", resp.StatusCode)
	}
	return resp.Body, nil
}
func metadata(ctx context.Context, repo, path string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := fetch(ctx, "https://api.github.com/repos/"+repo+"/"+path)
	if err != nil {
		return err
	}
	defer r.Close()
	return json.NewDecoder(io.LimitReader(r, 12<<20)).Decode(v)
}
func archiveName(k, tag string) string {
	arch := runtime.GOARCH
	switch k {
	case "xray":
		if runtime.GOOS == "darwin" {
			return "Xray-macos-" + map[string]string{"amd64": "64", "arm64": "arm64-v8a"}[arch] + ".zip"
		}
		return "Xray-linux-" + map[string]string{"amd64": "64", "arm64": "arm64-v8a"}[arch] + ".zip"
	case "sing-box":
		return "sing-box-" + strings.TrimPrefix(tag, "v") + "-" + runtime.GOOS + "-" + arch + ".tar.gz"
	}
	return "poly-linux-" + arch + ".tar.gz"
}
func (r release) find(name string) (asset, error) {
	for _, a := range r.Assets {
		if a.Name == name && a.Size > 0 && a.Size <= 160<<20 && len(a.Digest) == 71 && strings.HasPrefix(a.Digest, "sha256:") {
			return a, nil
		}
	}
	return asset{}, fmt.Errorf("缺少 %s 或官方 SHA-256 摘要", name)
}
func versions(ctx context.Context, k string) ([]string, error) {
	if !oneOf(k, "panel", "xray", "sing-box") {
		return nil, errors.New("未知组件")
	}
	var list []release
	if err := metadata(ctx, repositories[k], "releases?per_page=20", &list); err != nil {
		return nil, err
	}
	tags := []string{}
	for _, r := range list {
		if !r.Draft && !r.Prerelease && stableTag.MatchString(r.Tag) {
			if _, err := r.find(archiveName(k, r.Tag)); err == nil {
				tags = append(tags, r.Tag)
			}
		}
	}
	if len(tags) == 0 {
		return nil, errors.New("暂无带校验摘要的可用稳定版，可手动指定版本")
	}
	return tags, nil
}
func download(ctx context.Context, url, path string, a asset) error {
	src, err := fetch(ctx, url)
	if err != nil {
		return err
	}
	defer src.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	prefix := "sha256:"
	// GitHub's contents API identifies a Git blob by the hash of its header and bytes.
	if strings.HasPrefix(a.Digest, "blob:") {
		h = sha1.New()
		prefix = "blob:"
		fmt.Fprintf(h, "blob %d%c", a.Size, 0)
	}
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, a.Size+1))
	end := f.Close()
	if err != nil || end != nil || n != a.Size || a.Digest != prefix+hex.EncodeToString(h.Sum(nil)) {
		os.Remove(path)
		return fmt.Errorf("%s 下载不完整或摘要不符", a.Name)
	}
	return nil
}
func extractProgram(path, output, k, tag string) error {
	write := func(r io.Reader) error {
		f, e := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
		if e != nil {
			return e
		}
		n, e := io.Copy(f, io.LimitReader(r, (256<<20)+1))
		closeErr := f.Close()
		if n == 0 || n > 256<<20 {
			return errors.New("程序大小异常")
		}
		return errors.Join(e, closeErr)
	}
	if k == "xray" {
		z, e := zip.OpenReader(path)
		if e != nil {
			return e
		}
		defer z.Close()
		for _, f := range z.File {
			if f.Name == "xray" && f.Mode().IsRegular() {
				r, e := f.Open()
				if e != nil {
					return e
				}
				defer r.Close()
				return write(r)
			}
		}
	} else {
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		defer f.Close()
		z, e := gzip.NewReader(f)
		if e != nil {
			return e
		}
		defer z.Close()
		tr := tar.NewReader(z)
		name := "poly-server"
		if k == "sing-box" {
			name = strings.TrimSuffix(archiveName(k, tag), ".tar.gz") + "/sing-box"
		}
		for {
			header, e := tr.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
			if header.Name == name && header.Typeflag == tar.TypeReg {
				return write(tr)
			}
		}
	}
	return errors.New("压缩包不含预期程序")
}
func programVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, path, "version").Output()
	if e != nil {
		return ""
	}
	v := regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`).FindString(string(out))
	if v == "" {
		return ""
	}
	return "v" + v
}
func stage(ctx context.Context, dir, k, tag string, sets []string, old packageInfo) (packageInfo, error) {
	var p packageInfo
	if k != "geo" && !oneOf(k, "xray", "sing-box", "panel") {
		return p, errors.New("未知更新目标")
	}
	path := "releases/latest"
	if k != "geo" && tag != "" && tag != "latest" {
		if !stableTag.MatchString(tag) {
			return p, errors.New("请输入 vX.Y.Z 稳定版本")
		}
		path = "releases/tags/" + tag
	}
	var r release
	if err := metadata(ctx, repositories[k], path, &r); err != nil {
		return p, err
	}
	if r.Draft || r.Prerelease || k == "geo" && !geoVersion.MatchString(r.Tag) || k != "geo" && (!stableTag.MatchString(r.Tag) || path != "releases/latest" && tag != r.Tag) {
		return p, errors.New("上游版本不符合要求")
	}
	if k == "panel" && !newer(r.Tag, "v"+version) {
		return p, errors.New("没有更高版本的面板可升级")
	}
	if k != "geo" && k != "panel" && old.Version == r.Tag {
		return old, nil
	}
	p = packageInfo{ID: random(12), Version: r.Tag, Installed: time.Now(), Hashes: map[string]string{}}
	dest := p.folder(dir)
	if err := os.MkdirAll(dest, 0700); err != nil {
		return p, err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dest)
		}
	}()
	downloaded := false
	get := func(a asset, url string) error {
		p.Hashes[a.Name] = a.Digest
		file := filepath.Join(dest, a.Name)
		if old.ID != "" && old.Hashes[a.Name] == a.Digest {
			prev := filepath.Join(old.folder(dir), a.Name)
			if data, err := os.ReadFile(prev); err == nil && int64(len(data)) == a.Size {
				digest := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
				if strings.HasPrefix(a.Digest, "blob:") {
					digest = fmt.Sprintf("blob:%x", sha1.Sum(append([]byte(fmt.Sprintf("blob %d%c", a.Size, 0)), data...)))
				}
				if digest == a.Digest {
					return os.WriteFile(file, data, 0600)
				}
			}
		}
		downloaded = true
		return download(ctx, url, file, a)
	}
	names := []string{archiveName(k, r.Tag)}
	if k == "geo" {
		names = []string{"geoip.dat", "geosite.dat"}
	}
	for _, name := range names {
		a, err := r.find(name)
		if err != nil {
			return p, err
		}
		if err = get(a, "https://github.com/"+repositories[k]+"/releases/download/"+r.Tag+"/"+name); err != nil {
			return p, err
		}
	}
	if k == "geo" {
		for _, s := range sets {
			if !setPattern.MatchString(s) {
				return p, errors.New("规则集名称无效")
			}
			kind, _, _ := strings.Cut(s, "-")
			repo := "SagerNet/sing-" + kind
			name := s + ".srs"
			var blob struct {
				SHA  string
				Size int64
			}
			if err := metadata(ctx, repo, "contents/"+name+"?ref=rule-set", &blob); err != nil {
				return p, fmt.Errorf("%s: %w", s, err)
			}
			if blob.Size < 1 || blob.Size > 32<<20 || len(blob.SHA) != 40 {
				return p, errors.New("规则集元数据异常")
			}
			if err := get(asset{name, "blob:" + blob.SHA, blob.Size}, "https://raw.githubusercontent.com/"+repo+"/rule-set/"+name); err != nil {
				return p, err
			}
			p.Sets = append(p.Sets, s)
		}
		// A repaired file must replace the damaged copy even if the release
		// and expected hashes have not changed.
		if !downloaded && old.Version == p.Version && len(old.Hashes) == len(p.Hashes) {
			return old, nil
		}
	} else {
		archive := filepath.Join(dest, names[0])
		defer os.Remove(archive)
		output := filepath.Join(dest, k)
		if e := extractProgram(archive, output, k, r.Tag); e != nil {
			return p, e
		}
		if programVersion(output) != r.Tag {
			return p, errors.New("程序架构或版本校验失败")
		}
	}
	keep = true
	return p, nil
}
