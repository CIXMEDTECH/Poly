package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// CLI and panel processes share a certificate inventory. Its lock is separate
// from the root installer lock and is never held during ACME network requests.
func library(dir string, edit func(map[string]Certificate) error) (map[string]Certificate, error) {
	path := filepath.Join(dir, "certificates.json")
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return nil, err
	}
	items := map[string]Certificate{}
	if err = readJSON(path, &items); err != nil {
		return nil, err
	}
	if items == nil {
		return nil, errors.New("证书库损坏")
	}
	if edit != nil {
		if err = edit(items); err != nil {
			return nil, err
		}
		if err = atomicJSON(path, items); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func panelCertificate(s Settings) (Certificate, error) {
	pair, err := tls.X509KeyPair(s.Cert, s.Key)
	if err != nil {
		return Certificate{}, err
	}
	leaf := pair.Leaf
	cert := Certificate{Domain: s.AutoDomain, Auto: s.AutoDomain != "", Managed: true, PEM: string(s.Cert), Key: string(s.Key), Expires: leaf.NotAfter}
	if cert.Auto {
		cert.ID = "acme-" + s.AutoDomain
	} else {
		cert.ID = fmt.Sprintf("cli-%x", sha256.Sum256(leaf.Raw))
		if len(leaf.DNSNames) > 0 {
			cert.Domain = leaf.DNSNames[0]
		} else if len(leaf.IPAddresses) > 0 {
			cert.Domain = leaf.IPAddresses[0].String()
		} else {
			cert.Domain = leaf.Subject.CommonName
		}
	}
	return cert, nil
}
func remember(dir string, s Settings) error {
	if !s.HTTPS {
		return nil
	}
	cert, err := panelCertificate(s)
	if err != nil {
		return err
	}
	_, err = library(dir, func(items map[string]Certificate) error { items[cert.ID] = cert; return nil })
	return err
}
func loadLibrary(dir string, s Settings, c *Config) error {
	items, err := library(dir, nil)
	if err != nil {
		return err
	}
	active := ""
	if s.HTTPS {
		cert, err := panelCertificate(s)
		if err != nil {
			return err
		}
		active = cert.ID
		items[active] = cert
	}
	var ids []string
	for id := range items {
		if id != active {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	if active != "" {
		ids = append([]string{active}, ids...)
	}
	managed := make([]Certificate, 0, len(ids)+len(c.Certs))
	for _, id := range ids {
		cert := items[id]
		cert.Panel = id == active
		cert.Managed = true
		managed = append(managed, cert)
	}
	c.Certs = append(managed, c.Certs...)
	return nil
}

func forget(dir, id string) error {
	_, err := library(dir, func(items map[string]Certificate) error {
		var s Settings
		if err := readJSON(filepath.Join(dir, "admin.json"), &s); err != nil {
			return err
		}
		if s.HTTPS {
			active, err := panelCertificate(s)
			if err != nil {
				return err
			}
			if id == active.ID {
				return errors.New("证书仍由面板使用")
			}
		}
		delete(items, id)
		return nil
	})
	return err
}

// Archive renewal must not change which certificate the panel serves.
func renewArchived(dir, domain string, chain, key []byte) error {
	cert, err := panelCertificate(Settings{AutoDomain: domain, Cert: chain, Key: key})
	if err != nil {
		return err
	}
	if err = cert.check(); err != nil {
		return err
	}
	changed := false
	_, err = library(dir, func(items map[string]Certificate) error {
		old := items[cert.ID]
		if !old.Auto || old.Domain != domain {
			return errors.New("该域名已取消续期")
		}
		changed = old.PEM != cert.PEM || old.Key != cert.Key
		items[cert.ID] = cert
		return nil
	})
	if err == nil && changed {
		fmt.Println("证书已续期", domain)
	}
	return err
}

func listDomains(dir string, s Settings) error {
	items, err := library(dir, nil)
	if err != nil {
		return err
	}
	if s.AutoDomain != "" {
		fmt.Println(s.AutoDomain)
	}
	for _, v := range items {
		if v.Auto && v.Domain != s.AutoDomain && validHost(v.Domain) && net.ParseIP(v.Domain) == nil && strings.Contains(v.Domain, ".") {
			fmt.Println(v.Domain)
		}
	}
	return nil
}

func encodeConfig(c Config) ([]byte, error) {
	// CLI-managed secrets have a single source, even after an unrelated save.
	c.Certs = slices.DeleteFunc(slices.Clone(c.Certs), func(v Certificate) bool { return v.Managed })
	return json.Marshal(c)
}
