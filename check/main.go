// SPDX-License-Identifier: GPL-3.0-or-later
// One-shot, local verification. Read the candidate privately on stdin, never
// print traffic, a credential, or a target (including on handshake failure).
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
)

type node struct {
	Backend, Transport, SNI, Site string
	Port                          int
	Version                       string `json:"uot_version"`
	Creds                         struct{ Username, Password string }
}
type target struct {
	Address  string
	Port     int
	SiteHash string `json:"site_sha256"`
}

var (
	failed      = errors.New("verification failed")
	siteFailure = errors.New("site failed")
	oldChain    = errors.New("previous chain still served")
	tlsFailure  = errors.New("unverified TLS chain or transport")
	tcpFailure  = errors.New("TCP echo failed")
	udpFailure  = errors.New("UDP echo failed")
)

func main() {
	switch check() {
	case nil:
	case siteFailure:
		os.Exit(2)
	case tcpFailure:
		os.Exit(3)
	case udpFailure:
		os.Exit(4)
	case oldChain:
		os.Exit(5)
	case tlsFailure:
		os.Exit(6)
	default:
		os.Exit(1)
	}
}

func check() error {
	var n node
	var t target
	if json.NewDecoder(io.LimitReader(os.Stdin, 16384)).Decode(&n) != nil ||
		n.Port < 1 || n.Port > 65535 || n.Creds.Username == "" || n.Creds.Password == "" ||
		n.SNI == "" || filepath.Base(n.SNI) != n.SNI {
		return failed
	}
	data, err := os.ReadFile("/etc/homenet-nodes/probe.json")
	if err != nil || json.Unmarshal(data, &t) != nil || t.Port < 1 || t.Port > 65535 {
		return failed
	}
	addr, err := netip.ParseAddr(t.Address)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return failed
	}
	cert, err := os.ReadFile("/etc/homenet-xray/tls/" + n.SNI + ".crt")
	if err != nil {
		return failed
	}
	// Only the renewal worker can opt in to comparison with the public
	// certificate from the previous generation. Never accept it as success.
	var previous []byte
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || (os.Args[1] != "prev" && os.Args[1] != "replaced") {
			return failed
		}
		previous, _ = os.ReadFile("/etc/homenet-xray/tls/." + n.SNI + ".crt." + os.Args[1])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 26*time.Second)
	defer cancel()
	if err := n.site(ctx, cert, previous, t.SiteHash); err != nil {
		return err
	}
	return n.traffic(ctx, net.JoinHostPort(t.Address, strconv.Itoa(t.Port)))
}

func matches(cs tls.ConnectionState, rest []byte) bool {
	if len(cs.PeerCertificates) == 0 || cs.DidResume {
		return false
	}
	for _, peer := range cs.PeerCertificates {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(peer.Raw, block.Bytes) {
			return false
		}
		rest = tail
	}
	return len(bytes.TrimSpace(rest)) == 0
}

func (n node) site(ctx context.Context, cert, previous []byte, siteHash string) error {
	// Normal system trust verification (including hostname) is mandatory.
	// Also require the actual served chain to match this generation exactly.
	// QUIC may wrap TLS callback errors in transport errors.
	var stale atomic.Bool
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: n.SNI, SessionTicketsDisabled: true, VerifyConnection: func(cs tls.ConnectionState) error {
		if !matches(cs, cert) {
			if matches(cs, previous) {
				stale.Store(true)
				return oldChain
			}
			return tlsFailure
		}
		return nil
	}}
	var tr http.RoundTripper
	major := 2
	if n.Transport == "quic" {
		major = 3
		h3 := &http3.Transport{TLSClientConfig: cfg}
		defer h3.Close()
		tr = h3
	} else if n.Transport == "https" {
		h2 := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}
		defer h2.CloseIdleConnections()
		tr = h2
	} else {
		return failed
	}
	for _, bad := range []bool{false, true} {
		req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://127.0.0.1:%d/", n.Port), nil)
		if err != nil {
			return tlsFailure
		}
		req.Host = n.SNI
		if bad {
			req.Header.Set("Proxy-Authorization", "Basic YmFkOmJhZA==")
		}
		r, err := tr.RoundTrip(req)
		if err != nil {
			if stale.Load() {
				return oldChain
			}
			return tlsFailure
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body.Close()
		if r.ProtoMajor != major {
			return tlsFailure
		}
		if err != nil || len(body) >= 1<<20 {
			return siteFailure
		}
		if n.Backend == "sing-box" {
			if r.StatusCode != 400 {
				return siteFailure
			}
			continue
		}
		if r.StatusCode != 200 {
			return siteFailure
		}
		if n.Site == "local" {
			sum := sha256.Sum256(body)
			if hex.EncodeToString(sum[:]) != siteHash {
				return siteFailure
			}
		} else if string(body) != "Welcome\n" {
			return siteFailure
		}
	}
	return nil
}

func (n node) traffic(ctx context.Context, dst string) error {
	dir, err := os.MkdirTemp("", "naive-check-")
	if err != nil {
		return failed
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return failed
	}
	local := ln.Addr().String()
	ln.Close()
	networks := []string{"tcp"}
	proxy := map[string]any{"name": "candidate", "type": "naive", "server": "127.0.0.1", "port": n.Port, "sni": n.SNI,
		"username": n.Creds.Username, "password": n.Creds.Password, "protocol": n.Transport}
	// Use the same system roots as the direct TLS verification. The client
	// can otherwise use a separate built-in trust store.
	roots, err := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if err != nil || len(roots) == 0 || len(roots) > 2<<20 {
		return failed
	}
	proxy["ca"] = string(roots)
	if n.Version != "off" {
		if n.Version != "1" && n.Version != "2" {
			return failed
		}
		v, _ := strconv.Atoi(n.Version)
		proxy["udp"], proxy["udp-over-tcp"], proxy["udp-over-tcp-version"] = true, true, v
		networks = append(networks, "udp")
	}
	config := map[string]any{"mode": "rule", "log-level": "silent", "proxies": []any{proxy}, "rules": []string{"MATCH,REJECT"},
		"tunnels": []any{map[string]any{"network": networks, "address": local, "target": dst, "proxy": "candidate"}}}
	buf, err := json.Marshal(config)
	if err != nil || os.WriteFile(filepath.Join(dir, "config.yaml"), buf, 0600) != nil {
		return failed
	}
	cmd := exec.CommandContext(ctx, "/usr/local/lib/homenet-nodes/mihomo", "-d", dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir}
	if err = cmd.Start(); err != nil {
		return failed
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for _, network := range networks {
		ok := false
		for i := 0; i < 30 && ctx.Err() == nil; i++ {
			if echo(network, local) == nil {
				ok = true
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !ok || cmd.Process.Signal(syscall.Signal(0)) != nil {
			if network == "udp" {
				return udpFailure
			}
			return tcpFailure
		}
	}
	return nil
}

func echo(network, address string) error {
	data := make([]byte, 64)
	if _, err := rand.Read(data); err != nil {
		return failed
	}
	c, err := net.DialTimeout(network, address, time.Second)
	if err != nil {
		return failed
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write(data); err != nil {
		return failed
	}
	reply := make([]byte, len(data))
	if _, err = io.ReadFull(c, reply); err != nil || !bytes.Equal(data, reply) {
		return failed
	}
	return nil
}
