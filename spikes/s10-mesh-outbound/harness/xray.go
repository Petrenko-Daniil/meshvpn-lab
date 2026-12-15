package harness

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// RealityKeys is a throwaway X25519 key pair in Xray's encoding.
type RealityKeys struct{ Private, Public string }

// NewRealityKeys generates a fresh key pair (never reused, never stored).
func NewRealityKeys() (RealityKeys, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return RealityKeys{}, err
	}
	enc := base64.RawURLEncoding
	return RealityKeys{Private: enc.EncodeToString(k.Bytes()), Public: enc.EncodeToString(k.PublicKey().Bytes())}, nil
}

// XrayInbound is one server inbound with its own egress address, so the
// target can tell which inbound carried a request.
type XrayInbound struct {
	Tag     string
	Port    int
	Reality bool   // VLESS+Reality+Vision; otherwise plain VLESS over TCP
	Egress  string // freedom sendThrough address, e.g. 127.0.0.2
}

// XrayConfig is the local test server.
type XrayConfig struct {
	UUID        string
	Keys        RealityKeys
	ServerName  string
	TLSTarget   string // host:port of the camouflage TLS server
	Inbounds    []XrayInbound
	AllowEgress []string // CIDRs freedom may reach (Xray ≥ 26 blocks private IPs)
}

// JSON renders the Xray configuration.
func (c XrayConfig) JSON() ([]byte, error) {
	var inbounds, outbounds, rules []map[string]any
	for _, in := range c.Inbounds {
		client := map[string]any{"id": c.UUID, "email": in.Tag + "@test"}
		stream := map[string]any{"network": "tcp", "security": "none"}
		if in.Reality {
			client["flow"] = "xtls-rprx-vision"
			stream = map[string]any{
				"network": "tcp", "security": "reality",
				"realitySettings": map[string]any{
					"target": c.TLSTarget, "serverNames": []string{c.ServerName},
					"privateKey": c.Keys.Private, "shortIds": []string{""},
				},
			}
		}
		inbounds = append(inbounds, map[string]any{
			"tag": in.Tag, "listen": "127.0.0.1", "port": in.Port, "protocol": "vless",
			"settings":       map[string]any{"decryption": "none", "clients": []any{client}},
			"streamSettings": stream,
		})
		outbounds = append(outbounds, map[string]any{
			"tag": "out-" + in.Tag, "protocol": "freedom", "sendThrough": in.Egress,
			"settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": c.AllowEgress}}},
		})
		rules = append(rules, map[string]any{"inboundTag": []string{in.Tag}, "outboundTag": "out-" + in.Tag})
	}
	return json.MarshalIndent(map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"rules": rules},
	}, "", "  ")
}

// Xray is a running Xray process.
type Xray struct {
	cmd *exec.Cmd
	Log string
}

// StartXray writes the config into dir and starts bin. It waits until every
// inbound port accepts connections.
func StartXray(bin, dir string, c XrayConfig) (*Xray, error) {
	data, err := c.JSON()
	if err != nil {
		return nil, err
	}
	cfg := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfg, data, 0o600); err != nil {
		return nil, err
	}
	logPath := filepath.Join(dir, "xray.log")
	logf, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, "run", "-c", cfg)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	x := &Xray{cmd: cmd, Log: logPath}
	deadline := time.Now().Add(10 * time.Second)
	for _, in := range c.Inbounds {
		addr := fmt.Sprintf("127.0.0.1:%d", in.Port)
		for {
			conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if err == nil {
				conn.Close()
				break
			}
			if time.Now().After(deadline) {
				x.Close()
				return nil, fmt.Errorf("xray inbound %s not up (see %s)", addr, logPath)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return x, nil
}

// Close stops Xray.
func (x *Xray) Close() error {
	if x.cmd.Process != nil {
		_ = x.cmd.Process.Kill()
		_, _ = x.cmd.Process.Wait()
	}
	return nil
}

// FreePort returns a currently free TCP port on 127.0.0.1.
func FreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
