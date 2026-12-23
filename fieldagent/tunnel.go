package fieldagent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/engine/meshbox"
)

const tunnelTag = "probe"

func (n Node) validate() error {
	if _, err := netip.ParseAddr(n.Server); err != nil || n.Port == 0 || n.Secret == "" {
		return errors.New("node: IP server, port and secret required")
	}
	switch n.Protocol {
	case "vless", "trojan", "hysteria2":
		return nil
	case "shadowsocks":
		if n.Method == "" {
			return errors.New("node: method required")
		}
		return nil
	}
	return fmt.Errorf("node: unsupported protocol %q", n.Protocol)
}

// outbound builds the engine outbound from the typed fields only.
func (n Node) outbound() map[string]any {
	ob := map[string]any{"type": n.Protocol, "tag": tunnelTag, "server": n.Server, "server_port": n.Port}
	if n.Protocol == "vless" {
		ob["uuid"] = n.Secret
		if n.Flow != "" {
			ob["flow"] = n.Flow
		}
	} else {
		ob["password"] = n.Secret
	}
	if n.Protocol == "shadowsocks" {
		ob["method"] = n.Method
		return ob
	}
	// vless without SNI or REALITY is plain (tests, or a cleartext lab node).
	if n.Protocol == "vless" && n.SNI == "" && n.RealityPublicKey == "" {
		return ob
	}
	t := map[string]any{"enabled": true, "insecure": n.Insecure}
	if n.SNI != "" {
		t["server_name"] = n.SNI
	}
	if n.Fingerprint != "" {
		t["utls"] = map[string]any{"enabled": true, "fingerprint": n.Fingerprint}
	}
	if n.RealityPublicKey != "" {
		t["reality"] = map[string]any{"enabled": true, "public_key": n.RealityPublicKey, "short_id": n.RealityShortID}
	}
	if n.Protocol == "hysteria2" {
		t["alpn"] = []string{"h3"}
	}
	ob["tls"] = t
	return ob
}

// tunnel downloads c.URL through an in-process outbound. It opens no local
// listener and changes no system setting.
func (p *Prober) tunnel(ctx context.Context, c Check, r *Result) error {
	if c.Node == nil {
		return errors.New("no node")
	}
	if err := c.Node.validate(); err != nil {
		return err
	}
	server := netip.MustParseAddr(c.Node.Server)
	u, err := url.Parse(c.URL)
	if err != nil {
		return err
	}
	if !p.AllowPrivate {
		// The URL is fetched by the node; still refuse private literals.
		if ip, err := netip.ParseAddr(u.Hostname()); !publicAddr(server) || (err == nil && !publicAddr(ip)) || u.Hostname() == "localhost" {
			return errBlocked
		}
	}
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []any{c.Node.outbound()},
	})
	if err != nil {
		return err
	}
	box, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		return err
	}
	defer func() { _ = box.Close() }()
	if err := box.Start(); err != nil {
		return err
	}
	ob, ok := box.Outbound().Outbound(tunnelTag)
	if !ok {
		return errors.New("outbound not found")
	}
	r.RemoteIP = c.Node.Server
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: c.Insecure}, //nolint:gosec // signed per check
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return ob.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(addr))
		},
	}
	return p.download(ctx, tr, c, r)
}
