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
	if n.Protocol == "hysteria2" && n.ObfsPassword != "" {
		ob["obfs"] = map[string]any{"type": "salamander", "password": n.ObfsPassword}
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

func applyTunnelBind(outboundConfig map[string]any, server netip.Addr, ifaceName string, bindIP net.IP) {
	if ifaceName != "" {
		// sing-box applies this only to the probe outbound; control traffic uses
		// the agent's independent HTTP client and keeps the normal route.
		outboundConfig["bind_interface"] = ifaceName
	}
	if bindIP != nil {
		server = server.Unmap()
		if server.Is4() {
			if ip4 := bindIP.To4(); ip4 != nil {
				outboundConfig["inet4_bind_address"] = ip4.String()
			}
		} else if server.Is6() && bindIP.To4() == nil {
			outboundConfig["inet6_bind_address"] = bindIP.String()
		}
	}
}

// tunnelDest is the address the node is asked to connect to: the check's addr,
// or else the URL's host. It must be an IP literal. A name would be resolved by
// the node, where the agent cannot see whether it leads to an internal address.
// Redirects are never followed (see download).
func (c Check) tunnelDest() (netip.AddrPort, error) {
	if c.Addr != "" {
		return netip.ParseAddrPort(c.Addr)
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return netip.ParseAddrPort(net.JoinHostPort(u.Hostname(), port))
}

// tunnel downloads c.URL through an in-process outbound. It opens no local
// listener and changes no system setting.
// A failed bound attempt is never repeated over the normal route for network
// errors: through the VPN it would succeed and hide the blocking being
// measured. Only local bind failures fall back safely.
func (p *Prober) tunnel(ctx context.Context, c Check, r *Result) (attemptDiag, error) {
	diag := attemptDiag{bindResult: bindSkipped, connectMS: -1}
	if c.Node == nil {
		return diag, errors.New("no node")
	}
	if err := c.Node.validate(); err != nil {
		return diag, err
	}
	server := netip.MustParseAddr(c.Node.Server).Unmap()
	dest, err := c.tunnelDest()
	if err != nil || dest.Addr().Zone() != "" {
		return diag, errBlocked
	}
	if !p.AllowPrivate && (!publicAddr(server) || !publicAddr(dest.Addr())) {
		return diag, errBlocked
	}
	diag.remoteIP = server
	if p.binding == nil || server.IsLoopback() {
		return diag, p.tunnelAttempt(ctx, c, r, server, dest, "", nil)
	}
	ifaceName := p.binding.nameFor(server)
	bindIP := p.binding.localFor(server)
	if ifaceName == "" && bindIP == nil {
		diag.bindResult = bindFailed
		return diag, p.tunnelAttempt(ctx, c, r, server, dest, "", nil)
	}
	diag.boundLocalAddr = bindIP != nil
	err = p.tunnelAttempt(ctx, c, r, server, dest, ifaceName, bindIP)
	if err != nil && isLocalBindError(err) {
		diag.bindResult = bindFailed
		diag.boundLocalAddr = false
		if bindIP != nil && ifaceName != "" {
			err = p.tunnelAttempt(ctx, c, r, server, dest, ifaceName, nil)
		}
		if err != nil && isLocalBindError(err) {
			err = p.tunnelAttempt(ctx, c, r, server, dest, "", nil)
		}
		return diag, err
	}
	diag.bindResult = bindAccepted
	return diag, err
}

func (p *Prober) tunnelAttempt(ctx context.Context, c Check, r *Result, server netip.Addr, dest netip.AddrPort, ifaceName string, bindIP net.IP) error {
	outboundConfig := c.Node.outbound()
	applyTunnelBind(outboundConfig, server, ifaceName, bindIP)
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []any{outboundConfig},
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
		// The URL keeps its host name for TLS and HTTP; the node gets dest.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return ob.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(dest))
		},
	}
	return p.download(ctx, tr, c, r)
}
