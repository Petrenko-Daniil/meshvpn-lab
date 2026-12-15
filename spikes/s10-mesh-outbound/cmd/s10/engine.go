package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	sjson "github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/lab/spikes/s10meshoutbound/mesh"
	"meshvpn.local/lab/spikes/s10meshoutbound/pathsel"
)

// bench is the shared server side of the test bench.
type bench struct {
	uuid       string
	pubKey     string
	serverName string
	target     string // HTTP target host:port
	portC      int    // plain VLESS inbound (second hop of path C)
	egress     map[string]string
}

func vlessReality(b *bench, server string) map[string]any {
	host, port, _ := net.SplitHostPort(server)
	var p int
	fmt.Sscan(port, &p)
	return map[string]any{
		"type": "vless", "server": host, "server_port": p, "uuid": b.uuid, "flow": "xtls-rprx-vision",
		"tls": map[string]any{
			"enabled": true, "server_name": b.serverName,
			"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
			"reality": map[string]any{"enabled": true, "public_key": b.pubKey, "short_id": ""},
		},
	}
}

func vlessPlain(b *bench, host string, port int) map[string]any {
	return map[string]any{"type": "vless", "server": host, "server_port": port, "uuid": b.uuid}
}

// engineConfig builds the client config: mixed inbound → route final → mesh.
func engineConfig(b *bench, socksPort int, relayA, relayB string, static bool) map[string]any {
	return map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": socksPort,
		}},
		"outbounds": []any{
			map[string]any{
				"type": "mesh", "tag": "mesh", "static": static,
				"dial_timeout": "2s",
				"paths": []any{
					map[string]any{"id": "A", "hops": []any{vlessReality(b, relayA)}},
					map[string]any{"id": "B", "hops": []any{vlessReality(b, relayB)}},
					map[string]any{"id": "C", "hops": []any{vlessReality(b, relayB), vlessPlain(b, "127.0.0.1", b.portC)}},
				},
				"probe": map[string]any{
					"server": b.target, "path": "/bytes?n=131072", "min_bytes": 131072, "timeout": "1500ms",
				},
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "mesh"},
	}
}

// engine is one embedded sing-box instance.
type engine struct {
	box     *box.Box
	mesh    *mesh.Outbound
	tracker *countingTracker
	cancel  context.CancelFunc
}

// startEngine embeds sing-box with the mesh type registered from outside.
func startEngine(cfg map[string]any) (*engine, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	outbounds := include.OutboundRegistry()
	mesh.Register(outbounds) // our type, no change to sing-box
	ctx, cancel := context.WithCancel(context.Background())
	ctx = box.Context(ctx, include.InboundRegistry(), outbounds, include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("parse config: %w", err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("box.New: %w", err)
	}
	tr := &countingTracker{byOutbound: map[string]int{}}
	b.Router().AppendTracker(tr)
	if err := b.Start(); err != nil {
		b.Close()
		cancel()
		return nil, fmt.Errorf("box.Start: %w", err)
	}
	ob, ok := b.Outbound().Outbound("mesh")
	if !ok {
		b.Close()
		cancel()
		return nil, fmt.Errorf("mesh outbound missing")
	}
	return &engine{box: b, mesh: ob.(*mesh.Outbound), tracker: tr, cancel: cancel}, nil
}

func (e *engine) Close() {
	e.box.Close()
	e.cancel()
}

// countingTracker demonstrates Router.AppendTracker: it sees every routed
// connection with its metadata and the matched outbound, and may wrap the
// inbound-side conn (here: to count bytes delivered to the application).
type countingTracker struct {
	mu         sync.Mutex
	byOutbound map[string]int
	firstMeta  string
	bytesToApp atomic.Uint64
}

func (t *countingTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	t.mu.Lock()
	t.byOutbound[out.Tag()]++
	if t.firstMeta == "" {
		t.firstMeta = fmt.Sprintf("inbound=%s/%s src=%s dst=%s outbound=%s", metadata.InboundType, metadata.Inbound, metadata.Source, metadata.Destination, out.Tag())
	}
	t.mu.Unlock()
	return &countConn{Conn: conn, n: &t.bytesToApp}
}

func (t *countingTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) N.PacketConn {
	return conn
}

func (t *countingTracker) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) tun.FlowTracker {
	return nil
}

type countConn struct {
	net.Conn
	n *atomic.Uint64
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.n.Add(uint64(n))
	return n, err
}

func pathID(s string) pathsel.PathID { return pathsel.PathID(s) }

// meshPathsFromConfig parses the mesh paths of a config with the registry
// (hop options are typed by the outbound registry, as in box.New).
func meshPathsFromConfig(cfg map[string]any) []mesh.PathOptions {
	outs := cfg["outbounds"].([]any)
	raw, _ := json.Marshal(outs[0].(map[string]any)["paths"])
	reg := include.OutboundRegistry()
	mesh.Register(reg)
	ctx := box.Context(context.Background(), include.InboundRegistry(), reg, include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	paths, err := sjson.UnmarshalExtendedContext[[]mesh.PathOptions](ctx, raw)
	if err != nil {
		panic(err)
	}
	return paths
}
