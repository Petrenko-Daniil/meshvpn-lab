package compat

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// XrayOutbound describes one Xray JSON outbound converted from a subscription URI.
type XrayOutbound struct {
	Tag       string
	Transport string
	Outbound  map[string]any
}

// SingBoxOutbound describes one concrete proxy outbound found inside a
// core/compile sing-box profile.
type SingBoxOutbound struct {
	Tag       string
	Type      string
	Transport string
}

func hasInsecureQuery(q url.Values) error {
	for k := range q {
		if strings.EqualFold(k, "insecure") || strings.EqualFold(k, "allowInsecure") {
			return fmt.Errorf("compat: forbidden insecure query parameter %q", k)
		}
	}
	return nil
}

func splitHostPortUint16(hostPort string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "", 0, fmt.Errorf("compat: invalid host:port %q: %w", hostPort, err)
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return "", 0, fmt.Errorf("compat: invalid port %q", portStr)
	}
	return host, uint16(p), nil
}

// LinkToXrayOutbound converts a single vless:// or hysteria2:// subscription URI
// emitted by core/compile.Subscribe into an Xray-core JSON outbound object.
func LinkToXrayOutbound(rawLink string) (XrayOutbound, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return XrayOutbound{}, fmt.Errorf("compat: parse link: %w", err)
	}
	q := u.Query()
	if err := hasInsecureQuery(q); err != nil {
		return XrayOutbound{}, err
	}
	host, port, err := splitHostPortUint16(u.Host)
	if err != nil {
		return XrayOutbound{}, err
	}
	tag := u.Fragment
	if tag == "" {
		tag = "proxy"
	}
	switch strings.ToLower(u.Scheme) {
	case "vless":
		uuid := u.User.Username()
		if uuid == "" {
			return XrayOutbound{}, errors.New("compat: vless link missing uuid")
		}
		sec := q.Get("security")
		if sec != "reality" {
			return XrayOutbound{}, fmt.Errorf("compat: unsupported vless security %q", sec)
		}
		netType := q.Get("type")
		if netType == "" {
			netType = "tcp"
		}
		realitySettings := map[string]any{
			"serverName":  q.Get("sni"),
			"fingerprint": q.Get("fp"),
			"publicKey":   q.Get("pbk"),
			"shortId":     q.Get("sid"),
		}
		user := map[string]any{
			"id":         uuid,
			"encryption": "none",
		}
		stream := map[string]any{
			"network":         netType,
			"security":        "reality",
			"realitySettings": realitySettings,
		}
		var transportLabel string
		switch netType {
		case "tcp":
			flow := q.Get("flow")
			if flow != "" {
				user["flow"] = flow
			}
			transportLabel = "reality-vision"
		case "xhttp":
			mode := q.Get("mode")
			path := q.Get("path")
			if path == "" {
				path = "/"
			}
			xhttpSettings := map[string]any{"path": path}
			if mode != "" {
				xhttpSettings["mode"] = mode
				transportLabel = "xhttp-" + mode
			} else {
				transportLabel = "xhttp"
			}
			stream["xhttpSettings"] = xhttpSettings
		default:
			return XrayOutbound{}, fmt.Errorf("compat: unsupported vless transport %q", netType)
		}
		ob := map[string]any{
			"tag":      tag,
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": host,
						"port":    port,
						"users":   []any{user},
					},
				},
			},
			"streamSettings": stream,
		}
		return XrayOutbound{Tag: tag, Transport: transportLabel, Outbound: ob}, nil

	case "hysteria2", "hy2":
		pass := u.User.Username()
		if pass == "" {
			return XrayOutbound{}, errors.New("compat: hysteria2 link missing password")
		}
		pin := q.Get("pinSHA256")
		if pin == "" {
			return XrayOutbound{}, errors.New("compat: hysteria2 link missing pinSHA256")
		}
		tlsSettings := map[string]any{
			"alpn":                 []string{"h3"},
			"pinnedPeerCertSha256": pin,
		}
		if sni := q.Get("sni"); sni != "" {
			tlsSettings["serverName"] = sni
		}
		ob := map[string]any{
			"tag":      tag,
			"protocol": "hysteria",
			"settings": map[string]any{
				"version": 2,
				"address": host,
				"port":    port,
			},
			"streamSettings": map[string]any{
				"network": "hysteria",
				"hysteriaSettings": map[string]any{
					"version": 2,
					"auth":    pass,
				},
				"security":    "tls",
				"tlsSettings": tlsSettings,
			},
		}
		return XrayOutbound{Tag: tag, Transport: "hysteria2", Outbound: ob}, nil

	default:
		return XrayOutbound{}, fmt.Errorf("compat: unsupported link scheme %q", u.Scheme)
	}
}

// BuildXrayConfig wraps one Xray outbound into a complete runnable Xray JSON
// client configuration listening on 127.0.0.1:socksPort.
func BuildXrayConfig(socksPort uint16, outbound map[string]any) ([]byte, error) {
	if socksPort == 0 {
		return nil, errors.New("compat: socksPort must be non-zero")
	}
	if outbound == nil {
		return nil, errors.New("compat: nil xray outbound")
	}
	tag, _ := outbound["tag"].(string)
	if tag == "" {
		tag = "proxy"
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"tag":      "socks-in",
				"listen":   "127.0.0.1",
				"port":     socksPort,
				"protocol": "socks",
				"settings": map[string]any{"udp": true, "ip": "127.0.0.1"},
			},
		},
		"outbounds": []any{
			outbound,
			map[string]any{"tag": "direct", "protocol": "freedom"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"socks-in"},
					"outboundTag": tag,
				},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// SingBoxProxyOutbounds extracts the concrete proxy outbounds (vless, hysteria2)
// from a JSON profile emitted by core/compile.Subscribe.
func SingBoxProxyOutbounds(rawProfile []byte) ([]SingBoxOutbound, error) {
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(rawProfile, &doc); err != nil {
		return nil, fmt.Errorf("compat: parse sing-box profile: %w", err)
	}
	var out []SingBoxOutbound
	for _, ob := range doc.Outbounds {
		typ, _ := ob["type"].(string)
		tag, _ := ob["tag"].(string)
		switch typ {
		case "vless":
			tr := "reality-vision"
			if tm, ok := ob["transport"].(map[string]any); ok {
				if tt, _ := tm["type"].(string); tt != "" {
					tr = tt
				}
			}
			out = append(out, SingBoxOutbound{Tag: tag, Type: typ, Transport: tr})
		case "hysteria2":
			out = append(out, SingBoxOutbound{Tag: tag, Type: typ, Transport: "hysteria2"})
		}
	}
	return out, nil
}

// AdaptSingBoxProfile takes a sing-box JSON profile emitted by
// core/compile.Subscribe, replaces its tun inbound with a local mixed inbound
// on 127.0.0.1:socksPort, and configures routing so loopback test traffic goes
// through targetOutboundTag (instead of bypassing via ip_is_private -> direct).
func AdaptSingBoxProfile(rawProfile []byte, socksPort uint16, targetOutboundTag string) ([]byte, error) {
	if socksPort == 0 {
		return nil, errors.New("compat: socksPort must be non-zero")
	}
	var doc map[string]any
	if err := json.Unmarshal(rawProfile, &doc); err != nil {
		return nil, fmt.Errorf("compat: parse sing-box profile: %w", err)
	}
	doc["inbounds"] = []any{
		map[string]any{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      "127.0.0.1",
			"listen_port": socksPort,
		},
	}
	// Drop urltest/selector DNS detouring to offline 1.1.1.1 and rewrite route
	// rules so loopback test targets use the selected proxy outbound.
	route, _ := doc["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
	}
	delete(route, "auto_detect_interface")
	route["default_interface"] = "lo"
	if targetOutboundTag != "" {
		route["final"] = targetOutboundTag
	}
	if rawRules, ok := route["rules"].([]any); ok {
		filtered := make([]any, 0, len(rawRules))
		for _, r := range rawRules {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			if priv, has := rm["ip_is_private"].(bool); has && priv {
				continue
			}
			filtered = append(filtered, rm)
		}
		route["rules"] = filtered
	}
	doc["route"] = route
	return json.MarshalIndent(doc, "", "  ")
}

// InjectSingBoxXHTTPOutbound returns a copy of rawProfile (adapted for a mixed
// inbound) with a VLESS+XHTTP outbound added, used for the negative test that
// upstream sing-box rejects "type": "xhttp".
func InjectSingBoxXHTTPOutbound(rawProfile []byte, socksPort uint16) ([]byte, error) {
	adapted, err := AdaptSingBoxProfile(rawProfile, socksPort, "")
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(adapted, &doc); err != nil {
		return nil, err
	}
	obs, _ := doc["outbounds"].([]any)
	obs = append(obs, map[string]any{
		"type":        "vless",
		"tag":         "xhttp-neg",
		"server":      "127.0.0.1",
		"server_port": 443,
		"uuid":        "00000000-0000-4000-8000-000000000001",
		"tls": map[string]any{
			"enabled":     true,
			"server_name": "example.test",
		},
		"transport": map[string]any{
			"type": "xhttp",
			"path": "/xh",
			"mode": "packet-up",
		},
	})
	doc["outbounds"] = obs
	return json.MarshalIndent(doc, "", "  ")
}

// Hy2LinkToConfig validates a hysteria2:// URI emitted by
// core/compile.Subscribe and renders a Hysteria2 CLI client JSON config
// listening on 127.0.0.1:socksPort.
func Hy2LinkToConfig(rawLink string, socksPort uint16) ([]byte, error) {
	if socksPort == 0 {
		return nil, errors.New("compat: socksPort must be non-zero")
	}
	trimmed := strings.TrimSpace(rawLink)
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("compat: parse hysteria2 link: %w", err)
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "hysteria2" && scheme != "hy2" {
		return nil, fmt.Errorf("compat: expected hysteria2 scheme, got %q", u.Scheme)
	}
	q := u.Query()
	if err := hasInsecureQuery(q); err != nil {
		return nil, err
	}
	if q.Get("pinSHA256") == "" {
		return nil, errors.New("compat: hysteria2 link missing pinSHA256")
	}
	if u.User.Username() == "" {
		return nil, errors.New("compat: hysteria2 link missing password")
	}
	if _, _, err := splitHostPortUint16(u.Host); err != nil {
		return nil, err
	}
	cfg := map[string]any{
		"server": trimmed,
		"socks5": map[string]any{
			"listen": fmt.Sprintf("127.0.0.1:%d", socksPort),
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// WithWrongPinSHA256 returns a copy of rawLink with its pinSHA256 parameter
// replaced by a mismatched 64-hex digest for negative pinning verification.
func WithWrongPinSHA256(rawLink string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return "", fmt.Errorf("compat: parse link: %w", err)
	}
	q := u.Query()
	cur := q.Get("pinSHA256")
	if cur == "" {
		return "", errors.New("compat: link has no pinSHA256")
	}
	wrong := strings.Repeat("0", 64)
	if strings.EqualFold(cur, wrong) {
		wrong = strings.Repeat("f", 64)
	}
	q.Set("pinSHA256", wrong)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
