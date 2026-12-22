package compat_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/lab/compat"
)

func fullSubFixture(t *testing.T) (*bundle.ClientView, *bundle.DeviceCreds, string) {
	t.Helper()
	nodeRef := []byte{0x01, 0x02, 0x03, 0x04}
	pbk := make([]byte, 32)
	for i := range pbk {
		pbk[i] = byte(i + 1)
	}
	awgPub := make([]byte, 32)
	for i := range awgPub {
		awgPub[i] = byte(0x21 + i)
	}
	sid := []byte{0x0a, 0x0b, 0x0c, 0x0d}
	pin := make([]byte, 32)
	for i := range pin {
		pin[i] = byte(0x80 + i)
	}
	spki := make([]byte, 48)
	for i := range spki {
		spki[i] = byte(0x40 + i)
	}
	awgPriv := make([]byte, 32)
	for i := range awgPriv {
		awgPriv[i] = byte(0x60 + i)
	}
	// Deterministic non-zero 16-byte VLESS secrets.
	vlessSec1 := make([]byte, 16)
	vlessSec2 := make([]byte, 16)
	vlessSec3 := make([]byte, 16)
	for i := range 16 {
		vlessSec1[i] = byte(0x10 + i)
		vlessSec2[i] = byte(0x20 + i)
		vlessSec3[i] = byte(0x30 + i)
	}
	loopback := netip.MustParseAddr("127.0.0.1").AsSlice()
	view := &bundle.ClientView{
		Version:  1,
		DeviceID: []byte("dev-sub-compat"),
		Nodes:    []bundle.LogicalNode{{Ref: nodeRef, Region: "EU"}},
		Entries: []bundle.EntryPoint{
			{
				Ref:     []byte{0x10},
				Node:    nodeRef,
				Address: loopback,
				Port:    1443,
				Transport: bundle.Transport{
					Protocol: compile.ProtoVLESS,
					Params: map[string]bundle.Scalar{
						compile.ParamSecurity: bundle.Text("reality"),
						compile.ParamSNI:      bundle.Text("vision.example"),
						compile.ParamFlow:     bundle.Text(compile.DefaultFlow),
						compile.ParamPBK:      bundle.Bytes(pbk),
						compile.ParamSID:      bundle.Bytes(sid),
					},
				},
			},
			{
				Ref:     []byte{0x11},
				Node:    nodeRef,
				Address: loopback,
				Port:    2443,
				Transport: bundle.Transport{
					Protocol: compile.ProtoVLESS,
					Params: map[string]bundle.Scalar{
						compile.ParamSecurity: bundle.Text("reality"),
						compile.ParamNetwork:  bundle.Text("xhttp"),
						compile.ParamSNI:      bundle.Text("xhttp-su.example"),
						compile.ParamPath:     bundle.Text("/xh-su"),
						compile.ParamMode:     bundle.Text("stream-up"),
						compile.ParamPBK:      bundle.Bytes(pbk),
						compile.ParamSID:      bundle.Bytes(sid),
					},
				},
			},
			{
				Ref:     []byte{0x12},
				Node:    nodeRef,
				Address: loopback,
				Port:    2444,
				Transport: bundle.Transport{
					Protocol: compile.ProtoVLESS,
					Params: map[string]bundle.Scalar{
						compile.ParamSecurity: bundle.Text("reality"),
						compile.ParamNetwork:  bundle.Text("xhttp"),
						compile.ParamSNI:      bundle.Text("xhttp-pu.example"),
						compile.ParamPath:     bundle.Text("/xh-pu"),
						compile.ParamMode:     bundle.Text("packet-up"),
						compile.ParamPBK:      bundle.Bytes(pbk),
						compile.ParamSID:      bundle.Bytes(sid),
					},
				},
			},
			{
				Ref:     []byte{0x13},
				Node:    nodeRef,
				Address: loopback,
				Port:    3443,
				Transport: bundle.Transport{
					Protocol: compile.ProtoHysteria2,
					Params: map[string]bundle.Scalar{
						compile.ParamSNI:  bundle.Text("hy2.example"),
						compile.ParamPin:  bundle.Bytes(pin),
						compile.ParamSPKI: bundle.Bytes(spki),
					},
				},
			},
			{
				Ref:     []byte{0x14},
				Node:    nodeRef,
				Address: loopback,
				Port:    51820,
				Transport: bundle.Transport{
					Protocol: compile.ProtoAWG,
					Params: map[string]bundle.Scalar{
						compile.ParamPBK: bundle.Bytes(awgPub),
						compile.ParamMTU: bundle.Uint(1400),
						compile.ParamDNS: bundle.Text("192.0.2.53, 2001:db8::53"),
						"jc":             bundle.Uint(4),
						"jmin":           bundle.Uint(40),
						"jmax":           bundle.Uint(70),
						"s1":             bundle.Uint(15),
						"s2":             bundle.Uint(30),
						"h1":             bundle.Uint(11),
						"h2":             bundle.Uint(22),
						"h3":             bundle.Uint(33),
						"h4":             bundle.Uint(44),
					},
				},
			},
		},
	}
	creds := &bundle.DeviceCreds{
		Version:  1,
		DeviceID: view.DeviceID,
		Creds: []bundle.NodeCred{
			{Target: []byte{0x10}, User: "u1:0", Secret: vlessSec1},
			{Target: []byte{0x11}, User: "u1:0", Secret: vlessSec2},
			{Target: []byte{0x12}, User: "u1:0", Secret: vlessSec3},
			{Target: []byte{0x13}, User: "u1:0", Secret: []byte("hy2-compat-secret")},
			{
				Target: []byte{0x14},
				User:   "u1:0",
				Secret: awgPriv,
				Addr4:  netip.MustParseAddr("100.64.0.2").AsSlice(),
				Addr6:  netip.MustParseAddr("fd00::2").AsSlice(),
			},
		},
	}
	return view, creds, hex.EncodeToString(pin)
}

func TestSubscriptionFormats(t *testing.T) {
	view, creds, wantPin := fullSubFixture(t)

	rendered := make(map[string][]byte, len(compile.SubscriptionFormats))
	for _, format := range compile.SubscriptionFormats {
		raw, err := compile.RenderSubscription(view, creds, format)
		if err != nil {
			t.Fatalf("RenderSubscription(%q): %v", format, err)
		}
		again, err := compile.RenderSubscription(view, creds, format)
		if err != nil {
			t.Fatalf("RenderSubscription(%q) second call: %v", format, err)
		}
		if !bytes.Equal(raw, again) {
			t.Fatalf("RenderSubscription(%q) is not deterministic", format)
		}
		rendered[format] = raw
	}

	t.Run("links/structural", func(t *testing.T) {
		links := validateLinksStructural(t, rendered["links"], wantPin)
		if len(links) != 4 {
			t.Fatalf("got %d links, want 4 (vision, xhttp-su, xhttp-pu, hy2)", len(links))
		}
	})

	t.Run("links/xray-test", func(t *testing.T) {
		xrayBin := resolveCoreBinary("MESHVPN_XRAY", "xray-"+pinnedXrayVersion, "xray")
		if xrayBin == "" {
			t.Skip("xray binary unavailable (set MESHVPN_XRAY or MESHVPN_CACHE)")
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(rendered["links"])))
		if err != nil {
			t.Fatalf("decode links base64: %v", err)
		}
		for i, line := range strings.Split(strings.TrimSpace(string(decoded)), "\n") {
			xo, err := compat.LinkToXrayOutbound(line)
			if err != nil {
				t.Errorf("link[%d] LinkToXrayOutbound: %v (%q)", i, err, line)
				continue
			}
			cfg, err := compat.BuildXrayConfig(10809, xo.Outbound)
			if err != nil {
				t.Errorf("link[%d] BuildXrayConfig(%s): %v", i, xo.Transport, err)
				continue
			}
			if out, err := runXrayConfigTest(t, xrayBin, fmt.Sprintf("link-%d-%s.json", i, xo.Transport), cfg); err != nil {
				t.Errorf("xray run -test rejected link[%d] (%s): %v\noutput:\n%s", i, xo.Transport, err, out)
			}
		}
	})

	t.Run("singbox/structural", func(t *testing.T) {
		validateSingBoxStructural(t, rendered["singbox"])
	})

	t.Run("singbox/check", func(t *testing.T) {
		sbBin := resolveCoreBinary("MESHVPN_SINGBOX", "sing-box-"+pinnedSingBoxVersion, "sing-box")
		if sbBin == "" {
			t.Skip("sing-box binary unavailable (set MESHVPN_SINGBOX or MESHVPN_CACHE)")
		}
		if out, err := runSingBoxConfigCheck(t, sbBin, "singbox.json", rendered["singbox"]); err != nil {
			t.Fatalf("sing-box check rejected rendered singbox profile: %v\noutput:\n%s", err, out)
		}
	})

	t.Run("xray/structural", func(t *testing.T) {
		validateXrayStructural(t, rendered["xray"], wantPin)
	})

	t.Run("xray/test", func(t *testing.T) {
		xrayBin := resolveCoreBinary("MESHVPN_XRAY", "xray-"+pinnedXrayVersion, "xray")
		if xrayBin == "" {
			t.Skip("xray binary unavailable (set MESHVPN_XRAY or MESHVPN_CACHE)")
		}
		// The profile routes geoip:private; real clients ship geoip.dat, our fetch script does not.
		if _, err := os.Stat(filepath.Join(filepath.Dir(xrayBin), "geoip.dat")); err != nil {
			t.Skip("geoip.dat not found next to the xray binary")
		}
		if out, err := runXrayConfigTest(t, xrayBin, "xray.json", rendered["xray"]); err != nil {
			t.Fatalf("xray run -test rejected rendered xray profile: %v\noutput:\n%s", err, out)
		}
	})

	t.Run("xray/test-without-geoip-rule", func(t *testing.T) {
		xrayBin := resolveCoreBinary("MESHVPN_XRAY", "xray-"+pinnedXrayVersion, "xray")
		if xrayBin == "" {
			t.Skip("xray binary unavailable (set MESHVPN_XRAY or MESHVPN_CACHE)")
		}
		stripped := stripXrayGeoIPRule(t, rendered["xray"])
		if out, err := runXrayConfigTest(t, xrayBin, "xray-no-geoip.json", stripped); err != nil {
			t.Fatalf("xray run -test rejected xray profile even without geoip:private: %v\noutput:\n%s", err, out)
		}
	})

	t.Run("clash/structural", func(t *testing.T) {
		validateClashStructural(t, rendered["clash"], wantPin)
	})

	t.Run("clash/check", func(t *testing.T) {
		mihomoBin := resolveCoreBinary("MESHVPN_MIHOMO", "mihomo-"+pinnedMihomoVersion, "mihomo")
		if mihomoBin == "" {
			t.Skip("mihomo binary unavailable (run lab/compat/fetch-mihomo.sh or set MESHVPN_MIHOMO)")
		}
		if res := runMihomoCheck(t, mihomoBin, rendered["clash"]); res.Status != compat.StatusPass {
			t.Fatalf("mihomo -t rejected rendered clash profile: %s", res.Reason)
		}
	})

	t.Run("awg/structural", func(t *testing.T) {
		validateAWGStructural(t, rendered["awg"], true)
	})

	t.Run("awg/check", func(t *testing.T) {
		if err := runAWGSetconfCheck(t, rendered["awg"]); err != nil {
			if errors.Is(err, errAWGCheckUnavailable) {
				t.Skipf("unprivileged AmneziaWG load unavailable: %v", err)
			}
			t.Fatalf("awg setconf rejected rendered awg config: %v", err)
		}
	})
}

func TestSubscriptionFormatEdgeCases(t *testing.T) {
	t.Run("xray/xhttp-auto-and-hy2-no-sni", func(t *testing.T) {
		view, creds, wantPin := fullSubFixture(t)
		// Mutate xhttp-su to mode=auto and strip sni from hy2.
		for i := range view.Entries {
			switch view.Entries[i].Ref[0] {
			case 0x11:
				view.Entries[i].Transport.Params[compile.ParamMode] = bundle.Text("auto")
			case 0x13:
				delete(view.Entries[i].Transport.Params, compile.ParamSNI)
			}
		}
		raw, err := compile.RenderSubscription(view, creds, "xray")
		if err != nil {
			t.Fatalf("RenderSubscription(xray): %v", err)
		}
		validateXrayStructural(t, raw, wantPin)
		xrayBin := resolveCoreBinary("MESHVPN_XRAY", "xray-"+pinnedXrayVersion, "xray")
		if xrayBin == "" {
			t.Skip("xray binary unavailable (set MESHVPN_XRAY or MESHVPN_CACHE)")
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(xrayBin), "geoip.dat")); err != nil {
			t.Log("skipping xray run -test on profile with geoip:private: geoip.dat not found next to the xray binary")
		} else if out, err := runXrayConfigTest(t, xrayBin, "xray-edge.json", raw); err != nil {
			t.Errorf("xray run -test rejected edge-case xray profile: %v\noutput:\n%s", err, out)
		}
		stripped := stripXrayGeoIPRule(t, raw)
		if out, err := runXrayConfigTest(t, xrayBin, "xray-edge-no-geoip.json", stripped); err != nil {
			t.Fatalf("xray run -test rejected edge-case xray profile even without geoip:private: %v\noutput:\n%s", err, out)
		}
	})

	t.Run("clash/special-yaml-chars", func(t *testing.T) {
		view, creds, wantPin := fullSubFixture(t)
		view.Nodes[0].Region = `EU: "edge" #1`
		for i := range creds.Creds {
			if creds.Creds[i].Target[0] == 0x13 {
				creds.Creds[i].Secret = []byte("pw: \"a#b\" \\ 'c'")
			}
		}
		raw, err := compile.RenderSubscription(view, creds, "clash")
		if err != nil {
			t.Fatalf("RenderSubscription(clash): %v", err)
		}
		validateClashStructural(t, raw, wantPin)
	})

	t.Run("awg/multiple-entries", func(t *testing.T) {
		view, creds, _ := fullSubFixture(t)
		// Add a second AWG entry.
		e2 := view.Entries[4]
		e2.Ref = []byte{0x15}
		e2.Port = 51821
		view.Entries = append(view.Entries, e2)
		c2 := creds.Creds[4]
		c2.Target = []byte{0x15}
		c2.Addr4 = netip.MustParseAddr("100.64.0.3").AsSlice()
		c2.Addr6 = netip.MustParseAddr("fd00::3").AsSlice()
		creds.Creds = append(creds.Creds, c2)
		raw, err := compile.RenderSubscription(view, creds, "awg")
		if err != nil {
			t.Fatalf("RenderSubscription(awg): %v", err)
		}
		// Check whether the document contains two [Interface] sections (a single
		// wg-quick .conf allows only one).
		count := strings.Count(string(raw), "[Interface]")
		if count != 1 {
			t.Errorf("awg rendered %d [Interface] sections concatenated into one document; wg-quick expects 1", count)
		}
	})

	t.Run("awg/minimal-no-dns-no-obfs", func(t *testing.T) {
		view, creds, _ := fullSubFixture(t)
		e := view.Entries[4]
		e.Transport.Params = map[string]bundle.Scalar{
			compile.ParamPBK: e.Transport.Params[compile.ParamPBK],
		}
		view.Entries = []bundle.EntryPoint{e}
		creds.Creds = []bundle.NodeCred{creds.Creds[4]}
		raw, err := compile.RenderSubscription(view, creds, "awg")
		if err != nil {
			t.Fatalf("RenderSubscription(awg): %v", err)
		}
		validateAWGStructural(t, raw, false)
	})

	t.Run("no-insecure-directives", func(t *testing.T) {
		view, creds, _ := fullSubFixture(t)
		for i := range view.Entries {
			if view.Entries[i].Transport.Protocol == compile.ProtoHysteria2 {
				view.Entries[i].Transport.Params["insecure"] = bundle.Bool(true)
				view.Entries[i].Transport.Params["skip-cert-verify"] = bundle.Bool(true)
			}
		}
		for _, format := range []string{"links", "singbox", "xray", "clash"} {
			raw, err := compile.RenderSubscription(view, creds, format)
			if err != nil {
				t.Fatalf("RenderSubscription(%q): %v", format, err)
			}
			check := string(raw)
			if format == "links" {
				dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(check))
				if err != nil {
					t.Fatalf("decode links: %v", err)
				}
				check = string(dec)
			}
			lower := strings.ToLower(check)
			for _, forbid := range []string{"allowinsecure", "skip-cert-verify", `"insecure"`, "insecure="} {
				if strings.Contains(lower, forbid) {
					t.Errorf("format %q emitted forbidden insecure directive %q", format, forbid)
				}
			}
		}
	})
}

func stripXrayGeoIPRule(t *testing.T, raw []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal xray json: %v", err)
	}
	routing, _ := doc["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	var kept []any
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		ips, _ := rm["ip"].([]any)
		hasGeoIP := false
		for _, ip := range ips {
			if s, _ := ip.(string); strings.HasPrefix(s, "geoip:") {
				hasGeoIP = true
			}
		}
		if !hasGeoIP {
			kept = append(kept, r)
		}
	}
	routing["rules"] = kept
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal stripped xray json: %v", err)
	}
	return out
}

func runSingBoxConfigCheck(t *testing.T, bin, name string, cfg []byte) (string, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "check", "-c", path) //nolint:gosec // test binary resolved by resolveCoreBinary
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runXrayConfigTest(t *testing.T, bin, name string, cfg []byte) (string, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-test", "-c", path) //nolint:gosec // test binary resolved by resolveCoreBinary
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func validateLinksStructural(t *testing.T, raw []byte, wantPin string) []string {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("links base64 decode: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	var seenVision, seenSU, seenPU, seenHy2 bool
	for i, line := range lines {
		u, err := url.Parse(line)
		if err != nil {
			t.Fatalf("link[%d] parse: %v", i, err)
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil {
			t.Errorf("link[%d] bad host:port %q: %v", i, u.Host, err)
		}
		if u.Fragment == "" {
			t.Errorf("link[%d] missing fragment name", i)
		}
		q := u.Query()
		for k := range q {
			if strings.EqualFold(k, "insecure") || strings.EqualFold(k, "allowInsecure") {
				t.Errorf("link[%d] forbidden query param %q", i, k)
			}
		}
		switch u.Scheme {
		case "vless":
			if u.User.Username() == "" {
				t.Errorf("link[%d] vless missing uuid", i)
			}
			if q.Get("security") != "reality" || q.Get("encryption") != "none" {
				t.Errorf("link[%d] unexpected vless security/encryption: %v", i, q)
			}
			if q.Get("sni") == "" || q.Get("fp") == "" || q.Get("pbk") == "" || q.Get("sid") == "" {
				t.Errorf("link[%d] missing reality params: %v", i, q)
			}
			if _, err := base64.RawURLEncoding.DecodeString(q.Get("pbk")); err != nil {
				t.Errorf("link[%d] bad pbk base64url: %v", i, err)
			}
			if _, err := hex.DecodeString(q.Get("sid")); err != nil {
				t.Errorf("link[%d] bad sid hex: %v", i, err)
			}
			switch q.Get("type") {
			case "tcp":
				if q.Get("flow") != compile.DefaultFlow {
					t.Errorf("link[%d] unexpected flow %q", i, q.Get("flow"))
				}
				seenVision = true
			case "xhttp":
				if q.Get("path") == "" {
					t.Errorf("link[%d] xhttp missing path", i)
				}
				switch q.Get("mode") {
				case "stream-up":
					seenSU = true
				case "packet-up":
					seenPU = true
				default:
					t.Errorf("link[%d] unexpected xhttp mode %q", i, q.Get("mode"))
				}
			default:
				t.Errorf("link[%d] unexpected vless type %q", i, q.Get("type"))
			}
		case "hysteria2":
			if u.User.Username() == "" {
				t.Errorf("link[%d] hysteria2 missing password", i)
			}
			if q.Get("pinSHA256") != wantPin {
				t.Errorf("link[%d] pinSHA256 = %q, want %q", i, q.Get("pinSHA256"), wantPin)
			}
			if q.Get("sni") == "" {
				t.Errorf("link[%d] hysteria2 missing sni", i)
			}
			seenHy2 = true
		default:
			t.Errorf("link[%d] unexpected scheme %q", i, u.Scheme)
		}
	}
	if !seenVision || !seenSU || !seenPU || !seenHy2 {
		t.Errorf("links missing transports: vision=%v stream-up=%v packet-up=%v hy2=%v", seenVision, seenSU, seenPU, seenHy2)
	}
	return lines
}

func validateSingBoxStructural(t *testing.T, raw []byte) {
	t.Helper()
	var doc struct {
		Log       map[string]any   `json:"log"`
		DNS       map[string]any   `json:"dns"`
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Route     map[string]any   `json:"route"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("singbox json unmarshal: %v", err)
	}
	if doc.Log["level"] == "" {
		t.Errorf("singbox missing log.level")
	}
	if len(doc.Inbounds) != 1 || doc.Inbounds[0]["type"] != "tun" {
		t.Errorf("singbox expected single tun inbound, got %#v", doc.Inbounds)
	}
	tags := map[string]string{}
	var seenVision, seenHy2 bool
	for _, ob := range doc.Outbounds {
		tag, _ := ob["tag"].(string)
		typ, _ := ob["type"].(string)
		if tag == "" || typ == "" {
			t.Errorf("singbox outbound missing tag or type: %#v", ob)
			continue
		}
		if _, dup := tags[tag]; dup {
			t.Errorf("singbox duplicate outbound tag %q", tag)
		}
		tags[tag] = typ
		switch typ {
		case "vless":
			if tm, ok := ob["transport"].(map[string]any); ok && tm["type"] == "xhttp" {
				t.Errorf("singbox must not emit xhttp outbound: %#v", ob)
			}
			tls, _ := ob["tls"].(map[string]any)
			reality, _ := tls["reality"].(map[string]any)
			if reality["enabled"] != true || reality["public_key"] == "" || reality["short_id"] == "" {
				t.Errorf("singbox vless missing reality fields: %#v", ob)
			}
			seenVision = true
		case "hysteria2":
			tls, _ := ob["tls"].(map[string]any)
			pins, _ := tls["certificate_public_key_sha256"].([]any)
			if len(pins) != 1 {
				t.Errorf("singbox hy2 expected 1 SPKI pin, got %#v", pins)
			}
			if _, err := base64.StdEncoding.DecodeString(pins[0].(string)); err != nil {
				t.Errorf("singbox hy2 SPKI pin not valid base64: %v", err)
			}
			seenHy2 = true
		case "wireguard":
			t.Errorf("singbox must not emit wireguard outbound: %#v", ob)
		}
	}
	if !seenVision || !seenHy2 {
		t.Errorf("singbox missing expected outbounds: vision=%v hy2=%v", seenVision, seenHy2)
	}
	for _, ob := range doc.Outbounds {
		typ, _ := ob["type"].(string)
		if typ != "selector" && typ != "urltest" {
			continue
		}
		refs, _ := ob["outbounds"].([]any)
		for _, r := range refs {
			rt, _ := r.(string)
			if _, ok := tags[rt]; !ok {
				t.Errorf("singbox %s %q references unknown outbound %q", typ, ob["tag"], rt)
			}
		}
	}
	finalTag, _ := doc.Route["final"].(string)
	if _, ok := tags[finalTag]; !ok {
		t.Errorf("singbox route.final references unknown outbound %q", finalTag)
	}
	dnsFinal, _ := doc.DNS["final"].(string)
	if dnsFinal == "" {
		t.Errorf("singbox dns.final is empty")
	}
	if servers, _ := doc.DNS["servers"].([]any); len(servers) == 0 {
		t.Errorf("singbox dns.servers is empty")
	} else if s0, ok := servers[0].(map[string]any); ok {
		if d, _ := s0["detour"].(string); d != "" {
			if _, ok := tags[d]; !ok {
				t.Errorf("singbox dns.servers[0].detour references unknown outbound %q", d)
			}
		}
	}
}

func validateXrayStructural(t *testing.T, raw []byte, wantPin string) {
	t.Helper()
	var doc struct {
		Log       map[string]any   `json:"log"`
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Routing   struct {
			DomainStrategy string           `json:"domainStrategy"`
			Rules          []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("xray json unmarshal: %v", err)
	}
	if doc.Log["loglevel"] == "" {
		t.Errorf("xray missing log.loglevel")
	}
	if len(doc.Inbounds) != 1 || doc.Inbounds[0]["protocol"] != "socks" || doc.Inbounds[0]["listen"] != "127.0.0.1" {
		t.Errorf("xray expected single loopback socks inbound, got %#v", doc.Inbounds)
	}
	inTags := map[string]bool{}
	for _, in := range doc.Inbounds {
		tag, _ := in["tag"].(string)
		inTags[tag] = true
	}
	outTags := map[string]bool{}
	var seenVision, seenXHTTP, seenHy2, seenDirect bool
	for _, ob := range doc.Outbounds {
		tag, _ := ob["tag"].(string)
		proto, _ := ob["protocol"].(string)
		if tag == "" || proto == "" {
			t.Errorf("xray outbound missing tag or protocol: %#v", ob)
			continue
		}
		if outTags[tag] {
			t.Errorf("xray duplicate outbound tag %q", tag)
		}
		outTags[tag] = true
		switch proto {
		case "freedom":
			seenDirect = true
		case "vless":
			stream, _ := ob["streamSettings"].(map[string]any)
			switch stream["network"] {
			case "tcp":
				seenVision = true
			case "xhttp":
				xh, _ := stream["xhttpSettings"].(map[string]any)
				if xh["path"] == "" || xh["mode"] == "" {
					t.Errorf("xray xhttp missing path/mode: %#v", xh)
				}
				seenXHTTP = true
			default:
				t.Errorf("xray unexpected vless network %q", stream["network"])
			}
		case "hysteria":
			stream, _ := ob["streamSettings"].(map[string]any)
			tls, _ := stream["tlsSettings"].(map[string]any)
			if tls["pinnedPeerCertSha256"] != wantPin {
				t.Errorf("xray hysteria pinnedPeerCertSha256 = %v, want %q", tls["pinnedPeerCertSha256"], wantPin)
			}
			seenHy2 = true
		case "wireguard":
			t.Errorf("xray must not emit wireguard outbound: %#v", ob)
		default:
			t.Errorf("xray unexpected outbound protocol %q", proto)
		}
	}
	if !seenVision || !seenXHTTP || !seenHy2 || !seenDirect {
		t.Errorf("xray missing outbounds: vision=%v xhttp=%v hy2=%v direct=%v", seenVision, seenXHTTP, seenHy2, seenDirect)
	}
	if doc.Routing.DomainStrategy == "" || len(doc.Routing.Rules) == 0 {
		t.Errorf("xray missing routing domainStrategy or rules")
	}
	for i, r := range doc.Routing.Rules {
		ot, _ := r["outboundTag"].(string)
		if !outTags[ot] {
			t.Errorf("xray routing.rules[%d].outboundTag %q not defined", i, ot)
		}
		if its, ok := r["inboundTag"].([]any); ok {
			for _, it := range its {
				s, _ := it.(string)
				if !inTags[s] {
					t.Errorf("xray routing.rules[%d].inboundTag %q not defined", i, s)
				}
			}
		}
	}
}

// validateClashStructural parses the indented YAML subset emitted by
// core/compile without external dependencies and verifies required keys,
// quoting, protocol fields, and cross-references.
func validateClashStructural(t *testing.T, raw []byte, wantPin string) {
	t.Helper()
	doc, err := parseSimpleYAML(string(raw))
	if err != nil {
		t.Fatalf("clash yaml parse: %v\n%s", err, raw)
	}
	root, ok := doc.(map[string]any)
	if !ok {
		t.Fatalf("clash root is %T, want mapping", doc)
	}
	for _, key := range []string{"mixed-port", "allow-lan", "mode", "log-level", "dns", "proxies", "proxy-groups", "rules"} {
		if _, exists := root[key]; !exists {
			t.Errorf("clash missing top-level key %q", key)
		}
	}
	if root["mode"] != "rule" {
		t.Errorf("clash mode = %v, want rule", root["mode"])
	}
	if root["allow-lan"] != "false" {
		t.Errorf("clash allow-lan = %v, want false", root["allow-lan"])
	}
	if port, err := strconv.Atoi(fmt.Sprint(root["mixed-port"])); err != nil || port <= 0 || port > 65535 {
		t.Errorf("clash invalid mixed-port: %v", root["mixed-port"])
	}
	dnsMap, ok := root["dns"].(map[string]any)
	if !ok || dnsMap["enable"] != "true" {
		t.Errorf("clash invalid dns section: %#v", root["dns"])
	}
	if ns, ok := dnsMap["nameserver"].([]any); !ok || len(ns) == 0 {
		t.Errorf("clash missing dns.nameserver: %#v", dnsMap["nameserver"])
	}

	proxies, ok := root["proxies"].([]any)
	if !ok || len(proxies) != 5 {
		t.Fatalf("clash expected 5 proxies, got %#v", root["proxies"])
	}
	proxyNames := map[string]bool{}
	var seenVision, seenSU, seenPU, seenHy2, seenAWG bool
	for i, item := range proxies {
		pm, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("clash proxies[%d] is %T, want mapping", i, item)
		}
		for k := range pm {
			if strings.EqualFold(k, "skip-cert-verify") || strings.EqualFold(k, "allowInsecure") || strings.EqualFold(k, "insecure") {
				t.Errorf("clash proxies[%d] forbidden insecure key %q", i, k)
			}
		}
		name, _ := pm["name"].(string)
		typ, _ := pm["type"].(string)
		if name == "" || typ == "" {
			t.Errorf("clash proxies[%d] missing name or type: %#v", i, pm)
			continue
		}
		if proxyNames[name] {
			t.Errorf("clash duplicate proxy name %q", name)
		}
		proxyNames[name] = true
		if port, err := strconv.Atoi(fmt.Sprint(pm["port"])); err != nil || port <= 0 || port > 65535 {
			t.Errorf("clash proxy %q invalid port %v", name, pm["port"])
		}
		switch typ {
		case "vless":
			if pm["uuid"] == "" || pm["tls"] != "true" || pm["udp"] != "true" {
				t.Errorf("clash vless %q missing uuid/tls/udp: %#v", name, pm)
			}
			ro, ok := pm["reality-opts"].(map[string]any)
			if !ok || ro["public-key"] == "" || ro["short-id"] == "" {
				t.Errorf("clash vless %q missing reality-opts: %#v", name, pm["reality-opts"])
			}
			switch pm["network"] {
			case "tcp":
				if pm["flow"] != compile.DefaultFlow {
					t.Errorf("clash vless tcp %q unexpected flow %v", name, pm["flow"])
				}
				seenVision = true
			case "xhttp":
				xo, ok := pm["xhttp-opts"].(map[string]any)
				if !ok || xo["path"] == "" {
					t.Errorf("clash vless xhttp %q missing xhttp-opts.path: %#v", name, pm["xhttp-opts"])
				}
				switch xo["mode"] {
				case "stream-up":
					seenSU = true
				case "packet-up":
					seenPU = true
				default:
					t.Errorf("clash vless xhttp %q unexpected mode %v", name, xo["mode"])
				}
			default:
				t.Errorf("clash vless %q unexpected network %v", name, pm["network"])
			}
		case "hysteria2":
			if pm["password"] == "" || pm["fingerprint"] != wantPin {
				t.Errorf("clash hysteria2 %q missing password or wrong fingerprint: %#v", name, pm)
			}
			alpn, ok := pm["alpn"].([]any)
			if !ok || len(alpn) != 1 || alpn[0] != "h3" {
				t.Errorf("clash hysteria2 %q expected alpn [h3], got %#v", name, pm["alpn"])
			}
			seenHy2 = true
		case "wireguard":
			if b, err := base64.StdEncoding.DecodeString(fmt.Sprint(pm["public-key"])); err != nil || len(b) != 32 {
				t.Errorf("clash wireguard %q invalid public-key: %v", name, pm["public-key"])
			}
			if b, err := base64.StdEncoding.DecodeString(fmt.Sprint(pm["private-key"])); err != nil || len(b) != 32 {
				t.Errorf("clash wireguard %q invalid private-key: %v", name, pm["private-key"])
			}
			if _, err := netip.ParseAddr(fmt.Sprint(pm["ip"])); err != nil {
				t.Errorf("clash wireguard %q invalid ip: %v", name, pm["ip"])
			}
			if _, err := netip.ParseAddr(fmt.Sprint(pm["ipv6"])); err != nil {
				t.Errorf("clash wireguard %q invalid ipv6: %v", name, pm["ipv6"])
			}
			opts, ok := pm["amnezia-wg-option"].(map[string]any)
			if !ok {
				t.Errorf("clash wireguard %q missing amnezia-wg-option", name)
			} else {
				for _, okKey := range []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"} {
					if _, err := strconv.ParseUint(fmt.Sprint(opts[okKey]), 10, 32); err != nil {
						t.Errorf("clash wireguard %q invalid amnezia-wg-option.%s: %v", name, okKey, opts[okKey])
					}
				}
			}
			seenAWG = true
		default:
			t.Errorf("clash proxy %q unexpected type %q", name, typ)
		}
	}
	if !seenVision || !seenSU || !seenPU || !seenHy2 || !seenAWG {
		t.Errorf("clash missing proxy kinds: vision=%v stream-up=%v packet-up=%v hy2=%v awg=%v", seenVision, seenSU, seenPU, seenHy2, seenAWG)
	}

	groups, ok := root["proxy-groups"].([]any)
	if !ok || len(groups) == 0 {
		t.Fatalf("clash missing proxy-groups: %#v", root["proxy-groups"])
	}
	groupNames := map[string]bool{}
	for _, g := range groups {
		gm, ok := g.(map[string]any)
		if !ok {
			t.Fatalf("clash proxy-group is %T, want mapping", g)
		}
		name, _ := gm["name"].(string)
		if name == "" {
			t.Errorf("clash proxy-group missing name")
		}
		groupNames[name] = true
	}
	for _, g := range groups {
		gm := g.(map[string]any)
		refs, ok := gm["proxies"].([]any)
		if !ok || len(refs) == 0 {
			t.Errorf("clash proxy-group %q has no proxies", gm["name"])
			continue
		}
		for _, r := range refs {
			rs := fmt.Sprint(r)
			if !proxyNames[rs] && !groupNames[rs] && rs != "DIRECT" && rs != "REJECT" {
				t.Errorf("clash proxy-group %q references unknown proxy/group %q", gm["name"], rs)
			}
		}
	}
	rules, ok := root["rules"].([]any)
	if !ok || len(rules) == 0 {
		t.Fatalf("clash missing rules: %#v", root["rules"])
	}
	for _, r := range rules {
		rs := fmt.Sprint(r)
		parts := strings.Split(rs, ",")
		if parts[0] == "MATCH" {
			if len(parts) != 2 || (!groupNames[parts[1]] && !proxyNames[parts[1]] && parts[1] != "DIRECT" && parts[1] != "REJECT") {
				t.Errorf("clash invalid MATCH rule %q", rs)
			}
		}
	}
}

func validateAWGStructural(t *testing.T, raw []byte, expectObfs bool) {
	t.Helper()
	sections := map[string]map[string]string{}
	cur := ""
	for lineNo, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			cur = line
			if _, exists := sections[cur]; exists {
				t.Errorf("awg line %d: duplicate section %s", lineNo+1, cur)
			}
			sections[cur] = map[string]string{}
			continue
		}
		if cur == "" {
			t.Errorf("awg line %d: key outside section: %q", lineNo+1, line)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Errorf("awg line %d: expected key = value, got %q", lineNo+1, line)
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if _, dup := sections[cur][k]; dup {
			t.Errorf("awg line %d: duplicate key %q in %s", lineNo+1, k, cur)
		}
		sections[cur][k] = v
	}
	iface := sections["[Interface]"]
	peer := sections["[Peer]"]
	if iface == nil || peer == nil {
		t.Fatalf("awg missing [Interface] or [Peer] section: %#v", sections)
	}
	if b, err := base64.StdEncoding.DecodeString(iface["PrivateKey"]); err != nil || len(b) != 32 {
		t.Errorf("awg invalid PrivateKey %q: %v", iface["PrivateKey"], err)
	}
	for _, a := range strings.Split(iface["Address"], ",") {
		if _, err := netip.ParsePrefix(strings.TrimSpace(a)); err != nil {
			t.Errorf("awg invalid Address prefix %q: %v", a, err)
		}
	}
	if dns := iface["DNS"]; dns != "" {
		for _, a := range strings.Split(dns, ",") {
			if _, err := netip.ParseAddr(strings.TrimSpace(a)); err != nil {
				t.Errorf("awg invalid DNS address %q: %v", a, err)
			}
		}
	}
	if mtuStr := iface["MTU"]; mtuStr != "" {
		mtu, err := strconv.Atoi(mtuStr)
		if err != nil || mtu < 1280 || mtu > 1500 {
			t.Errorf("awg invalid MTU %q", mtuStr)
		}
	}
	obfsKeys := []string{"Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"}
	if expectObfs {
		for _, k := range obfsKeys {
			if _, err := strconv.ParseUint(iface[k], 10, 32); err != nil {
				t.Errorf("awg missing/invalid %s=%q", k, iface[k])
			}
		}
		jmin, _ := strconv.Atoi(iface["Jmin"])
		jmax, _ := strconv.Atoi(iface["Jmax"])
		if jmin > jmax {
			t.Errorf("awg Jmin (%d) > Jmax (%d)", jmin, jmax)
		}
	} else {
		for _, k := range obfsKeys {
			if _, has := iface[k]; has {
				t.Errorf("awg unexpected obfs key %s in minimal config", k)
			}
		}
	}
	if b, err := base64.StdEncoding.DecodeString(peer["PublicKey"]); err != nil || len(b) != 32 {
		t.Errorf("awg invalid PublicKey %q: %v", peer["PublicKey"], err)
	}
	for _, p := range strings.Split(peer["AllowedIPs"], ",") {
		if _, err := netip.ParsePrefix(strings.TrimSpace(p)); err != nil {
			t.Errorf("awg invalid AllowedIPs prefix %q: %v", p, err)
		}
	}
	if _, err := netip.ParseAddrPort(peer["Endpoint"]); err != nil {
		t.Errorf("awg invalid Endpoint %q: %v", peer["Endpoint"], err)
	}
	if ka, err := strconv.Atoi(peer["PersistentKeepalive"]); err != nil || ka <= 0 {
		t.Errorf("awg invalid PersistentKeepalive %q", peer["PersistentKeepalive"])
	}
}

// errAWGCheckUnavailable marks an environment that cannot load an AmneziaWG
// interface without privileges (no unshare, ip, awg, or amneziawg module).
var errAWGCheckUnavailable = errors.New("no unprivileged AmneziaWG interface support")

// wgQuickOnlyKeys are wg-quick directives that `awg setconf` does not accept;
// awg-quick strips them with sudo, so the check removes them itself.
var wgQuickOnlyKeys = map[string]bool{
	"address": true, "dns": true, "mtu": true, "table": true, "saveconfig": true,
	"preup": true, "postup": true, "predown": true, "postdown": true,
}

// stripWGQuickKeys returns the config without wg-quick-only lines, leaving the
// content `awg setconf` consumes unchanged.
func stripWGQuickKeys(raw []byte) []byte {
	var out bytes.Buffer
	for _, line := range strings.Split(string(raw), "\n") {
		if k, _, ok := strings.Cut(line, "="); ok && wgQuickOnlyKeys[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// runAWGSetconfCheck loads the wg-quick-stripped config into a fresh
// amneziawg interface inside an unprivileged user and network namespace, so
// the real `awg setconf` parser runs without sudo or host network changes.
func runAWGSetconfCheck(t *testing.T, raw []byte) error {
	t.Helper()
	awgBin := os.Getenv("MESHVPN_AWG")
	if awgBin == "" {
		p, err := exec.LookPath("awg")
		if err != nil {
			return fmt.Errorf("%w: awg not found", errAWGCheckUnavailable)
		}
		awgBin = p
	}
	for _, tool := range []string{"unshare", "ip"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%w: %s not found", errAWGCheckUnavailable, tool)
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "awg-stripped.conf")
	if err := os.WriteFile(cfgPath, stripWGQuickKeys(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	const iface = "awgcheck0"
	const script = `ip link add "$1" type amneziawg || exit 42
"$3" setconf "$1" "$2"`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", "-rn", "sh", "-c", script, "sh", iface, cfgPath, awgBin) //nolint:gosec // fixed argv
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 42 {
			return fmt.Errorf("%w: amneziawg link type: %s", errAWGCheckUnavailable, msg)
		}
		if strings.Contains(msg, "unshare failed:") {
			return fmt.Errorf("%w: unshare unavailable: %s", errAWGCheckUnavailable, msg)
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

// --- minimal strict indentation-based YAML parser (stdlib only) ---

type yamlLine struct {
	indent int
	text   string
	num    int
}

func parseSimpleYAML(src string) (any, error) {
	var lines []yamlLine
	for i, raw := range strings.Split(src, "\n") {
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		if indent < len(raw) && raw[indent] == '\t' {
			return nil, fmt.Errorf("line %d: tab indentation forbidden in YAML", i+1)
		}
		lines = append(lines, yamlLine{indent: indent, text: strings.TrimRight(raw[indent:], " \r"), num: i + 1})
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty YAML document")
	}
	val, next, err := parseYAMLNode(lines, 0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if next != len(lines) {
		return nil, fmt.Errorf("line %d: unexpected trailing content %q", lines[next].num, lines[next].text)
	}
	return val, nil
}

func parseYAMLNode(lines []yamlLine, idx, indent int) (any, int, error) {
	if strings.HasPrefix(lines[idx].text, "- ") || lines[idx].text == "-" {
		return parseYAMLSeq(lines, idx, indent)
	}
	return parseYAMLMap(lines, idx, indent)
}

func parseYAMLMap(lines []yamlLine, idx, indent int) (map[string]any, int, error) {
	m := map[string]any{}
	for idx < len(lines) && lines[idx].indent == indent {
		l := lines[idx]
		if strings.HasPrefix(l.text, "- ") || l.text == "-" {
			break
		}
		key, valStr, ok := splitYAMLKV(l.text)
		if !ok {
			return nil, idx, fmt.Errorf("line %d: expected key: value, got %q", l.num, l.text)
		}
		if _, dup := m[key]; dup {
			return nil, idx, fmt.Errorf("line %d: duplicate key %q", l.num, key)
		}
		idx++
		if valStr == "" {
			if idx < len(lines) && lines[idx].indent > indent {
				child, next, err := parseYAMLNode(lines, idx, lines[idx].indent)
				if err != nil {
					return nil, next, err
				}
				m[key] = child
				idx = next
			} else {
				m[key] = nil
			}
			continue
		}
		v, err := parseYAMLScalar(valStr, l.num)
		if err != nil {
			return nil, idx, err
		}
		m[key] = v
	}
	return m, idx, nil
}

func parseYAMLSeq(lines []yamlLine, idx, indent int) ([]any, int, error) {
	var seq []any
	for idx < len(lines) && lines[idx].indent == indent {
		l := lines[idx]
		if !strings.HasPrefix(l.text, "- ") && l.text != "-" {
			break
		}
		rest := ""
		if len(l.text) > 1 {
			rest = strings.TrimSpace(l.text[1:])
		}
		idx++
		if rest == "" {
			if idx < len(lines) && lines[idx].indent > indent {
				child, next, err := parseYAMLNode(lines, idx, lines[idx].indent)
				if err != nil {
					return nil, next, err
				}
				seq = append(seq, child)
				idx = next
			} else {
				seq = append(seq, nil)
			}
			continue
		}
		if key, valStr, ok := splitYAMLKV(rest); ok {
			item := map[string]any{}
			if valStr == "" {
				if idx < len(lines) && lines[idx].indent > indent+2 {
					child, next, err := parseYAMLNode(lines, idx, lines[idx].indent)
					if err != nil {
						return nil, next, err
					}
					item[key] = child
					idx = next
				} else {
					item[key] = nil
				}
			} else {
				v, err := parseYAMLScalar(valStr, l.num)
				if err != nil {
					return nil, idx, err
				}
				item[key] = v
			}
			if idx < len(lines) && lines[idx].indent > indent {
				more, next, err := parseYAMLMap(lines, idx, lines[idx].indent)
				if err != nil {
					return nil, next, err
				}
				for k, v := range more {
					if _, dup := item[k]; dup {
						return nil, next, fmt.Errorf("line %d: duplicate key %q", l.num, k)
					}
					item[k] = v
				}
				idx = next
			}
			seq = append(seq, item)
			continue
		}
		v, err := parseYAMLScalar(rest, l.num)
		if err != nil {
			return nil, idx, err
		}
		seq = append(seq, v)
	}
	return seq, idx, nil
}

func splitYAMLKV(s string) (key, val string, ok bool) {
	if strings.HasPrefix(s, `"`) {
		end := -1
		escaped := false
		for i := 1; i < len(s); i++ {
			if escaped {
				escaped = false
				continue
			}
			if s[i] == '\\' {
				escaped = true
				continue
			}
			if s[i] == '"' {
				end = i
				break
			}
		}
		if end == -1 || end+1 >= len(s) || s[end+1] != ':' {
			return "", "", false
		}
		if end+2 < len(s) && s[end+2] != ' ' {
			return "", "", false
		}
		var unq string
		if err := json.Unmarshal([]byte(s[:end+1]), &unq); err != nil {
			return "", "", false
		}
		return unq, strings.TrimSpace(s[end+2:]), true
	}
	idx := strings.Index(s, ":")
	if idx <= 0 {
		return "", "", false
	}
	if idx+1 < len(s) && s[idx+1] != ' ' {
		return "", "", false
	}
	return s[:idx], strings.TrimSpace(s[idx+1:]), true
}

func parseYAMLScalar(s string, lineNo int) (any, error) {
	if s == "[]" {
		return []any{}, nil
	}
	if strings.HasPrefix(s, `"`) {
		var out string
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return nil, fmt.Errorf("line %d: invalid double-quoted YAML scalar %q: %w", lineNo, s, err)
		}
		return out, nil
	}
	return s, nil
}
