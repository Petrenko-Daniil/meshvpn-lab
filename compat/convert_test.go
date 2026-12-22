package compat_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/lab/compat"
)

func sampleSubscription(t *testing.T) *compile.Subscription {
	t.Helper()
	nodeRef := []byte{0x01, 0x02, 0x03, 0x04}
	pbk := make([]byte, 32)
	for i := range pbk {
		pbk[i] = byte(i + 1)
	}
	sid := []byte{0x0a, 0x0b}
	pin := make([]byte, 32)
	spki := make([]byte, 48)
	for i := range pin {
		pin[i] = byte(0x80 + i)
	}
	for i := range spki {
		spki[i] = byte(0x40 + i)
	}

	view := &bundle.ClientView{
		Version:  1,
		DeviceID: []byte("dev-compat-unit"),
		Nodes:    []bundle.LogicalNode{{Ref: nodeRef, Region: "EU"}},
		Entries: []bundle.EntryPoint{
			{
				Ref:     []byte{0x10},
				Node:    nodeRef,
				Address: netip.MustParseAddr("127.0.0.1").AsSlice(),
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
				Address: netip.MustParseAddr("127.0.0.1").AsSlice(),
				Port:    2443,
				Transport: bundle.Transport{
					Protocol: compile.ProtoVLESS,
					Params: map[string]bundle.Scalar{
						compile.ParamSecurity: bundle.Text("reality"),
						compile.ParamNetwork:  bundle.Text("xhttp"),
						compile.ParamSNI:      bundle.Text("xhttp.example"),
						compile.ParamPath:     bundle.Text("/xh"),
						compile.ParamMode:     bundle.Text("packet-up"),
						compile.ParamPBK:      bundle.Bytes(pbk),
						compile.ParamSID:      bundle.Bytes(sid),
					},
				},
			},
			{
				Ref:     []byte{0x12},
				Node:    nodeRef,
				Address: netip.MustParseAddr("127.0.0.1").AsSlice(),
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
		},
	}
	creds := &bundle.DeviceCreds{
		Version:  1,
		DeviceID: view.DeviceID,
		Creds: []bundle.NodeCred{
			{Target: []byte{0x10}, User: "u1:0", Secret: make([]byte, 16)},
			{Target: []byte{0x11}, User: "u1:0", Secret: make([]byte, 16)},
			{Target: []byte{0x12}, User: "u1:0", Secret: []byte("hy2-unit-secret")},
		},
	}
	sub, err := compile.Subscribe(view, creds)
	if err != nil {
		t.Fatalf("compile.Subscribe: %v", err)
	}
	return sub
}

func TestConvertersWithCompileSubscribe(t *testing.T) {
	sub := sampleSubscription(t)
	if len(sub.Links) != 3 {
		t.Fatalf("got %d links, want 3", len(sub.Links))
	}

	var seenXray []string
	var hy2Link string
	for _, l := range sub.Links {
		xo, err := compat.LinkToXrayOutbound(l)
		if err != nil {
			t.Fatalf("LinkToXrayOutbound(%q): %v", l, err)
		}
		seenXray = append(seenXray, xo.Transport)
		cfgBytes, err := compat.BuildXrayConfig(10801, xo.Outbound)
		if err != nil {
			t.Fatalf("BuildXrayConfig(%s): %v", xo.Transport, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(cfgBytes, &doc); err != nil {
			t.Fatalf("unmarshal xray cfg: %v", err)
		}
		if xo.Transport == "hysteria2" {
			hy2Link = l
		}
	}
	wantTransports := []string{"reality-vision", "xhttp-packet-up", "hysteria2"}
	for i, want := range wantTransports {
		if seenXray[i] != want {
			t.Fatalf("xray transport[%d] = %q, want %q", i, seenXray[i], want)
		}
	}

	// Verify sing-box profile adaptation replaces tun with mixed and drops ip_is_private bypass.
	obs, err := compat.SingBoxProxyOutbounds(sub.SingBox)
	if err != nil {
		t.Fatalf("SingBoxProxyOutbounds: %v", err)
	}
	if len(obs) != 2 {
		t.Fatalf("got %d sing-box proxy outbounds, want 2 (vision + hy2)", len(obs))
	}
	adapted, err := compat.AdaptSingBoxProfile(sub.SingBox, 10802, obs[0].Tag)
	if err != nil {
		t.Fatalf("AdaptSingBoxProfile: %v", err)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal(adapted, &sbDoc); err != nil {
		t.Fatalf("unmarshal adapted sing-box: %v", err)
	}
	inbounds := sbDoc["inbounds"].([]any)
	if len(inbounds) != 1 || inbounds[0].(map[string]any)["type"] != "mixed" {
		t.Fatalf("adapted inbounds = %#v, want single mixed inbound", inbounds)
	}
	route := sbDoc["route"].(map[string]any)
	if route["final"] != obs[0].Tag {
		t.Fatalf("adapted route.final = %v, want %q", route["final"], obs[0].Tag)
	}
	for _, r := range route["rules"].([]any) {
		if _, hasPriv := r.(map[string]any)["ip_is_private"]; hasPriv {
			t.Fatalf("adapted route still has ip_is_private rule: %#v", r)
		}
	}

	// Verify xhttp negative injection contains xhttp transport.
	negXHTTP, err := compat.InjectSingBoxXHTTPOutbound(sub.SingBox, 10803)
	if err != nil {
		t.Fatalf("InjectSingBoxXHTTPOutbound: %v", err)
	}
	if !strings.Contains(string(negXHTTP), `"xhttp"`) {
		t.Fatalf("InjectSingBoxXHTTPOutbound missing xhttp transport")
	}

	// Verify Xray profile extraction and adaptation.
	xObs, err := compat.XrayProxyOutbounds(sub.Xray)
	if err != nil {
		t.Fatalf("XrayProxyOutbounds: %v", err)
	}
	if len(xObs) != 3 {
		t.Fatalf("got %d xray proxy outbounds, want 3: %+v", len(xObs), xObs)
	}
	xAdapted, err := compat.AdaptXrayProfile(sub.Xray, 10805, xObs[0].Tag)
	if err != nil {
		t.Fatalf("AdaptXrayProfile: %v", err)
	}
	if strings.Contains(string(xAdapted), "geoip:private") {
		t.Fatalf("AdaptXrayProfile left geoip:private rule:\n%s", xAdapted)
	}
	var xDoc map[string]any
	if err := json.Unmarshal(xAdapted, &xDoc); err != nil {
		t.Fatalf("unmarshal adapted xray: %v", err)
	}
	xIn := xDoc["inbounds"].([]any)[0].(map[string]any)
	if gotPort := int(xIn["port"].(float64)); gotPort != 10805 {
		t.Fatalf("adapted xray port = %d, want 10805", gotPort)
	}

	// Verify Hysteria2 CLI config conversion & wrong-pin helper.
	hyCfg, err := compat.Hy2LinkToConfig(hy2Link, 10804)
	if err != nil {
		t.Fatalf("Hy2LinkToConfig: %v", err)
	}
	if !strings.Contains(string(hyCfg), "127.0.0.1:10804") {
		t.Fatalf("Hy2LinkToConfig missing socks5 listen: %s", hyCfg)
	}
	hyCfgCA, err := compat.Hy2LinkToConfig(hy2Link, 10804, "/tmp/test-ca.crt")
	if err != nil {
		t.Fatalf("Hy2LinkToConfig with ca: %v", err)
	}
	if !strings.Contains(string(hyCfgCA), `"/tmp/test-ca.crt"`) || strings.Contains(strings.ToLower(string(hyCfgCA)), "insecure") {
		t.Fatalf("Hy2LinkToConfig with ca unexpected output: %s", hyCfgCA)
	}
	badHy2, err := compat.WithWrongPinSHA256(hy2Link)
	if err != nil {
		t.Fatalf("WithWrongPinSHA256: %v", err)
	}
	if badHy2 == hy2Link || !strings.Contains(badHy2, strings.Repeat("0", 64)) {
		t.Fatalf("WithWrongPinSHA256 unexpected output: %q", badHy2)
	}
	if _, err := compat.Hy2LinkToConfig(strings.Replace(hy2Link, "/?", "/?insecure=1&", 1), 10804); err == nil {
		t.Fatal("Hy2LinkToConfig must reject insecure=1")
	}

	// Verify Clash proxy extraction, adaptation, and wrong fingerprint mutation.
	cProxies, err := compat.ClashProxyList(sub.Clash)
	if err != nil {
		t.Fatalf("ClashProxyList: %v", err)
	}
	if len(cProxies) != 3 {
		t.Fatalf("got %d clash proxies, want 3: %+v", len(cProxies), cProxies)
	}
	wantClash := []string{"reality-vision", "xhttp-packet-up", "hysteria2"}
	for i, want := range wantClash {
		if cProxies[i].Transport != want {
			t.Fatalf("clash proxy[%d].Transport = %q, want %q", i, cProxies[i].Transport, want)
		}
	}
	cAdapted, err := compat.AdaptClashProfile(sub.Clash, 17890, cProxies[1].Name)
	if err != nil {
		t.Fatalf("AdaptClashProfile: %v", err)
	}
	if !strings.Contains(string(cAdapted), "mixed-port: 17890") || !strings.Contains(string(cAdapted), "MATCH,"+cProxies[1].Name) {
		t.Fatalf("AdaptClashProfile unexpected output:\n%s", cAdapted)
	}
	cWrongPin, err := compat.WithClashWrongFingerprint(cAdapted)
	if err != nil {
		t.Fatalf("WithClashWrongFingerprint: %v", err)
	}
	if !strings.Contains(string(cWrongPin), strings.Repeat("0", 64)) {
		t.Fatalf("WithClashWrongFingerprint missing zeroed fingerprint:\n%s", cWrongPin)
	}
}

func TestAWGConfToMeshboxConfig(t *testing.T) {
	raw := []byte(`[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.77.0.2/32, fd00::2/128
MTU = 1380
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 30
H1 = 11
H2 = 22
H3 = 33
H4 = 44

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:51820
PersistentKeepalive = 25
`)
	cfgRaw, err := compat.AWGConfToMeshboxConfig(raw, 10888)
	if err != nil {
		t.Fatalf("AWGConfToMeshboxConfig: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(cfgRaw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	eps := doc["endpoints"].([]any)
	ep := eps[0].(map[string]any)
	if ep["type"] != "wireguard" || ep["system"] != false || ep["h1"] != "11" {
		t.Fatalf("unexpected endpoint: %#v", ep)
	}
	if int(ep["jc"].(float64)) != 4 || int(ep["mtu"].(float64)) != 1380 {
		t.Fatalf("unexpected obfs/mtu: %#v", ep)
	}
	peers := ep["peers"].([]any)
	p := peers[0].(map[string]any)
	if p["address"] != "127.0.0.1" || int(p["port"].(float64)) != 51820 {
		t.Fatalf("unexpected peer: %#v", p)
	}
}

func TestWriteReport(t *testing.T) {
	dir := t.TempDir()
	rep := compat.MatrixReport{
		NodeID: "abcd",
		Results: []compat.MatrixResult{
			{Core: "xray", CoreVersion: "v26.11.9", Transport: "reality-vision", Format: "links", Status: compat.StatusPass, DurationMS: 42},
		},
	}
	p, err := compat.WriteReport(dir, rep)
	if err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	if filepath.Dir(p) != dir {
		t.Fatalf("report path %q not inside %q", p, dir)
	}
	raw, err := os.ReadFile(p) //nolint:gosec // test temp file
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var got compat.MatrixReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if len(got.Results) != 1 || got.Results[0].Status != compat.StatusPass {
		t.Fatalf("unexpected report content: %+v", got)
	}
	if sum := compat.FormatReportTable(got); !strings.Contains(sum, "reality-vision") {
		t.Fatalf("FormatReportTable missing entry:\n%s", sum)
	}
	_ = sha256.Size
}
