package compat_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/lab/compat"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
)

const (
	pinnedXrayVersion     = "v26.11.9"
	pinnedSingBoxVersion  = "v1.14.9"
	pinnedHysteriaVersion = "v2.14.1"
	pinnedMihomoVersion   = "v1.19.35"
)

func TestCompatMatrix(t *testing.T) {
	if os.Getenv("MESHVPN_COMPAT") != "1" {
		t.Skip("set MESHVPN_COMPAT=1 (or run `make test-compat`) to run live third-party client compatibility tests")
	}
	feats := meshbox.CompiledFeatures()
	if !feats.UTLS || !feats.QUIC || !feats.XHTTP {
		t.Skipf("requires -tags with_utls,with_quic,with_xhttp (got %+v)", feats)
	}

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generate_204":
			w.WriteHeader(http.StatusNoContent)
		case "/hold":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "x")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		default:
			_, _ = io.WriteString(w, "compat-ok\n")
		}
	}))
	t.Cleanup(targetSrv.Close)
	targetAddr := netip.MustParseAddrPort(targetSrv.Listener.Addr().String())
	awgTargetURL := fmt.Sprintf("http://100.64.0.10:%d", targetAddr.Port())

	const realitySNI = "reality.example"
	camoDest := startRealityCamouflage(t, realitySNI)

	// Build an in-process meshbox server driven by core/compile + server/engine,
	// redirecting ProbeSink traffic to targetAddr so loopback probes are not
	// blocked by meshbox's egress guard.
	env := setupCompatNode(t, realitySNI, camoDest, targetAddr)
	defer func() { _ = env.eng.Close() }()

	// Resolve cached core binaries (never downloads in test).
	xrayBin := resolveCoreBinary("MESHVPN_XRAY", "xray-"+pinnedXrayVersion, "xray")
	sbBin := resolveCoreBinary("MESHVPN_SINGBOX", "sing-box-"+pinnedSingBoxVersion, "sing-box")
	hy2Bin := resolveCoreBinary("MESHVPN_HYSTERIA", "hysteria-"+pinnedHysteriaVersion, "hysteria")
	mihomoBin := resolveCoreBinary("MESHVPN_MIHOMO", "mihomo-"+pinnedMihomoVersion, "mihomo")

	if xrayBin == "" && sbBin == "" && hy2Bin == "" && mihomoBin == "" {
		t.Skip("no cached third-party core binaries found; run lab/compat/fetch-*.sh or `make test-compat`")
	}

	report := compat.MatrixReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		NodeID:      hex.EncodeToString(env.nodeID),
	}
	var expectedFailures []string
	record := func(res compat.MatrixResult, mustPass bool) {
		report.Results = append(report.Results, res)
		if mustPass && res.Status == compat.StatusFail {
			expectedFailures = append(expectedFailures, fmt.Sprintf("%s/%s: %s", res.Core, res.Transport, res.Reason))
		}
	}

	// 1. Xray-core cells (from compile.Subscribe Links -> Xray JSON).
	if xrayBin == "" {
		record(compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "all", Format: "links",
			Status: compat.StatusSkipped, Reason: "xray binary unavailable in cache",
		}, false)
	} else {
		var hy2Link string
		for _, link := range env.sub.Links {
			xo, err := compat.LinkToXrayOutbound(link)
			if err != nil {
				record(compat.MatrixResult{
					Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "parse", Format: "links",
					Status: compat.StatusFail, Reason: err.Error(),
				}, true)
				continue
			}
			if xo.Transport == "hysteria2" {
				hy2Link = link
			}
			res := runXrayCell(t, xrayBin, xo, targetSrv.URL)
			record(res, true)
		}
		if hy2Link != "" {
			res := runXrayWrongPinCell(t, xrayBin, hy2Link, targetSrv.URL)
			record(res, true)
		}

		// 1b. Xray-core cells directly from format=xray JSON profile.
		record(runXrayProfileCheck(t, xrayBin, env.sub.Xray, false), true)
		if _, err := os.Stat(filepath.Join(filepath.Dir(xrayBin), "geoip.dat")); err != nil {
			record(compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "profile-check", Format: "xray",
				Status: compat.StatusSkipped, Reason: "geoip.dat not found next to xray binary",
			}, false)
		} else {
			record(runXrayProfileCheck(t, xrayBin, env.sub.Xray, true), true)
		}
		xObs, err := compat.XrayProxyOutbounds(env.sub.Xray)
		if err != nil {
			record(compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "parse", Format: "xray",
				Status: compat.StatusFail, Reason: err.Error(),
			}, true)
		} else {
			for _, ob := range xObs {
				record(runXrayProfileCell(t, xrayBin, env.sub.Xray, ob, targetSrv.URL), true)
			}
		}
	}

	// 2. Upstream sing-box cells (from compile.Subscribe SingBox JSON).
	if sbBin == "" {
		record(compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "all", Format: "singbox",
			Status: compat.StatusSkipped, Reason: "sing-box binary unavailable in cache",
		}, false)
	} else {
		record(runSingBoxStrictCheck(t, sbBin, env.sub.SingBox), true)
		record(runSingBoxXHTTPRejected(t, sbBin, env.sub.SingBox), true)

		obs, err := compat.SingBoxProxyOutbounds(env.sub.SingBox)
		if err != nil {
			record(compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "parse", Format: "singbox",
				Status: compat.StatusFail, Reason: err.Error(),
			}, true)
		} else {
			for _, ob := range obs {
				res := runSingBoxCell(t, sbBin, env.sub.SingBox, ob, targetSrv.URL)
				record(res, true)
			}
		}
	}

	// 3. Hysteria2 CLI cells (from compile.Subscribe hysteria2:// Link).
	if hy2Bin == "" {
		record(compat.MatrixResult{
			Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: "hysteria2", Format: "links",
			Status: compat.StatusSkipped, Reason: "hysteria binary unavailable in cache",
		}, false)
	} else {
		var hy2Links []string
		for _, link := range env.sub.Links {
			if strings.HasPrefix(link, "hysteria2://") {
				hy2Links = append(hy2Links, link)
			}
		}
		if len(hy2Links) == 0 {
			record(compat.MatrixResult{
				Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: "hysteria2", Format: "links",
				Status: compat.StatusFail, Reason: "no hysteria2:// link emitted by Subscribe",
			}, true)
		} else {
			// Upstream Hysteria2 enforces CA verification in addition to
			// pinSHA256 unless insecure=1 is set; MeshVPN never emits insecure=1,
			// so report the unmodified self-signed failure honestly without
			// blocking unrelated regression checks.
			record(runHysteria2Cell(t, hy2Bin, hy2Links[0], targetSrv.URL, "", "hysteria2"), false)
			record(runHysteria2WrongPinCell(t, hy2Bin, hy2Links[0], targetSrv.URL, "", "hysteria2-wrong-pin"), true)
			// With the node's cert supplied via tls.ca (still no insecure=1),
			// verify the emitted URI connects and wrong pinSHA256 is rejected.
			record(runHysteria2Cell(t, hy2Bin, hy2Links[0], targetSrv.URL, env.hy2CertPath, "hysteria2-with-ca"), true)
			record(runHysteria2WrongPinCell(t, hy2Bin, hy2Links[0], targetSrv.URL, env.hy2CertPath, "hysteria2-with-ca-wrong-pin"), true)
		}
	}

	// 4. Clash / mihomo YAML profile (format=clash).
	if mihomoBin == "" {
		record(compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "all", Format: "clash",
			Status: compat.StatusSkipped, Reason: "mihomo binary unavailable (run lab/compat/fetch-mihomo.sh or set MESHVPN_MIHOMO)",
		}, false)
	} else {
		record(runMihomoCheck(t, mihomoBin, env.sub.Clash), true)
		cProxies, err := compat.ClashProxyList(env.sub.Clash)
		if err != nil {
			record(compat.MatrixResult{
				Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "parse", Format: "clash",
				Status: compat.StatusFail, Reason: err.Error(),
			}, true)
		} else {
			var hasHy2 bool
			for _, p := range cProxies {
				probeURL := targetSrv.URL
				if p.Transport == "awg" {
					probeURL = awgTargetURL
				}
				if p.Transport == "hysteria2" {
					hasHy2 = true
				}
				record(runMihomoCell(t, mihomoBin, env.sub.Clash, p, probeURL), true)
			}
			if hasHy2 {
				record(runMihomoWrongPinCell(t, mihomoBin, env.sub.Clash, cProxies, targetSrv.URL), true)
			}
		}
	}

	// 5. AmneziaWG .conf (format=awg).
	record(runAWGSetconfCell(t, env.sub.AWG), true)
	record(runAWGUserspaceCell(t, env.sub.AWG, awgTargetURL), true)

	// 6. Revocation and secret rotation (xray and sing-box).
	runLifecycleChecks(t, xrayBin, sbBin, realitySNI, camoDest, targetSrv.URL, targetAddr.String(), record)

	reportDir := os.Getenv("MESHVPN_COMPAT_REPORT_DIR")
	if reportDir == "" {
		reportDir = t.TempDir()
	}
	reportPath, err := compat.WriteReport(reportDir, report)
	if err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	rawReport, _ := os.ReadFile(reportPath) //nolint:gosec // report written by test
	t.Logf("compat report written to %s\n%s\n%s", reportPath, compat.FormatReportTable(report), string(rawReport))

	if len(expectedFailures) > 0 {
		t.Fatalf("compat failures:\n  %s", strings.Join(expectedFailures, "\n  "))
	}
}

type compatNodeEnv struct {
	nodeID      []byte
	hy2CertPath string
	eng         *srvengine.Adapter
	sub         *compile.Subscription
	st          *compile.State
	sec         compile.IssuerSecrets
	nodeKeys    map[uint64][]byte
	overlay     *compile.Overlay
	sink        *bundle.ProbeSink
	viewIn      compile.ViewInput
	devID1      []byte
	devID2      []byte
	nowSec      int64
	gen         uint64
}

func (e *compatNodeEnv) apply(t *testing.T, nowSec int64) error {
	t.Helper()
	ns, err := compile.NodeSlots(e.st, e.sec, e.nodeID, nowSec)
	if err != nil {
		return err
	}
	e.gen++
	desired, err := compile.DesiredNode(compile.NodeInput{
		State:      e.st,
		NodeID:     e.nodeID,
		Generation: e.gen,
		Slots:      ns,
		NodeKeys:   e.nodeKeys,
		Now:        nowSec,
		Overlay:    e.overlay,
		ProbeSink:  e.sink,
	})
	if err != nil {
		return err
	}
	return e.eng.Apply(context.Background(), desired)
}

func (e *compatNodeEnv) subscribe(t *testing.T, devID []byte, nowSec int64) *compile.Subscription {
	t.Helper()
	view, devCreds, err := compile.DeviceBundle(e.st, e.sec, devID, e.viewIn, nowSec)
	if err != nil {
		t.Fatalf("compile.DeviceBundle: %v", err)
	}
	sub, err := compile.Subscribe(view, devCreds)
	if err != nil {
		t.Fatalf("compile.Subscribe: %v", err)
	}
	return sub
}

func setupCompatNode(t *testing.T, realitySNI, camoDest string, targetAddr netip.AddrPort) *compatNodeEnv {
	t.Helper()
	keysDir := filepath.Join(t.TempDir(), "node-keys")
	pub, err := keys.InitKeys(keysDir, keys.InitOptions{Rand: rand.Reader})
	if err != nil {
		t.Fatalf("keys.InitKeys: %v", err)
	}
	ks, err := keys.LoadKeys(keysDir)
	if err != nil {
		t.Fatalf("keys.LoadKeys: %v", err)
	}
	t.Cleanup(ks.Close)
	hy2CertPath := filepath.Join(keysDir, "hy2.crt")
	hy2CertPEM, err := os.ReadFile(hy2CertPath) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatalf("read hy2.crt: %v", err)
	}
	hy2Block, _ := pem.Decode(hy2CertPEM)
	if hy2Block == nil {
		t.Fatal("decode hy2.crt PEM")
	}
	hy2Cert, err := x509.ParseCertificate(hy2Block.Bytes)
	if err != nil || len(hy2Cert.DNSNames) == 0 {
		t.Fatalf("parse hy2.crt SANs: %v (dns=%v)", err, hy2Cert.DNSNames)
	}
	hy2SNI := hy2Cert.DNSNames[0]

	rootKey := genAdminKey(t)
	adminKey := genAdminKey(t)
	ch := chain.New()
	addAUM := func(a *chain.AUM) chain.Hash {
		if err := a.Sign(rootKey); err != nil {
			t.Fatal(err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if out, err := ch.Add(raw); err != nil || out != chain.Accepted {
			t.Fatalf("chain.Add: %v %v", out, err)
		}
		h, _ := a.Hash()
		return h
	}
	genHash := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key: &chain.KeyDef{
			Type: chain.KeyTypeEd25519, Public: pubBytes(rootKey), Role: chain.RoleRoot,
			Weight: 100, Scopes: []string{chain.ScopeChain},
		},
		Params:  &chain.Params{NetworkName: "compat-lab", ChainThreshold: 100},
		Created: 1,
	})
	_ = addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    genHash[:],
		Created: 2,
		Key: &chain.KeyDef{
			Type: chain.KeyTypeEd25519, Public: pubBytes(adminKey), Role: chain.RoleAdmin,
			Weight: 10, Scopes: []string{"network:write", "nodes:write", "users:write"},
		},
	})
	netID, _ := ch.NetworkID()
	master := bytes.Repeat([]byte{0x42}, 32)
	pseudoSec, err := creds.PseudoSecret(master, netID[:])
	if err != nil {
		t.Fatal(err)
	}
	credSec, err := creds.CredSecret(master, netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	sec := compile.IssuerSecrets{
		PseudoSecret: pseudoSec,
		CredSecrets:  map[uint64][]byte{0: credSec},
		SecretGen:    0,
	}
	nodeID := ks.NodeID[:]
	nodeKey0, err := creds.NodeKey(credSec, nodeID)
	if err != nil {
		t.Fatal(err)
	}

	realityPubBytes, err := hex.DecodeString(pub.RealityPublic)
	if err != nil {
		t.Fatalf("decode reality pub: %v", err)
	}
	hy2SPKIBytes, err := hex.DecodeString(pub.Hy2PublicKey)
	if err != nil {
		t.Fatalf("decode hy2 spki: %v", err)
	}
	awgPubBytes, err := hex.DecodeString(pub.AWGPublic)
	if err != nil {
		t.Fatalf("decode awg pub: %v", err)
	}
	ovPubBytes, err := hex.DecodeString(pub.OverlayPublic)
	if err != nil {
		t.Fatalf("decode overlay pub: %v", err)
	}
	shortID := []byte{0x01, 0x02, 0x03, 0x04}

	nowSec := time.Now().Unix()
	t0 := uint64(nowSec - 60) //nolint:gosec // current Unix timestamp is positive
	userID := bytes.Repeat([]byte{0xa1}, 16)
	userID2 := bytes.Repeat([]byte{0xb2}, 16)
	devID := []byte("compat-device-01")
	devID2 := []byte("compat-device-02")
	bucket := []byte("default")

	uid1, err := creds.UID(pseudoSec, nodeID, userID)
	if err != nil {
		t.Fatal(err)
	}
	uid2, err := creds.UID(pseudoSec, nodeID, userID2)
	if err != nil {
		t.Fatal(err)
	}

	pVision := freeTCPPort(t)
	pXHTTPStream := freeTCPPort(t)
	pXHTTPPacket := freeTCPPort(t)
	pHy2 := freeUDPPort(t)
	pAWG := freeUDPPort(t)
	pOverlay := freeUDPPort(t)

	st := &compile.State{
		NetworkID:     netID[:],
		OverlayPrefix: netip.MustParsePrefix("100.64.0.0/10"),
		Profiles: []compile.Profile{
			{
				ID:       []byte("p-vision"),
				Protocol: compile.ProtoVLESS,
				Params: map[string]bundle.Scalar{
					compile.ParamSecurity: bundle.Text("reality"),
					compile.ParamSNI:      bundle.Text(realitySNI),
					compile.ParamFlow:     bundle.Text(compile.DefaultFlow),
					compile.ParamDest:     bundle.Text(camoDest),
				},
			},
			{
				ID:       []byte("p-xhttp-su"),
				Protocol: compile.ProtoVLESS,
				Params: map[string]bundle.Scalar{
					compile.ParamSecurity: bundle.Text("reality"),
					compile.ParamNetwork:  bundle.Text("xhttp"),
					compile.ParamSNI:      bundle.Text(realitySNI),
					compile.ParamPath:     bundle.Text("/xh-su"),
					compile.ParamMode:     bundle.Text("stream-up"),
					compile.ParamDest:     bundle.Text(camoDest),
				},
			},
			{
				ID:       []byte("p-xhttp-pu"),
				Protocol: compile.ProtoVLESS,
				Params: map[string]bundle.Scalar{
					compile.ParamSecurity: bundle.Text("reality"),
					compile.ParamNetwork:  bundle.Text("xhttp"),
					compile.ParamSNI:      bundle.Text(realitySNI),
					compile.ParamPath:     bundle.Text("/xh-pu"),
					compile.ParamMode:     bundle.Text("packet-up"),
					compile.ParamDest:     bundle.Text(camoDest),
				},
			},
			{
				ID:       []byte("p-hy2"),
				Protocol: compile.ProtoHysteria2,
				Params: map[string]bundle.Scalar{
					compile.ParamSNI: bundle.Text(hy2SNI),
				},
			},
			{
				ID:       []byte("p-awg"),
				Protocol: compile.ProtoAWG,
				Params: map[string]bundle.Scalar{
					compile.ParamMTU: bundle.Uint(1380),
				},
			},
		},
		Nodes: []compile.Node{
			{
				ID:      nodeID,
				Roles:   []string{compile.RoleEntry, compile.RoleExit},
				Overlay: netip.MustParseAddr("100.64.0.10"),
				Region:  "LAB",
				Endpoints: []compile.Endpoint{
					{Ref: []byte("ep-vision"), Address: netip.MustParseAddr("127.0.0.1"), Port: pVision, Profile: []byte("p-vision"), Bucket: bucket},
					{Ref: []byte("ep-xhttp-su"), Address: netip.MustParseAddr("127.0.0.1"), Port: pXHTTPStream, Profile: []byte("p-xhttp-su"), Bucket: bucket},
					{Ref: []byte("ep-xhttp-pu"), Address: netip.MustParseAddr("127.0.0.1"), Port: pXHTTPPacket, Profile: []byte("p-xhttp-pu"), Bucket: bucket},
					{Ref: []byte("ep-hy2"), Address: netip.MustParseAddr("127.0.0.1"), Port: pHy2, Profile: []byte("p-hy2"), Bucket: bucket},
					{Ref: []byte("ep-awg"), Address: netip.MustParseAddr("127.0.0.1"), Port: pAWG, Profile: []byte("p-awg"), Bucket: bucket},
				},
				Reality:   &compile.RealityPub{PublicKey: realityPubBytes, ShortIDs: [][]byte{shortID}},
				Hysteria2: &compile.Hysteria2Pub{CertSHA256: ks.Hy2CertSHA256[:], PublicKey: hy2SPKIBytes},
				AWG: &compile.AWGPub{
					PublicKey: awgPubBytes,
					Pool4:     netip.MustParsePrefix("10.77.0.0/16"),
					Pool6:     netip.MustParsePrefix("fd6d:6573:6876::/64"),
					Obfs: map[string]bundle.Scalar{
						"jc": bundle.Uint(4), "jmin": bundle.Uint(40), "jmax": bundle.Uint(70),
						"s1": bundle.Uint(15), "s2": bundle.Uint(30),
						"h1": bundle.Uint(11), "h2": bundle.Uint(22), "h3": bundle.Uint(33), "h4": bundle.Uint(44),
					},
				},
			},
		},
		Users: []compile.User{
			{ID: userID, Status: compile.UserActive, CredGen: 0, CChangedAt: t0},
			{ID: userID2, Status: compile.UserActive, CredGen: 0, CChangedAt: t0},
		},
		Devices: []compile.Device{
			{ID: devID, User: userID, Slot: 0, SlotGen: 0, CdChangedAt: t0},
			{ID: devID2, User: userID2, Slot: 0, SlotGen: 0, CdChangedAt: t0},
		},
		Leases: []compile.Lease{
			{
				Node: nodeID, UID: uid1, Slot: 0, SlotGen: 0,
				IPv4: netip.MustParseAddr("10.77.0.2"), HLC: 1,
				Author: bytes.Repeat([]byte{0x01}, 32), OpHash: bytes.Repeat([]byte{0x11}, 32),
			},
			{
				Node: nodeID, UID: uid2, Slot: 0, SlotGen: 0,
				IPv4: netip.MustParseAddr("10.77.0.3"), HLC: 2,
				Author: bytes.Repeat([]byte{0x01}, 32), OpHash: bytes.Repeat([]byte{0x22}, 32),
			},
		},
	}
	// Suppress unused import lint if oplog/hlc aren't referenced directly after.
	_ = oplog.ActionPut
	_ = hlc.New(0, 0)

	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: targetAddr.Port()}
	overlay := &compile.Overlay{
		Nodes: []compile.OverlayNode{
			{ID: nodeID, PublicKey: ovPubBytes, ListenPort: pOverlay},
		},
	}
	nodeKeys := map[uint64][]byte{0: nodeKey0}
	ns, err := compile.NodeSlots(st, sec, nodeID, nowSec)
	if err != nil {
		t.Fatalf("compile.NodeSlots: %v", err)
	}
	desired, err := compile.DesiredNode(compile.NodeInput{
		State:      st,
		NodeID:     nodeID,
		Generation: 1,
		Slots:      ns,
		NodeKeys:   nodeKeys,
		Now:        nowSec,
		Overlay:    overlay,
		ProbeSink:  sink,
	})
	if err != nil {
		t.Fatalf("compile.DesiredNode: %v", err)
	}

	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatalf("meshbox.NewServer: %v", err)
	}
	eng, err := srvengine.NewAdapterWithOptions(mbSrv, ks, srvengine.Options{
		LogLevel:        "error",
		ProbeSinkTarget: targetAddr,
	})
	if err != nil {
		_ = mbSrv.Close()
		t.Fatalf("srvengine.NewAdapter: %v", err)
	}
	if err := eng.Apply(context.Background(), desired); err != nil {
		_ = eng.Close()
		t.Fatalf("eng.Apply: %v", err)
	}

	viewIn := compile.ViewInput{
		Variant:     bundle.VariantLogical,
		Bucket:      bucket,
		Paths:       []bundle.ModelPath{{ID: []byte("path-lab"), Entry: nodeID, Exit: nodeID}},
		ExitClasses: []bundle.ExitClass{{Name: "generic", Exits: [][]byte{nodeID}}},
		Tactics: bundle.Tactics{
			SoftExpiryMs: 259_200_000,
			Probe:        bundle.ProbeBudget{HandshakesPerHour: 30, BytesPerHour: 1 << 20, ParallelTLSPerSNI: 1, StaggerMs: 250, NewTLSIntervalMs: 60_000},
			Switching:    bundle.Switching{UpgradeGainPPM: 150_000, UpgradeHoldMs: 300_000, MinPathLifeMs: 600_000, FreezeMs: 10_000, MaxHops: 3},
		},
	}
	view, devCreds, err := compile.DeviceBundle(st, sec, devID, viewIn, nowSec)
	if err != nil {
		_ = eng.Close()
		t.Fatalf("compile.DeviceBundle: %v", err)
	}
	sub, err := compile.Subscribe(view, devCreds)
	if err != nil {
		_ = eng.Close()
		t.Fatalf("compile.Subscribe: %v", err)
	}

	return &compatNodeEnv{
		nodeID: nodeID, hy2CertPath: hy2CertPath, eng: eng, sub: sub,
		st: st, sec: sec, nodeKeys: nodeKeys, overlay: overlay, sink: sink,
		viewIn: viewIn, devID1: devID, devID2: devID2, nowSec: nowSec, gen: 1,
	}
}

func runXrayCell(t *testing.T, bin string, xo compat.XrayOutbound, targetURL string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	socksPort := freeTCPPort(t)
	cfg, err := compat.BuildXrayConfig(socksPort, xo.Outbound)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: xo.Transport, Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath, stop, err := startCoreProcess(t, bin, dir, "xray.log", socksPort, "run", "-c", cfgPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: xo.Transport, Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer stop()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetURL); err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: xo.Transport, Format: "links",
			Status: compat.StatusFail, Reason: fmt.Sprintf("%v (log: %s)", err, tailLog(logPath)),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "xray", CoreVersion: pinnedXrayVersion, Transport: xo.Transport, Format: "links",
		Status: compat.StatusPass, Reason: "HTTP GET through SOCKS5 returned 200 compat-ok",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runXrayWrongPinCell(t *testing.T, bin, hy2Link, targetURL string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	badLink, err := compat.WithWrongPinSHA256(hy2Link)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "hysteria2-wrong-pin", Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	xo, err := compat.LinkToXrayOutbound(badLink)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "hysteria2-wrong-pin", Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	socksPort := freeTCPPort(t)
	cfg, err := compat.BuildXrayConfig(socksPort, xo.Outbound)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "hysteria2-wrong-pin", Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray-badpin.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	_, stop, err := startCoreProcess(t, bin, dir, "xray-badpin.log", socksPort, "run", "-c", cfgPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "hysteria2-wrong-pin", Format: "links",
			Status: compat.StatusPass, Reason: fmt.Sprintf("rejected mismatched pinSHA256 at startup (%v)", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer stop()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetURL); err == nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "hysteria2-wrong-pin", Format: "links",
			Status: compat.StatusFail, Reason: "connection unexpectedly succeeded with mismatched pinSHA256",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "hysteria2-wrong-pin", Format: "links",
		Status: compat.StatusPass, Reason: "rejected mismatched pinSHA256 as expected",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runSingBoxStrictCheck(t *testing.T, bin string, rawProfile []byte) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singbox-profile.json")
	if err := os.WriteFile(cfgPath, rawProfile, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "check", "-c", cfgPath).CombinedOutput() //nolint:gosec // test binary
	if err != nil {
		return compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "profile-check", Format: "singbox",
			Status: compat.StatusFail, Reason: fmt.Sprintf("sing-box check failed: %v: %s", err, strings.TrimSpace(string(out))),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "profile-check", Format: "singbox",
		Status: compat.StatusPass, Reason: "unmodified Subscription.SingBox passed `sing-box check`",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runSingBoxXHTTPRejected(t *testing.T, bin string, rawProfile []byte) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	badCfg, err := compat.InjectSingBoxXHTTPOutbound(rawProfile, freeTCPPort(t))
	if err != nil {
		return compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "xhttp-rejected", Format: "singbox",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singbox-xhttp.json")
	if err := os.WriteFile(cfgPath, badCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "check", "-c", cfgPath).CombinedOutput() //nolint:gosec // test binary
	if err == nil {
		return compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "xhttp-rejected", Format: "singbox",
			Status: compat.StatusFail, Reason: "upstream sing-box unexpectedly accepted type=xhttp",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "xhttp-rejected", Format: "singbox",
		Status: compat.StatusPass, Reason: fmt.Sprintf("rejected xhttp as expected (%s)", strings.TrimSpace(string(out))),
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runSingBoxCell(t *testing.T, bin string, rawProfile []byte, ob compat.SingBoxOutbound, targetURL string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	socksPort := freeTCPPort(t)
	cfg, err := compat.AdaptSingBoxProfile(rawProfile, socksPort, ob.Tag)
	if err != nil {
		return compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: ob.Transport, Format: "singbox",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singbox.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath, stop, err := startCoreProcess(t, bin, dir, "singbox.log", socksPort, "run", "-c", cfgPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: ob.Transport, Format: "singbox",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer stop()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetURL); err != nil {
		return compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: ob.Transport, Format: "singbox",
			Status: compat.StatusFail, Reason: fmt.Sprintf("%v (log: %s)", err, tailLog(logPath)),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: ob.Transport, Format: "singbox",
		Status: compat.StatusPass, Reason: "HTTP GET through mixed inbound returned 200 compat-ok",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runXrayProfileCheck(t *testing.T, bin string, rawProfile []byte, withGeoIP bool) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	transport := "profile-check-no-geoip"
	cfg := rawProfile
	if withGeoIP {
		transport = "profile-check"
	} else {
		var err error
		cfg, err = compat.StripXrayGeoIPRules(rawProfile)
		if err != nil {
			return compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: transport, Format: "xray",
				Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
			}
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray-profile.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-test", "-c", cfgPath) //nolint:gosec // test binary
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: transport, Format: "xray",
			Status: compat.StatusFail, Reason: fmt.Sprintf("xray run -test failed: %v: %s", err, strings.TrimSpace(string(out))),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	reason := "Subscription.Xray (geoip:private stripped) passed `xray run -test`"
	if withGeoIP {
		reason = "unmodified Subscription.Xray passed `xray run -test`"
	}
	return compat.MatrixResult{
		Core: "xray", CoreVersion: pinnedXrayVersion, Transport: transport, Format: "xray",
		Status: compat.StatusPass, Reason: reason, DurationMS: time.Since(start).Milliseconds(),
	}
}

func runXrayProfileCell(t *testing.T, bin string, rawProfile []byte, ob compat.XrayProfileOutbound, targetURL string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	socksPort := freeTCPPort(t)
	cfg, err := compat.AdaptXrayProfile(rawProfile, socksPort, ob.Tag)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: ob.Transport, Format: "xray",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath, stop, err := startCoreProcess(t, bin, dir, "xray.log", socksPort, "run", "-c", cfgPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: ob.Transport, Format: "xray",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer stop()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetURL); err != nil {
		return compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: ob.Transport, Format: "xray",
			Status: compat.StatusFail, Reason: fmt.Sprintf("%v (log: %s)", err, tailLog(logPath)),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "xray", CoreVersion: pinnedXrayVersion, Transport: ob.Transport, Format: "xray",
		Status: compat.StatusPass, Reason: "HTTP GET through SOCKS5 returned 200 compat-ok",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

// runAWGSetconfCell loads the first AWG subscription config (format=awg is
// single-config) into the kernel amneziawg module inside an unprivileged
// namespace. Without the module the cell is reported as skipped, not failed.
func runAWGSetconfCell(t *testing.T, awgs []compile.AWGConfig) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	res := compat.MatrixResult{Core: "amneziawg", Transport: "awg", Format: "awg"}
	if len(awgs) == 0 {
		// The live compat node is built without an AWG entry; the config is
		// checked in TestSubscriptionFormats/awg/check instead.
		res.Status, res.Reason = compat.StatusSkipped, "live compat node has no AWG entry (see TestSubscriptionFormats/awg/check)"
	} else if err := runAWGSetconfCheck(t, []byte(awgs[0].Conf)); err == nil {
		res.Status, res.Reason = compat.StatusPass, "wg-quick-stripped Subscription.AWG loaded by `awg setconf` in an unprivileged netns"
	} else if errors.Is(err, errAWGCheckUnavailable) {
		res.Status, res.Reason = compat.StatusSkipped, err.Error()
	} else {
		res.Status, res.Reason = compat.StatusFail, err.Error()
	}
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func runMihomoCheck(t *testing.T, bin string, rawClash []byte) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "clash.yaml")
	if err := os.WriteFile(cfgPath, rawClash, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-t", "-d", dir, "-f", cfgPath) //nolint:gosec // test binary
	out, err := cmd.CombinedOutput()
	if err != nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "profile-check", Format: "clash",
			Status: compat.StatusFail, Reason: fmt.Sprintf("mihomo -t failed: %v: %s", err, strings.TrimSpace(string(out))),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "profile-check", Format: "clash",
		Status: compat.StatusPass, Reason: "unmodified Subscription.Clash passed `mihomo -t`",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runMihomoCell(t *testing.T, bin string, rawClash []byte, proxy compat.ClashProxyInfo, targetURL string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	mixedPort := freeTCPPort(t)
	cfg, err := compat.AdaptClashProfile(rawClash, mixedPort, proxy.Name)
	if err != nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: proxy.Transport, Format: "clash",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "clash.yaml")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath, stop, err := startCoreProcess(t, bin, dir, "mihomo.log", mixedPort, "-d", dir, "-f", cfgPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: proxy.Transport, Format: "clash",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer stop()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", mixedPort), targetURL); err != nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: proxy.Transport, Format: "clash",
			Status: compat.StatusFail, Reason: fmt.Sprintf("%v (log: %s)", err, tailLog(logPath)),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: proxy.Transport, Format: "clash",
		Status: compat.StatusPass, Reason: "HTTP GET through mihomo mixed-port returned 200 compat-ok",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runMihomoWrongPinCell(t *testing.T, bin string, rawClash []byte, proxies []compat.ClashProxyInfo, targetURL string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	var hy2Name string
	for _, p := range proxies {
		if p.Transport == "hysteria2" {
			hy2Name = p.Name
			break
		}
	}
	if hy2Name == "" {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "hysteria2-wrong-pin", Format: "clash",
			Status: compat.StatusSkipped, Reason: "no hysteria2 proxy in clash profile",
		}
	}
	badClash, err := compat.WithClashWrongFingerprint(rawClash)
	if err != nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "hysteria2-wrong-pin", Format: "clash",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	mixedPort := freeTCPPort(t)
	cfg, err := compat.AdaptClashProfile(badClash, mixedPort, hy2Name)
	if err != nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "hysteria2-wrong-pin", Format: "clash",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "clash-badpin.yaml")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	_, stop, err := startCoreProcess(t, bin, dir, "mihomo-badpin.log", mixedPort, "-d", dir, "-f", cfgPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "hysteria2-wrong-pin", Format: "clash",
			Status: compat.StatusPass, Reason: fmt.Sprintf("rejected mismatched fingerprint at startup (%v)", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer stop()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", mixedPort), targetURL); err == nil {
		return compat.MatrixResult{
			Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "hysteria2-wrong-pin", Format: "clash",
			Status: compat.StatusFail, Reason: "connection unexpectedly succeeded with mismatched fingerprint",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return compat.MatrixResult{
		Core: "mihomo", CoreVersion: pinnedMihomoVersion, Transport: "hysteria2-wrong-pin", Format: "clash",
		Status: compat.StatusPass, Reason: "rejected mismatched fingerprint as expected",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

// runAWGUserspaceCell parses Subscription.AWG[0].Conf into a userspace meshbox
// wireguard endpoint (gVisor netstack, no sudo, no host network) and fetches
// targetURL (the node's overlay ProbeSink address) through the tunnel.
func runAWGUserspaceCell(t *testing.T, awgs []compile.AWGConfig, targetURL string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	res := compat.MatrixResult{Core: "amneziawg-userspace", Transport: "awg", Format: "awg"}
	feats := meshbox.CompiledFeatures()
	if !feats.WireGuard || !feats.AWG || !feats.GVisor {
		res.Status = compat.StatusSkipped
		res.Reason = fmt.Sprintf("requires -tags with_wireguard,with_awg,with_gvisor (got %+v)", feats)
		return res
	}
	if len(awgs) == 0 {
		res.Status, res.Reason = compat.StatusFail, "no AWG entry emitted by Subscribe"
		return res
	}
	socksPort := freeTCPPort(t)
	cfg, err := compat.AWGConfToMeshboxConfig([]byte(awgs[0].Conf), socksPort)
	if err != nil {
		res.Status, res.Reason = compat.StatusFail, err.Error()
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	cliBox, err := meshbox.New(meshbox.Options{RawConfig: cfg})
	if err != nil {
		res.Status, res.Reason = compat.StatusFail, fmt.Sprintf("meshbox.New: %v", err)
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	if err := cliBox.Start(); err != nil {
		_ = cliBox.Close()
		res.Status, res.Reason = compat.StatusFail, fmt.Sprintf("cliBox.Start: %v", err)
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	defer func() { _ = cliBox.Close() }()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetURL); err != nil {
		res.Status, res.Reason = compat.StatusFail, fmt.Sprintf("HTTP GET over userspace AWG failed: %v", err)
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	res.Status = compat.StatusPass
	res.Reason = "HTTP GET through userspace meshbox AWG (from Subscription.AWG .conf) returned 200 compat-ok"
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func runHysteria2Cell(t *testing.T, bin, hy2Link, targetURL, caPath, transport string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	socksPort := freeTCPPort(t)
	cfg, err := compat.Hy2LinkToConfig(hy2Link, socksPort, caPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "hy2.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath, stop, err := startCoreProcess(t, bin, dir, "hy2.log", socksPort, "client", "--disable-update-check", "-c", cfgPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer stop()

	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetURL); err != nil {
		return compat.MatrixResult{
			Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
			Status: compat.StatusFail, Reason: fmt.Sprintf("%v (log: %s)", err, tailLog(logPath)),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	reason := "HTTP GET through SOCKS5 with colonless pinSHA256 returned 200 compat-ok"
	if caPath != "" {
		reason = "HTTP GET through SOCKS5 with colonless pinSHA256 + tls.ca returned 200 compat-ok"
	}
	return compat.MatrixResult{
		Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
		Status: compat.StatusPass, Reason: reason,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runHysteria2WrongPinCell(t *testing.T, bin, hy2Link, targetURL, caPath, transport string) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	badLink, err := compat.WithWrongPinSHA256(hy2Link)
	if err != nil {
		return compat.MatrixResult{
			Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	socksPort := freeTCPPort(t)
	cfg, err := compat.Hy2LinkToConfig(badLink, socksPort, caPath)
	if err != nil {
		return compat.MatrixResult{
			Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
			Status: compat.StatusFail, Reason: err.Error(), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "hy2-badpin.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "client", "--disable-update-check", "-c", cfgPath) //nolint:gosec // test binary
	logPath := filepath.Join(dir, "hy2-badpin.log")
	logf, err := os.Create(logPath) //nolint:gosec // temp dir
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logf.Close()
		return compat.MatrixResult{
			Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
			Status: compat.StatusFail, Reason: fmt.Sprintf("start: %v", err), DurationMS: time.Since(start).Milliseconds(),
		}
	}
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	defer func() {
		cancel()
		<-exited
		_ = logf.Close()
	}()

	// Wait briefly: hysteria either exits immediately on TLS pin mismatch or refuses SOCKS5.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return compat.MatrixResult{
				Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
				Status: compat.StatusPass, Reason: fmt.Sprintf("client exited on mismatched pinSHA256 (%v)", waitErr),
				DurationMS: time.Since(start).Milliseconds(),
			}
		default:
		}
		if c, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 100*time.Millisecond); dialErr == nil {
			_ = c.Close()
			if fetchErr := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetURL); fetchErr == nil {
				return compat.MatrixResult{
					Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
					Status: compat.StatusFail, Reason: "connection unexpectedly succeeded with mismatched pinSHA256",
					DurationMS: time.Since(start).Milliseconds(),
				}
			}
			return compat.MatrixResult{
				Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
				Status: compat.StatusPass, Reason: "SOCKS5 fetch rejected mismatched pinSHA256",
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return compat.MatrixResult{
		Core: "hysteria2", CoreVersion: pinnedHysteriaVersion, Transport: transport, Format: "links",
		Status: compat.StatusPass, Reason: "client failed to establish tunnel with mismatched pinSHA256",
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func startCoreProcess(t *testing.T, bin, dir, logName string, socksPort uint16, args ...string) (string, func(), error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // test binary
	logPath := filepath.Join(dir, logName)
	logf, err := os.Create(logPath) //nolint:gosec // temp dir
	if err != nil {
		cancel()
		return "", nil, err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logf.Close()
		return "", nil, fmt.Errorf("start %s: %w", bin, err)
	}
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	stop := func() {
		cancel()
		<-exited
		_ = logf.Close()
	}

	addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-exited:
			cancel()
			_ = logf.Close()
			return logPath, func() {}, fmt.Errorf("%s exited early (%w): %s", filepath.Base(bin), waitErr, tailLog(logPath))
		default:
		}
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return logPath, stop, nil
		}
		if time.Now().After(deadline) {
			stop()
			return logPath, func() {}, fmt.Errorf("%s port %d did not open within 10s: %s", filepath.Base(bin), socksPort, tailLog(logPath))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func fetchViaSOCKS5(proxyAddr, targetURL string) error {
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" {
			return nil, fmt.Errorf("unsupported network %q", network)
		}
		return socks5Connect(ctx, proxyAddr, addr)
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:       dialer,
			DisableKeepAlives: true,
		},
		Timeout: 8 * time.Second,
	}
	resp, err := client.Get(targetURL + "/probe")
	if err != nil {
		return err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != "compat-ok\n" {
		return fmt.Errorf("unexpected response status=%d body=%q", resp.StatusCode, string(body))
	}
	return nil
}

func socks5Connect(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		_ = c.Close()
		return nil, fmt.Errorf("expected IP literal target, got %q", host)
	}

	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	// Greeting: version 5, 1 auth method (0x00 no auth).
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		_ = c.Close()
		return nil, err
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 greeting: %w", err)
	}
	if greet[0] != 5 || greet[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %v", greet)
	}

	req := []byte{5, 1, 0}
	if ip4 := ip.To4(); ip4 != nil {
		req = append(req, 1)
		req = append(req, ip4...)
	} else {
		req = append(req, 4)
		req = append(req, ip.To16()...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 reply header: %w", err)
	}
	if hdr[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 connect error code %d", hdr[1])
	}
	var skipLen int
	switch hdr[3] {
	case 1:
		skipLen = 4 + 2
	case 4:
		skipLen = 16 + 2
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			_ = c.Close()
			return nil, err
		}
		skipLen = int(lb[0]) + 2
	default:
		_ = c.Close()
		return nil, fmt.Errorf("unknown socks5 atyp %d", hdr[3])
	}
	if _, err := io.ReadFull(c, make([]byte, skipLen)); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func resolveCoreBinary(envVar, cacheSubdir, binName string) string {
	if p := os.Getenv(envVar); p != "" {
		if info, err := os.Stat(p); err == nil && !info.IsDir() { //nolint:gosec // test binary path from env
			return p
		}
		return ""
	}
	cache := os.Getenv("MESHVPN_CACHE")
	if cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return ""
		}
		cache = filepath.Join(dir, "meshvpn")
	}
	bin := filepath.Join(cache, cacheSubdir, binName)
	if info, err := os.Stat(bin); err == nil && !info.IsDir() { //nolint:gosec // test binary path from cache dir
		return bin
	}
	return ""
}

func tailLog(path string) string {
	raw, err := os.ReadFile(path) //nolint:gosec // temp log path
	if err != nil {
		return err.Error()
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 600 {
		s = s[len(s)-600:]
	}
	return s
}

func startRealityCamouflage(t *testing.T, sni string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "camouflage\n")
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

const (
	// Disjoint from lab/e2e (20000..20999), lab/loss (22000..22999),
	// lab/load (23000..23999), server/ and client/ (24000..29999),
	// engine/meshbox (30000..32000), and below Linux's default ephemeral
	// outbound range (32768..60999).
	testPortMin = 21000
	testPortMax = 22000 // exclusive; covers 21000..21999 inclusive
)

var (
	usedTestPortsMu sync.Mutex
	nextTestPort    uint16 = testPortMin
	usedTestPorts          = map[uint16]bool{}
)

// reserveTestPort reserves a free port from a single pool shared across TCP and
// UDP callers outside the kernel's ephemeral outbound range. Probing both TCP
// and UDP4 prevents concurrent tests or outbound dials from colliding on the
// port before the listener binds. The reservation is released on test cleanup.
func reserveTestPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestPort
		nextTestPort++
		if nextTestPort >= testPortMax {
			nextTestPort = testPortMin
		}
		if usedTestPorts[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = pc.Close()
		usedTestPorts[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestPorts, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free test port in reserved range")
	return 0
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

func genAdminKey(t *testing.T) crypto.PrivateKey {
	t.Helper()
	for {
		k, err := crypto.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub := k.Public()
		if !bytes.Equal(pub[:], make([]byte, 32)) {
			return k
		}
	}
}

func pubBytes(k crypto.PrivateKey) []byte {
	p := k.Public()
	return p[:]
}

var _ = sha256.Size
