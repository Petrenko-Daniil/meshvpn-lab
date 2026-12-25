//go:build with_utls && with_quic

package e2e_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/compile"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

// TestDeviceRevokeToConnectionRejectedTiming covers tracker task MESH-368,
// sub-task 2 (the 2026-12-24 MVP acceptance run, MESH-321, cell 5 "node slot
// revocation": a device's slot/credential, not a whole node, per
// authority_failover_revocation_test.go's own naming of oplog.ActionRevoke on
// EntityDevice as "the credential/slot revocation primitive"). That run had
// no admin workspace to measure this live and fell back to unit-test
// evidence only (TestTokenIndexInvalidationOnRevokeSuspendAndSecrets etc. in
// server/authority, which confirm synchronous in-process invalidation but
// not wall-clock propagation to a connected device).
//
// This test is the live measurement: a real meshd (authority+node) and a
// real meshvpn client (run, mixed SOCKS5/HTTP inbound, same shape as
// TestInstallDocEndToEnd) pass real traffic end to end; `meshctl device
// revoke` is run while the client is actively connected; and the wall-clock
// time from that revoke to the client's next request through the node
// being rejected is measured and logged (t.Logf; also asserted against a
// generous upper bound so the test still fails if propagation regresses).
//
// Finding, not assumed: the enforcement path here is NOT the client's own
// background bundle updater (client/enroll.Updater). A revoked device's
// BundleToken is cryptographically unchanged (core/sync.BundleToken is a
// pure HMAC-style derivation of SubSecret+userID+deviceID); revocation only
// removes the device from the authority's snapshot-built bundleTokens index
// (server/authority/token_index.go), so GetBundleChallenge returns a plain
// HTTP 401 (server/authority/server.go's authenticateDeviceBearer ->
// sync.ErrUnauthorized) well before any bundle is compiled. The client's
// Updater.Once treats a 401 as `rejected(err)` (client/enroll/updater.go)
// and only logs + waits for the next interval; it does not tear down any
// path (client/pathconf.ErrNoCredentials, the "close every path" case in
// cmd/meshvpn/bgupdate.go, fires for a different scenario: a 200 bundle
// that is signed but lacks this device's credentials, not a 401). So the
// client's own polling cycle is not what rejects new connections here.
// What actually rejects them is the NODE re-checking the device's
// credential on each new connection against its own, independently polled
// copy of the authority's state (server/node's PollInterval, default 30s,
// config.DefaultPollInterval) — a node-side enforcement path, not a
// client-side one. This test measures that real path and documents this
// finding rather than assuming the client updater is involved, since the
// task's "via the client's real bundle-update polling cycle" framing does
// not match what the code actually does for a device (as opposed to a
// node) revocation.
//
// The meshd config here intentionally leaves node.poll_interval unset so
// config.DefaultPollInterval (30s) and DefaultPollJitter apply: this is the
// real production default, not a shortened test value, so the measured
// number is representative of a real deployment.
func TestDeviceRevokeToConnectionRejectedTiming(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o750); err != nil {
		t.Fatal(err)
	}
	rootDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	const buildTags = "with_utls,with_quic,with_xhttp"
	meshctlBin := installDocBuildBinary(t, filepath.Join(rootDir, "core"), filepath.Join(binDir, "meshctl"), "./cmd/meshctl", "")
	meshdBin := installDocBuildBinary(t, filepath.Join(rootDir, "server"), filepath.Join(binDir, "meshd"), "./cmd/meshd", buildTags)
	meshvpnBin := installDocBuildBinary(t, filepath.Join(rootDir, "client"), filepath.Join(binDir, "meshvpn"), "./cmd/meshvpn", buildTags)

	probeSinkPort := subE2EFreeTCPPort(t)
	probeSinkAddr := "127.0.0.1:" + strconv.Itoa(int(probeSinkPort))
	targetURL := "http://" + probeSinkAddr + "/ping"
	const sni = "reality-revoke.example"
	camoDest := subE2EStartRealityCamouflage(t, sni)

	serverKeyDir := filepath.Join(tmp, "meshd-keys")
	initKeysOut := installDocRun(t, meshdBin, "init-keys", "--dir", serverKeyDir, "--authority", "--json")
	var srvPub keys.PublicInfo
	if err := json.Unmarshal([]byte(initKeysOut), &srvPub); err != nil {
		t.Fatalf("parse meshd init-keys JSON: %v\noutput:\n%s", err, initKeysOut)
	}

	clientDir := filepath.Join(tmp, "client-state")
	keygenOut := installDocRun(t, meshvpnBin, "keygen", "--state-dir", clientDir)
	devBoxKey := installDocMustMatch(t, `box_public_key:\s*([0-9a-f]{64})`, keygenOut, "box_public_key")

	authPort := subE2EFreeTCPPort(t)
	authURL := "https://127.0.0.1:" + strconv.Itoa(int(authPort))
	visionPort := subE2EFreeTCPPort(t)
	proxyAddr := "127.0.0.1:" + strconv.Itoa(int(subE2EFreeTCPPort(t)))

	adminDir := filepath.Join(tmp, "meshctl-state")
	authSpec := authURL + "|signkey=" + srvPub.SignKey
	initOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "init",
		"--name", "meshvpn-revoke-timing", "--authority", authSpec, "--offline", "--no-passphrase")
	netIDHex := installDocMustMatch(t, `network_id:\s*([0-9a-f]{64})`, initOut, "network_id")

	installDocRun(t, meshctlBin, "--state-dir", adminDir, "key", "add",
		"--authority-issuer", "--public-key", srvPub.IssuerKey, "--label", "node-1-issuer", "--no-passphrase")
	secretsPath := filepath.Join(tmp, "authority-secrets.json")
	installDocRun(t, meshctlBin, "--state-dir", adminDir, "authority", "secrets", "export",
		"--out", secretsPath, "--no-passphrase")

	netIDFile := filepath.Join(tmp, "network_id")
	if err := os.WriteFile(netIDFile, []byte(netIDHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meshdDataDir := filepath.Join(tmp, "meshd-data")
	// node.poll_interval / poll_jitter are left unset: config.DefaultPollInterval
	// (30s) and DefaultPollJitter apply, the real production default.
	meshdCfg := map[string]any{
		"roles":           []string{"authority", "node"},
		"network_id_file": netIDFile,
		"key_dir":         serverKeyDir,
		"data_dir":        meshdDataDir,
		"log_level":       "info",
		"authority": map[string]any{
			"listen_addr":  "127.0.0.1:" + strconv.Itoa(int(authPort)),
			"secrets_file": secretsPath,
		},
		"node": map[string]any{
			"is_entry":     true,
			"overlay_addr": "100.64.0.1",
			"log_level":    "warn",
			"authorities": []map[string]any{
				{"url": authURL, "sign_key": srvPub.SignKey, "node_id": srvPub.NodeID},
			},
			"probe_sink": map[string]any{
				"enabled":     true,
				"listen_addr": probeSinkAddr,
				"addrs":       []string{"127.0.0.1"},
			},
		},
	}
	meshdCfgRaw, err := json.MarshalIndent(meshdCfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	meshdCfgPath := filepath.Join(tmp, "meshd.json")
	if err := os.WriteFile(meshdCfgPath, meshdCfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	meshdLog := filepath.Join(tmp, "meshd.log")
	stopMeshd, meshdDone := installDocStartDaemon(t, meshdBin, meshdLog, "run", "--config", meshdCfgPath)
	defer stopMeshd()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("meshd.log:\n%s", subE2ETailLog(meshdLog))
		}
	})

	authSignPubBytes, err := hex.DecodeString(srvPub.SignKey)
	if err != nil || len(authSignPubBytes) != ed25519.PublicKeySize {
		t.Fatalf("decode authority sign_key: %v", err)
	}
	httpPinned := subE2EPinnedTLSClient(ed25519.PublicKey(authSignPubBytes))
	defer httpPinned.CloseIdleConnections()
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case <-meshdDone:
			t.Fatalf("meshd exited before serving /v1/health\nlog:\n%s", subE2ETailLog(meshdLog))
		default:
		}
		resp, err := httpPinned.Get(authURL + csync.PathHealth)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("meshd /v1/health not ready: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	installDocRun(t, meshctlBin, "--state-dir", adminDir, "profile", "add",
		"--id", "p-vision", "--protocol", "vless",
		"--param", "security=reality", "--param", "sni="+sni,
		"--param", "flow="+compile.DefaultFlow, "--param", "dest="+camoDest,
		"--offline", "--no-passphrase")
	userOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "user", "add",
		"--name", "admin", "--offline", "--no-passphrase")
	userIDHex := installDocMustMatch(t, `user_id:\s*([0-9a-f]{32})`, userOut, "user_id")
	devOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "device", "add",
		"--user", userIDHex, "--kind", "linux", "--label", "laptop", "--box-key", devBoxKey,
		"--offline", "--no-passphrase")
	deviceIDHex := installDocMustMatch(t, `device_id:\s*([0-9a-f]{32})`, devOut, "device_id")
	installDocRun(t, meshctlBin, "--state-dir", adminDir, "node", "add",
		"--sign-key", srvPub.SignKey, "--box-key", srvPub.BoxKey,
		"--role", "authority,entry,exit", "--overlay", "100.64.0.1",
		"--endpoint", "ref=ep-vis,addr=127.0.0.1,port="+strconv.Itoa(int(visionPort))+",profile=p-vision,bucket=default",
		"--reality-key", srvPub.RealityPublic, "--reality-short-id", "01020304",
		"--offline", "--no-passphrase")

	syncOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "sync", "push", "--no-passphrase")
	if !strings.Contains(syncOut, "status=OK") {
		t.Fatalf("meshctl sync push did not report status=OK:\n%s", syncOut)
	}

	// The node's own poll loop uses the real production default
	// (config.DefaultPollInterval = 30s, + jitter), not a shortened test
	// value, so first pickup of the pushed state can take up to ~37s.
	extEventually(t, 60*time.Second, func() error {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(visionPort)), 500*time.Millisecond)
		if err != nil {
			return fmt.Errorf("node VLESS port %d not ready: %w", visionPort, err)
		}
		_ = conn.Close()
		return nil
	})

	invitePath := filepath.Join(tmp, "invite.json")
	installDocRun(t, meshctlBin, "--state-dir", adminDir, "device", "invite",
		"--device", deviceIDHex, "--out", invitePath, "--no-passphrase")
	enrollOut := installDocRun(t, meshvpnBin, "enroll", invitePath, "--state-dir", clientDir)
	if !strings.Contains(enrollOut, "enrolled ") {
		t.Fatalf("unexpected meshvpn enroll output: %q", enrollOut)
	}

	clientLog := filepath.Join(tmp, "meshvpn.log")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("meshvpn.log:\n%s", subE2ETailLog(clientLog))
		}
	})
	stopClient := installDocStartClient(t, meshvpnBin, clientLog, proxyAddr,
		"run", "--state-dir", clientDir, "--listen", proxyAddr)
	defer stopClient()

	socksClient := installDocProxyClient("socks5://" + proxyAddr)

	// Confirm the device is actively connected and routing real traffic
	// through the real node before revoking it.
	assertProxyTrafficOK(t, "socks5", socksClient, targetURL)

	// The admin revokes the device while it is actively connected. Record
	// the wall-clock instant of the revoke op's acceptance.
	revokeStart := time.Now()
	revokeOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "device", "revoke",
		"--id", deviceIDHex, "--no-passphrase")
	if !strings.Contains(revokeOut, "accepted") {
		t.Fatalf("meshctl device revoke did not report accepted:\n%s", revokeOut)
	}
	revokeAccepted := time.Now()

	// Poll at a fine grain (well under the node's real poll_interval) for
	// the first rejected request, and record the exact wall-clock delay.
	const pollEvery = 150 * time.Millisecond
	const bound = 75 * time.Second // DefaultPollInterval(30s) + DefaultPollJitter + margin
	var rejectedAt time.Time
	pollDeadline := time.Now().Add(bound)
	for {
		code, _, err := extHTTPGet(socksClient, targetURL)
		if err != nil || code != http.StatusOK {
			rejectedAt = time.Now()
			break
		}
		if time.Now().After(pollDeadline) {
			t.Fatalf("revoked device's connection was not rejected within %s of the revoke op", bound)
		}
		time.Sleep(pollEvery)
	}

	t.Logf("MEASURED: meshctl device revoke accepted in %s; connection rejected %s after the revoke op was accepted (poll granularity %s, node PollInterval default 30s+jitter)",
		revokeAccepted.Sub(revokeStart), rejectedAt.Sub(revokeAccepted), pollEvery)

	// The subscription link (independent proof the device is really
	// revoked at the authority, not just that the node is misbehaving) must
	// also be gone.
	parsedCfg, err := config.Parse(meshdCfgRaw)
	if err != nil {
		t.Fatal(err)
	}
	netID, _, err := config.ResolveNetworkID(parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, cfgSec, err := config.LoadAuthoritySecretsFile(secretsPath, netID)
	if err != nil {
		t.Fatal(err)
	}
	subSec, err := hex.DecodeString(cfgSec.SubSecretHex)
	if err != nil || len(subSec) != 32 {
		t.Fatalf("decode sub_secret_hex: %v", err)
	}
	_, subTok, err := csync.SubToken(subSec, mustDecodeHex(t, userIDHex), mustDecodeHex(t, deviceIDHex))
	if err != nil {
		t.Fatal(err)
	}
	subResp, err := httpPinned.Get(authURL + csync.PathGetSubscription + "/" + subTok + "?format=links")
	if err != nil {
		t.Fatalf("GET subscription after revoke: %v", err)
	}
	_ = subResp.Body.Close()
	if subResp.StatusCode != http.StatusNotFound {
		t.Fatalf("revoked device subscription status = %d, want 404", subResp.StatusCode)
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}
