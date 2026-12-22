//go:build with_utls && with_quic

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	gosync "sync"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/core/compile"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

const (
	installDocRealitySNI = "reality.example"
	installDocTargetBody = "ok\n"
)

// TestInstallDocEndToEnd follows docs/INSTALL.md literally with the real built
// meshctl, meshd, and meshvpn binaries over loopback:
//  1. Build meshctl, meshd, and meshvpn from source.
//  2. Generate server keys (`meshd init-keys --authority --json`) and device
//     key (`meshvpn keygen`).
//  3. Owner bootstrap (`meshctl init`, `key add --authority-issuer`,
//     `authority secrets export`, `profile add`, `user add`, `device add`,
//     `node add`), then start `meshd run --config ...` and run
//     `meshctl sync push` and `meshctl status`.
//  4. Issue invite (`meshctl device invite --out ...`), enroll the client
//     (`meshvpn enroll <invite.json>`), and start `meshvpn run` (no TUN:
//     mixed SOCKS5/HTTP inbound).
//  5. Pass traffic through both SOCKS5 and HTTP proxy inbounds to a loopback
//     target redirected via probe_sink (allow_private_egress stays false).
//  6. Fetch the device subscription link (`GET /v1/sub/{token}?format=...`)
//     including ETag/304 check.
//  7. Revoke the device (`meshctl device revoke`) and verify subscription,
//     `meshvpn bundle update`, the running client, and a restarted client are
//     all cut off.
func TestInstallDocEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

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

	// Allocate loopback ports (including probe_sink, which meshd itself serves;
	// allow_private_egress stays false).
	probeSinkPort := subE2EFreeTCPPort(t)
	probeSinkAddr := "127.0.0.1:" + strconv.Itoa(int(probeSinkPort))
	targetURL := "http://" + probeSinkAddr + "/ping"

	camoDest := subE2EStartRealityCamouflage(t, installDocRealitySNI)

	// 1. meshd init-keys --dir ... --authority --json
	serverKeyDir := filepath.Join(tmp, "meshd-keys")
	initKeysOut := installDocRun(t, meshdBin, "init-keys", "--dir", serverKeyDir, "--authority", "--json")
	var srvPub keys.PublicInfo
	if err := json.Unmarshal([]byte(initKeysOut), &srvPub); err != nil {
		t.Fatalf("parse meshd init-keys JSON: %v\noutput:\n%s", err, initKeysOut)
	}
	if srvPub.NodeID == "" || srvPub.SignKey == "" || srvPub.BoxKey == "" || srvPub.IssuerKey == "" {
		t.Fatalf("incomplete meshd init-keys output: %+v", srvPub)
	}

	// 2. meshvpn keygen --state-dir ...
	clientDir := filepath.Join(tmp, "client-state")
	keygenOut := installDocRun(t, meshvpnBin, "keygen", "--state-dir", clientDir)
	devBoxKey := installDocMustMatch(t, `box_public_key:\s*([0-9a-f]{64})`, keygenOut, "box_public_key")

	// Allocate loopback ports.
	authPort := subE2EFreeTCPPort(t)
	authURL := "https://127.0.0.1:" + strconv.Itoa(int(authPort))
	visionPort := subE2EFreeTCPPort(t)
	proxyPort := subE2EFreeTCPPort(t)
	proxyAddr := "127.0.0.1:" + strconv.Itoa(int(proxyPort))

	// 3. Owner side via real meshctl binary (literally following INSTALL.md
	// text output and --no-passphrase flags).
	adminDir := filepath.Join(tmp, "meshctl-state")
	authSpec := authURL + "|signkey=" + srvPub.SignKey
	initOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"init",
		"--name", "meshvpn",
		"--authority", authSpec,
		"--offline",
		"--no-passphrase",
	)
	netIDHex := installDocMustMatch(t, `network_id:\s*([0-9a-f]{64})`, initOut, "network_id")

	// Admit the authority's issuer key on the trust chain and export 0600 secrets.
	installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"key", "add",
		"--authority-issuer",
		"--public-key", srvPub.IssuerKey,
		"--label", "node-1-issuer",
		"--no-passphrase",
	)
	secretsPath := filepath.Join(tmp, "authority-secrets.json")
	installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"authority", "secrets", "export",
		"--out", secretsPath,
		"--no-passphrase",
	)
	assertMode0600(t, secretsPath)

	// Write network_id file and meshd config.json on loopback (mirroring install.sh).
	netIDFile := filepath.Join(tmp, "network_id")
	if err := os.WriteFile(netIDFile, []byte(netIDHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meshdDataDir := filepath.Join(tmp, "meshd-data")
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
			"is_entry":      true,
			"overlay_addr":  "100.64.0.1",
			"poll_interval": "1s",
			"poll_jitter":   "200ms",
			"log_level":     "warn",
			"authorities": []map[string]any{
				{
					"url":      authURL,
					"sign_key": srvPub.SignKey,
					"node_id":  srvPub.NodeID,
				},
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

	// Start real meshd binary and wait for /v1/health.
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
			err = fmt.Errorf("health status %d", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			t.Fatalf("meshd /v1/health not ready: %v\nlog:\n%s", err, subE2ETailLog(meshdLog))
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Create profile, user, device, and node offline, then exercise `meshctl sync push`.
	installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"profile", "add",
		"--id", "p-vision",
		"--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni="+installDocRealitySNI,
		"--param", "flow="+compile.DefaultFlow,
		"--param", "dest="+camoDest,
		"--offline",
		"--no-passphrase",
	)
	userOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"user", "add",
		"--name", "admin",
		"--offline",
		"--no-passphrase",
	)
	userIDHex := installDocMustMatch(t, `user_id:\s*([0-9a-f]{32})`, userOut, "user_id")

	devOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"device", "add",
		"--user", userIDHex,
		"--kind", "linux",
		"--label", "laptop",
		"--box-key", devBoxKey,
		"--offline",
		"--no-passphrase",
	)
	deviceIDHex := installDocMustMatch(t, `device_id:\s*([0-9a-f]{32})`, devOut, "device_id")

	installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"node", "add",
		"--sign-key", srvPub.SignKey,
		"--box-key", srvPub.BoxKey,
		"--role", "authority,entry,exit",
		"--overlay", "100.64.0.1",
		"--endpoint", "ref=ep-vis,addr=127.0.0.1,port="+strconv.Itoa(int(visionPort))+",profile=p-vision,bucket=default",
		"--reality-key", srvPub.RealityPublic,
		"--reality-short-id", "01020304",
		"--offline",
		"--no-passphrase",
	)

	syncOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "sync", "push", "--no-passphrase")
	if !strings.Contains(syncOut, "status=OK") {
		t.Fatalf("meshctl sync push did not report status=OK:\n%s", syncOut)
	}
	statusOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "status", "--no-passphrase")
	if !strings.Contains(statusOut, "status=OK") {
		t.Fatalf("meshctl status did not report status=OK:\n%s", statusOut)
	}

	// Wait until meshd's node role polls the pushed state and opens the VLESS listener.
	extEventually(t, 15*time.Second, func() error {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(visionPort)), 500*time.Millisecond)
		if err != nil {
			return fmt.Errorf("node VLESS port %d not ready: %w", visionPort, err)
		}
		_ = conn.Close()
		return nil
	})

	// 4. Issue invite and enroll client using the invite JSON file.
	invitePath := filepath.Join(tmp, "invite.json")
	inviteOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"device", "invite",
		"--device", deviceIDHex,
		"--out", invitePath,
		"--no-passphrase",
	)
	if !strings.HasPrefix(strings.TrimSpace(inviteOut), "meshvpn-invite:") {
		t.Fatalf("meshctl device invite stdout missing URI prefix: %q", inviteOut)
	}
	assertMode0600(t, invitePath)

	enrollOut := installDocRun(t, meshvpnBin, "enroll", invitePath, "--state-dir", clientDir)
	if !strings.Contains(enrollOut, "enrolled ") || !strings.Contains(enrollOut, "device="+deviceIDHex) {
		t.Fatalf("unexpected meshvpn enroll output: %q", enrollOut)
	}

	// 5. Start client without TUN (mixed SOCKS5/HTTP inbound) and pass traffic.
	clientLog := filepath.Join(tmp, "meshvpn.log")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("meshvpn.log:\n%s", subE2ETailLog(clientLog))
		}
	})
	stopClient := installDocStartClient(t, meshvpnBin, clientLog, proxyAddr,
		"run", "--state-dir", clientDir, "--listen", proxyAddr)

	socksClient := installDocProxyClient("socks5://" + proxyAddr)
	httpProxyClient := installDocProxyClient("http://" + proxyAddr)

	assertProxyTrafficOK(t, "socks5", socksClient, targetURL)
	assertProxyTrafficOK(t, "http-proxy", httpProxyClient, targetURL)

	// Verify `meshvpn status --json` works against the running client state dir.
	cliStatusOut := installDocRun(t, meshvpnBin, "status", "--state-dir", clientDir, "--json")
	var cliStatus map[string]any
	if err := json.Unmarshal([]byte(cliStatusOut), &cliStatus); err != nil {
		t.Fatalf("parse meshvpn status --json: %v\noutput:\n%s", err, cliStatusOut)
	}

	// 6. Subscription link fetch (GET /v1/sub/{token}?format=links & singbox).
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
	userID, err := hex.DecodeString(userIDHex)
	if err != nil {
		t.Fatal(err)
	}
	deviceID, err := hex.DecodeString(deviceIDHex)
	if err != nil {
		t.Fatal(err)
	}
	_, subTok, err := csync.SubToken(subSec, userID, deviceID)
	if err != nil {
		t.Fatal(err)
	}

	subLinksURL := authURL + csync.PathGetSubscription + "/" + subTok + "?format=links"
	resp, err := httpPinned.Get(subLinksURL)
	if err != nil {
		t.Fatalf("GET subscription links: %v", err)
	}
	linksBody, _ := io.ReadAll(resp.Body)
	etag := resp.Header.Get("ETag")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET subscription links status = %d, want 200 (body=%q)", resp.StatusCode, string(linksBody))
	}
	decodedLinks, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(linksBody)))
	if err != nil {
		t.Fatalf("decode base64 subscription links: %v (body=%q)", err, string(linksBody))
	}
	if !strings.Contains(string(decodedLinks), "vless://") {
		t.Fatalf("subscription links missing vless:// entry: %q", string(decodedLinks))
	}
	if etag != "" {
		req304, _ := http.NewRequestWithContext(ctx, http.MethodGet, subLinksURL, nil)
		req304.Header.Set("If-None-Match", etag)
		r304, err := httpPinned.Do(req304)
		if err != nil {
			t.Fatalf("GET subscription If-None-Match: %v", err)
		}
		_ = r304.Body.Close()
		if r304.StatusCode != http.StatusNotModified {
			t.Fatalf("GET subscription If-None-Match status = %d, want 304", r304.StatusCode)
		}
	}

	subSingboxURL := authURL + csync.PathGetSubscription + "/" + subTok + "?format=singbox"
	sbResp, err := httpPinned.Get(subSingboxURL)
	if err != nil {
		t.Fatalf("GET subscription singbox: %v", err)
	}
	sbBody, _ := io.ReadAll(sbResp.Body)
	_ = sbResp.Body.Close()
	if sbResp.StatusCode != http.StatusOK {
		t.Fatalf("GET subscription singbox status = %d, want 200 (body=%q)", sbResp.StatusCode, string(sbBody))
	}
	var sbCfg map[string]any
	if err := json.Unmarshal(sbBody, &sbCfg); err != nil {
		t.Fatalf("decode subscription singbox JSON: %v", err)
	}
	if _, ok := sbCfg["outbounds"]; !ok {
		t.Fatalf("subscription singbox JSON missing outbounds: %s", string(sbBody))
	}

	// 7. Revoke the device and verify it is cut off everywhere.
	revokeOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"device", "revoke",
		"--id", deviceIDHex,
		"--no-passphrase",
	)
	if !strings.Contains(revokeOut, "accepted") {
		t.Fatalf("meshctl device revoke did not report accepted:\n%s", revokeOut)
	}

	// Subscription link must return 404.
	revSubResp, err := httpPinned.Get(subLinksURL)
	if err != nil {
		t.Fatalf("GET revoked subscription: %v", err)
	}
	_ = revSubResp.Body.Close()
	if revSubResp.StatusCode != http.StatusNotFound {
		t.Fatalf("revoked subscription status = %d, want 404", revSubResp.StatusCode)
	}

	// `meshvpn bundle update` must fail (unauthorized).
	updateCmd := exec.Command(meshvpnBin, "bundle", "update", "--state-dir", clientDir, "--timeout", "10s") //nolint:gosec // test binary
	updateOut, updateErr := updateCmd.CombinedOutput()
	if updateErr == nil {
		t.Fatalf("revoked device meshvpn bundle update unexpectedly succeeded:\n%s", string(updateOut))
	}
	if !strings.Contains(strings.ToLower(string(updateOut)), "unauthorized") && !strings.Contains(string(updateOut), "401") {
		t.Fatalf("revoked device bundle update error = %q, want unauthorized/401", string(updateOut))
	}

	// Wait for the node to poll the revocation and cut off the running client.
	extEventually(t, 10*time.Second, func() error {
		code, body, err := extHTTPGet(socksClient, targetURL)
		if err == nil {
			return fmt.Errorf("running revoked client still passed traffic: code=%d body=%q", code, body)
		}
		return nil
	})
	if code, body, err := extHTTPGet(httpProxyClient, targetURL); err == nil && code != http.StatusBadGateway {
		t.Fatalf("running revoked client HTTP proxy still passed traffic: code=%d body=%q", code, body)
	}

	// Restarting meshvpn run with the cached pre-revocation bundle must stay cut off.
	stopClient()
	clientLog2 := filepath.Join(tmp, "meshvpn-restarted.log")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("meshvpn-restarted.log:\n%s", subE2ETailLog(clientLog2))
		}
	})
	stopClient2 := installDocStartClient(t, meshvpnBin, clientLog2, proxyAddr,
		"run", "--state-dir", clientDir, "--listen", proxyAddr)
	defer stopClient2()

	if code, body, err := extHTTPGet(socksClient, targetURL); err == nil {
		t.Fatalf("restarted revoked client still passed traffic: code=%d body=%q", code, body)
	}
}

func installDocBuildBinary(t *testing.T, modDir, outPath, pkg, tags string) string {
	t.Helper()
	args := []string{"build", "-trimpath"}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, "-o", outPath, pkg)
	cmd := exec.Command("go", args...) //nolint:gosec // builds workspace binaries for test
	cmd.Dir = modDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build %s (%s): %v\n%s", filepath.Base(outPath), modDir, err, string(out))
	}
	return outPath
}

func installDocRun(t *testing.T, bin string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...) //nolint:gosec // built test binary
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %v failed: %v\nstdout:\n%s\nstderr:\n%s",
			filepath.Base(bin), args, err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

func installDocMustMatch(t *testing.T, pattern, text, label string) string {
	t.Helper()
	re := regexp.MustCompile(pattern)
	m := re.FindStringSubmatch(text)
	if len(m) < 2 {
		t.Fatalf("failed to parse %s from output:\n%s", label, text)
	}
	return m[1]
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%s mode = %04o, want 0600", path, perm)
	}
}

func installDocStartDaemon(t *testing.T, bin, logPath string, args ...string) (func(), <-chan struct{}) {
	t.Helper()
	logFile, err := os.Create(logPath) //nolint:gosec // temp test log
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...) //nolint:gosec // built test binary
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start %s: %v", filepath.Base(bin), err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	var once gosync.Once
	stop := func() {
		once.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				<-done
			}
			_ = logFile.Close()
		})
	}
	t.Cleanup(stop)
	return stop, done
}

func installDocStartClient(t *testing.T, bin, logPath, proxyAddr string, args ...string) func() {
	t.Helper()
	logFile, err := os.Create(logPath) //nolint:gosec // temp test log
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...) //nolint:gosec // built test binary
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = logFile.Close()
		t.Fatal(err)
	}
	cmd.Stdout = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start %s: %v", filepath.Base(bin), err)
	}
	ready := make(chan struct{})
	var readyOnce gosync.Once
	done := make(chan struct{})
	logDone := make(chan struct{})
	go func() {
		defer close(logDone)
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			line := sc.Text()
			_, _ = fmt.Fprintln(logFile, line)
			if strings.Contains(line, `"msg":"started"`) {
				readyOnce.Do(func() { close(ready) })
			}
		}
	}()
	go func() {
		_ = cmd.Wait()
		<-logDone
		close(done)
	}()
	var once gosync.Once
	stop := func() {
		once.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				<-done
			}
			_ = logFile.Close()
		})
	}
	t.Cleanup(stop)
	select {
	case <-ready:
	case <-done:
		t.Fatalf("meshvpn exited before listening on %s\nlog:\n%s", proxyAddr, subE2ETailLog(logPath))
	case <-time.After(15 * time.Second):
		stop()
		t.Fatalf("timed out waiting for meshvpn on %s\nlog:\n%s", proxyAddr, subE2ETailLog(logPath))
	}
	return stop
}

func installDocProxyClient(proxyURLStr string) *http.Client {
	u, err := url.Parse(proxyURLStr)
	if err != nil {
		panic(err)
	}
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(u),
			DisableKeepAlives: true,
		},
	}
}

func assertProxyTrafficOK(t *testing.T, label string, cli *http.Client, targetURL string) {
	t.Helper()
	extEventually(t, 15*time.Second, func() error {
		code, body, err := extHTTPGet(cli, targetURL)
		if err != nil {
			return fmt.Errorf("%s GET: %w", label, err)
		}
		if code != http.StatusOK || body != installDocTargetBody {
			return fmt.Errorf("%s GET: code=%d body=%q", label, code, body)
		}
		return nil
	})
}
