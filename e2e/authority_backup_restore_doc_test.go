//go:build with_utls && with_quic

package e2e_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/keys"
)

// TestAuthorityBackupRestoreDocEndToEnd covers tracker task MESH-366 (finding
// #4 of the 2026-12-24 architecture review: "losing the owner's laptop [or
// server] = losing the network"): `meshd backup` and `meshd restore`
// (docs/PILOT.md §9, server/cmd/meshd/backup.go) are proven here against a
// real running authority and a real already-enrolled device, not just the
// tar round-trip that server/cmd/meshd/backup_test.go already covers in
// isolation.
//
// Following docs/INSTALL.md and docs/PILOT.md §9 literally with the real
// built meshctl, meshd, and meshvpn binaries over loopback:
//  1. Bootstrap a one-node network (authority role only; no node/transport
//     setup is needed to prove authority-state continuity) and enroll one
//     device, exactly as TestInstallDocEndToEnd does for the full network.
//  2. Confirm the enrolled device can fetch a bundle.
//  3. Stop the authority, `meshd backup` its state, then destroy its key_dir
//     and data_dir entirely (and its secrets file), simulating total loss of
//     the host.
//  4. `meshd restore` from the archive into the same (now-empty) locations,
//     start a fresh authority process from the restored state, and confirm
//     the same already-enrolled device can still fetch a bundle with no
//     re-enrollment: the invite, device record, and trust chain all survived
//     the restore.
func TestAuthorityBackupRestoreDocEndToEnd(t *testing.T) {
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

	authPort := subE2EFreeTCPPort(t)
	authURL := "https://127.0.0.1:" + strconv.Itoa(int(authPort))

	// 1. meshd init-keys --dir ... --authority --json
	serverKeyDir := filepath.Join(tmp, "meshd-keys")
	initKeysOut := installDocRun(t, meshdBin, "init-keys", "--dir", serverKeyDir, "--authority", "--json")
	var srvPub keys.PublicInfo
	if err := json.Unmarshal([]byte(initKeysOut), &srvPub); err != nil {
		t.Fatalf("parse meshd init-keys JSON: %v\noutput:\n%s", err, initKeysOut)
	}
	if srvPub.NodeID == "" || srvPub.SignKey == "" || srvPub.IssuerKey == "" {
		t.Fatalf("incomplete meshd init-keys output: %+v", srvPub)
	}

	// meshvpn keygen --state-dir ...
	clientDir := filepath.Join(tmp, "client-state")
	keygenOut := installDocRun(t, meshvpnBin, "keygen", "--state-dir", clientDir)
	devBoxKey := installDocMustMatch(t, `box_public_key:\s*([0-9a-f]{64})`, keygenOut, "box_public_key")

	// Owner side via the real meshctl binary.
	adminDir := filepath.Join(tmp, "meshctl-state")
	authSpec := authURL + "|signkey=" + srvPub.SignKey
	initOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"init",
		"--name", "meshvpn-backup-restore",
		"--authority", authSpec,
		"--offline",
		"--no-passphrase",
	)
	netIDHex := installDocMustMatch(t, `network_id:\s*([0-9a-f]{64})`, initOut, "network_id")

	installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"key", "add",
		"--authority-issuer",
		"--public-key", srvPub.IssuerKey,
		"--label", "authority-issuer",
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

	netIDFile := filepath.Join(tmp, "network_id")
	if err := os.WriteFile(netIDFile, []byte(netIDHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meshdDataDir := filepath.Join(tmp, "meshd-data")
	meshdCfgPath := filepath.Join(tmp, "meshd.json")
	writeAuthorityOnlyConfig(t, meshdCfgPath, netIDFile, serverKeyDir, meshdDataDir, secretsPath, authPort)

	meshdLog := filepath.Join(tmp, "meshd.log")
	stopMeshd, meshdDone := installDocStartDaemon(t, meshdBin, meshdLog, "run", "--config", meshdCfgPath)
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
	waitAuthorityHealth(t, httpPinned, authURL, meshdDone, meshdLog)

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

	syncOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "sync", "push", "--no-passphrase")
	if !strings.Contains(syncOut, "status=OK") {
		t.Fatalf("meshctl sync push did not report status=OK:\n%s", syncOut)
	}

	invitePath := filepath.Join(tmp, "invite.json")
	installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"device", "invite",
		"--device", deviceIDHex,
		"--out", invitePath,
		"--no-passphrase",
	)
	enrollOut := installDocRun(t, meshvpnBin, "enroll", invitePath, "--state-dir", clientDir)
	if !strings.Contains(enrollOut, "enrolled ") || !strings.Contains(enrollOut, "device="+deviceIDHex) {
		t.Fatalf("unexpected meshvpn enroll output: %q", enrollOut)
	}

	// 2. Pre-backup: the enrolled device can fetch a bundle.
	installDocRun(t, meshvpnBin, "bundle", "update", "--state-dir", clientDir, "--timeout", "10s")

	// 3. Stop the authority, back up its state, then destroy the host.
	stopMeshd()
	archivePath := filepath.Join(tmp, "meshd-backup.tar")
	backupOut := installDocRun(t, meshdBin, "backup", "--config", meshdCfgPath, archivePath)
	if !strings.Contains(backupOut, "backup written") {
		t.Fatalf("unexpected meshd backup output: %q", backupOut)
	}
	assertMode0600(t, archivePath)
	signKeyRaw, err := os.ReadFile(filepath.Join(serverKeyDir, "sign.key")) //nolint:gosec // G304: fixed filename in test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(backupOut, strings.TrimSpace(string(signKeyRaw))) {
		t.Fatal("meshd backup stdout contains key material")
	}

	if err := os.RemoveAll(serverKeyDir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(meshdDataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(secretsPath); err != nil {
		t.Fatal(err)
	}

	// 4. Restore into the same, now-empty locations and start a fresh
	// authority process from the restored state.
	restoreOut := installDocRun(t, meshdBin, "restore", "--config", meshdCfgPath, archivePath)
	if !strings.Contains(restoreOut, "restored:") {
		t.Fatalf("unexpected meshd restore output: %q", restoreOut)
	}
	restoredSignKeyRaw, err := os.ReadFile(filepath.Join(serverKeyDir, "sign.key")) //nolint:gosec // G304: fixed filename in test temp dir
	if err != nil {
		t.Fatalf("restored sign.key missing: %v", err)
	}
	if string(restoredSignKeyRaw) != string(signKeyRaw) {
		t.Fatal("restored sign.key differs from the backed-up one")
	}

	meshdLog2 := filepath.Join(tmp, "meshd-restored.log")
	_, meshdDone2 := installDocStartDaemon(t, meshdBin, meshdLog2, "run", "--config", meshdCfgPath)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("meshd-restored.log:\n%s", subE2ETailLog(meshdLog2))
		}
	})
	waitAuthorityHealth(t, httpPinned, authURL, meshdDone2, meshdLog2)

	// The same already-enrolled device, with no re-enrollment, still fetches a
	// bundle from the restored authority.
	installDocRun(t, meshvpnBin, "bundle", "update", "--state-dir", clientDir, "--timeout", "10s")
}

// writeAuthorityOnlyConfig writes a meshd config with the authority role only
// (no node/transport setup), which is all authority-state backup/restore
// continuity needs.
func writeAuthorityOnlyConfig(t *testing.T, path, netIDFile, keyDir, dataDir, secretsFile string, authPort uint16) {
	t.Helper()
	cfg := map[string]any{
		"roles":           []string{"authority"},
		"network_id_file": netIDFile,
		"key_dir":         keyDir,
		"data_dir":        dataDir,
		"log_level":       "info",
		"authority": map[string]any{
			"listen_addr":  "127.0.0.1:" + strconv.Itoa(int(authPort)),
			"secrets_file": secretsFile,
		},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// waitAuthorityHealth polls /v1/health until the authority answers 200 or
// fails the test if the daemon exits first or the deadline passes.
func waitAuthorityHealth(t *testing.T, cli *http.Client, authURL string, done <-chan struct{}, logPath string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case <-done:
			t.Fatalf("meshd exited before serving /v1/health\nlog:\n%s", subE2ETailLog(logPath))
		default:
		}
		resp, err := cli.Get(authURL + csync.PathHealth)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("meshd /v1/health not ready: %v\nlog:\n%s", err, subE2ETailLog(logPath))
		}
		time.Sleep(100 * time.Millisecond)
	}
}
