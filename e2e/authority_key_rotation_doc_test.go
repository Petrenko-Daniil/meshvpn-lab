//go:build with_utls && with_quic

package e2e_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"meshvpn.local/server/keys"
)

// TestKeyRotationDocEndToEnd covers tracker task MESH-366's rotation half:
// CONTROL_PLANE.md §3 documents that "public keys cannot be mutated via
// UpdateKey (rotate via AddKey + RemoveKey)", and §7's compromise-blast-radius
// table prescribes exactly this for an admin/service key response
// (`RemoveKey{mode: full}`) and names "Recovery quorum rotation" for root/
// master_secret. This test exercises the *planned*, single-signer case of
// that already-specified AddKey+RemoveKey primitive for both an admin key
// and the root key itself, end to end against a real authority and a real
// already-enrolled device, using `meshctl key add`/`key revoke`/`sync push`
// (core/internal/meshctl's BuildAddKeyAUM/BuildRemoveKeyAUM, unchanged) plus
// one small CLI addition: `meshctl key add --role root`/`--root`, which this
// change adds (core/internal/meshctl/cli.go's cmdKeyAdd previously only
// accepted --role admin|service; the chain-level primitive it calls already
// supported chain.RoleRoot).
//
// `--mode forward` (not `full`) is used throughout: CONTROL_PLANE.md §3
// documents that a `full` revoke invalidates the revoked key's *past* signed
// ops unless anchored (`checkSigner`/`revokedFull`), while `forward` only
// blocks the key from signing *new* ops — the documented choice for planned
// rotation/decommission, as opposed to `full` for actual compromise
// (CONTROL_PLANE.md §3 and §7's issuer-key and compromise-table language).
//
// What this test deliberately does NOT attempt: rotating the root key when
// the *old* root key is unavailable (lost or compromised). meshctl's chain-
// mutation commands (key add/revoke/grant-res) all sign exclusively with the
// single owner.key file `meshctl init` writes once (`OwnerSecrets.RootKey()`);
// there is no CLI path to point future chain signing at a newly added root
// key's own saved material, and no multi-party signing ceremony to combine
// partial signatures from recovery keys (CONTROL_PLANE.md §7's "Recovery
// quorum rotation" has no implementation anywhere in this repository, and
// `meshctl init`'s documented INSTALL.md flow passes no `--recovery`, so a
// network bootstrapped exactly as documented has zero recovery keys). This
// test proves that gap too (phase 2, step 6): after a root swap, any further
// chain mutation signed with the now-forward-revoked old root is rejected,
// and there is today no tooling to sign one with the new root instead.
func TestKeyRotationDocEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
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

	serverKeyDir := filepath.Join(tmp, "meshd-keys")
	initKeysOut := installDocRun(t, meshdBin, "init-keys", "--dir", serverKeyDir, "--authority", "--json")
	var srvPub keys.PublicInfo
	if err := json.Unmarshal([]byte(initKeysOut), &srvPub); err != nil {
		t.Fatalf("parse meshd init-keys JSON: %v\noutput:\n%s", err, initKeysOut)
	}

	clientDir := filepath.Join(tmp, "client-state")
	keygenOut := installDocRun(t, meshvpnBin, "keygen", "--state-dir", clientDir)
	devBoxKey := installDocMustMatch(t, `box_public_key:\s*([0-9a-f]{64})`, keygenOut, "box_public_key")

	adminDir := filepath.Join(tmp, "meshctl-state")
	authSpec := authURL + "|signkey=" + srvPub.SignKey
	// --recovery defaults to 0, matching docs/INSTALL.md's documented flow
	// exactly (it never passes --recovery); see the "stuck" check in phase 2.
	initOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"init",
		"--name", "meshvpn-key-rotation",
		"--authority", authSpec,
		"--offline",
		"--no-passphrase",
	)
	netIDHex := installDocMustMatch(t, `network_id:\s*([0-9a-f]{64})`, initOut, "network_id")
	oldAdminKID := installDocMustMatch(t, `admin_key_id:\s*([0-9a-f]{64})`, initOut, "admin_key_id")
	oldRootKID := installDocMustMatch(t, `root_key_id:\s*([0-9a-f]{64})`, initOut, "root_key_id")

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

	netIDFile := filepath.Join(tmp, "network_id")
	if err := os.WriteFile(netIDFile, []byte(netIDHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meshdDataDir := filepath.Join(tmp, "meshd-data")
	meshdCfgPath := filepath.Join(tmp, "meshd.json")
	writeAuthorityOnlyConfig(t, meshdCfgPath, netIDFile, serverKeyDir, meshdDataDir, secretsPath, authPort)

	meshdLog := filepath.Join(tmp, "meshd.log")
	_, meshdDone := installDocStartDaemon(t, meshdBin, meshdLog, "run", "--config", meshdCfgPath)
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

	userOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "user", "add", "--name", "admin", "--offline", "--no-passphrase")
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

	mustSyncPushOK(t, meshctlBin, adminDir)

	invitePath := filepath.Join(tmp, "invite.json")
	installDocRun(t, meshctlBin, "--state-dir", adminDir, "device", "invite", "--device", deviceIDHex, "--out", invitePath, "--no-passphrase")
	installDocRun(t, meshvpnBin, "enroll", invitePath, "--state-dir", clientDir)

	// Baseline: the enrolled device can fetch a bundle before any rotation.
	installDocRun(t, meshvpnBin, "bundle", "update", "--state-dir", clientDir, "--timeout", "10s")

	// --- Phase 1: admin key rotation (planned, forward revoke) ---
	//
	// `sync push` itself authenticates (mTLS) as whatever key resolves as the
	// signer (--admin-key, defaulting to active_admin: core/internal/meshctl's
	// cmdSync calls w.ResolveAdminKey(g.adminKey, ...) for its own ClientKey,
	// not just for the op it carries). So the new admin key is added and
	// pushed, and the old one is revoked and that revocation pushed, all
	// while still authenticating as the old (still-authority-trusted) admin
	// key; --set-active is deliberately not used here, since flipping
	// active_admin before the authority has even learned the new key would
	// make that same push authenticate as a key the authority doesn't trust
	// yet. Only once both changes have landed does --admin-key start naming
	// the new key explicitly (there is no standalone "set active" command).

	addAdminOut := installDocRun(t, meshctlBin,
		"--state-dir", adminDir,
		"key", "add",
		"--role", "admin",
		"--label", "admin-2",
		"--no-passphrase",
	)
	newAdminKID := installDocMustMatch(t, `Added key ([0-9a-f]{64})`, addAdminOut, "new admin key_id")
	if newAdminKID == oldAdminKID {
		t.Fatal("new admin key_id must differ from the old one")
	}
	mustSyncPushOK(t, meshctlBin, adminDir) // still authenticates as old admin; delivers AddKey(new admin)

	installDocRun(t, meshctlBin, "--state-dir", adminDir, "key", "revoke", "--id", oldAdminKID, "--mode", "forward", "--no-passphrase")
	mustSyncPushOK(t, meshctlBin, adminDir) // still authenticates as old admin (not yet revoked server-side until this lands); delivers RemoveKey(old admin, forward)

	// The new admin key signs a new op, accepted by the authority: the trust
	// chain now trusts it for new operations.
	installDocRun(t, meshctlBin, "--state-dir", adminDir, "user", "add", "--name", "admin2", "--admin-key", newAdminKID, "--offline", "--no-passphrase")
	mustSyncPushAs(t, meshctlBin, adminDir, newAdminKID)

	// The device enrolled before the rotation (its Device/User Put ops were
	// authored by the now-forward-revoked old admin key) is unaffected:
	// forward revoke does not invalidate the key's past ops, only its future
	// ones (CONTROL_PLANE.md §3).
	installDocRun(t, meshvpnBin, "bundle", "update", "--state-dir", clientDir, "--timeout", "10s")

	// The old admin key, once forward-revoked, can no longer sign new ops.
	mustFail(t, meshctlBin, "--state-dir", adminDir, "user", "add", "--name", "admin-old-attempt", "--admin-key", oldAdminKID, "--offline", "--no-passphrase")

	// --- Phase 2: root key rotation (planned, forward revoke) ---
	//
	// From here on, every sync push must keep naming --admin-key newAdminKID
	// explicitly: active_admin in this workspace's config is still the old,
	// now-revoked admin key (there was never a point at which flipping it
	// was safe to do, per phase 1's comment above), and root-level AddKey/
	// RemoveKey AUMs are signed with owner.key (root) regardless of
	// --admin-key, which only selects the op-level (admin) signer.

	addRootOut := installDocRun(t, meshctlBin, "--state-dir", adminDir, "key", "add", "--root", "--label", "root-2", "--no-passphrase")
	newRootKID := installDocMustMatch(t, `Added key ([0-9a-f]{64})`, addRootOut, "new root key_id")
	if newRootKID == oldRootKID {
		t.Fatal("new root key_id must differ from the old one")
	}
	mustSyncPushAs(t, meshctlBin, adminDir, newAdminKID)

	installDocRun(t, meshctlBin, "--state-dir", adminDir, "key", "revoke", "--id", oldRootKID, "--mode", "forward", "--no-passphrase")
	mustSyncPushAs(t, meshctlBin, adminDir, newAdminKID)

	// The device's trust does not depend on which key currently holds the
	// root role (admin/issuer admissions are not cascade-revoked when their
	// admitting root is later retired): it keeps working across the swap.
	installDocRun(t, meshvpnBin, "bundle", "update", "--state-dir", clientDir, "--timeout", "10s")

	// The documented gap: meshctl's chain-mutation commands sign exclusively
	// with owner.key (the original root). With the old root now
	// forward-revoked and no CLI path to sign with the new root's own saved
	// key material instead, every further chain mutation is stuck.
	mustFail(t, meshctlBin, "--state-dir", adminDir, "key", "add", "--role", "admin", "--label", "admin-3", "--no-passphrase")
}

func mustSyncPushOK(t *testing.T, meshctlBin, adminDir string) {
	t.Helper()
	out := installDocRun(t, meshctlBin, "--state-dir", adminDir, "sync", "push", "--no-passphrase")
	if !strings.Contains(out, "status=OK") {
		t.Fatalf("meshctl sync push did not report status=OK:\n%s", out)
	}
}

func mustSyncPushAs(t *testing.T, meshctlBin, adminDir, adminKeyHex string) {
	t.Helper()
	out := installDocRun(t, meshctlBin, "--state-dir", adminDir, "sync", "push", "--admin-key", adminKeyHex, "--no-passphrase")
	if !strings.Contains(out, "status=OK") {
		t.Fatalf("meshctl sync push did not report status=OK:\n%s", out)
	}
}

func mustFail(t *testing.T, bin string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...) //nolint:gosec // built test binary
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("%s %v unexpectedly succeeded:\n%s", filepath.Base(bin), args, string(out))
	}
	return string(out)
}
