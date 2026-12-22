package compat_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/lab/compat"
)

// runLifecycleChecks verifies revocation (live stream cut-off + new dial
// rejection, while an unaffected second user keeps working) and both
// credential-generation and master-secret rotation with grace for xray and
// sing-box. It uses its own compat node so the main matrix node stays intact.
func runLifecycleChecks(t *testing.T, xrayBin, sbBin, realitySNI, camoDest, targetURL string, targetAddr string, record func(compat.MatrixResult, bool)) {
	t.Helper()
	if xrayBin == "" && sbBin == "" {
		return
	}

	// 1. User revocation (separate node per scenario so state is isolated).
	revEnv := setupCompatNode(t, realitySNI, camoDest, netip.MustParseAddrPort(targetAddr))
	defer func() { _ = revEnv.eng.Close() }()
	revNow := revEnv.nowSec

	if xrayBin != "" {
		xObs, err := compat.XrayProxyOutbounds(revEnv.sub.Xray)
		if err != nil {
			record(compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke", Format: "xray",
				Status: compat.StatusFail, Reason: err.Error(),
			}, true)
		} else {
			u2Sub := revEnv.subscribe(t, revEnv.devID2, revNow)
			for _, r := range runRevokeGroupXray(t, xrayBin, revEnv, xObs, u2Sub.Xray, targetURL, revNow) {
				record(r, true)
			}
		}
	}
	if sbBin != "" {
		revSBEnv := setupCompatNode(t, realitySNI, camoDest, netip.MustParseAddrPort(targetAddr))
		defer func() { _ = revSBEnv.eng.Close() }()
		sbObs, err := compat.SingBoxProxyOutbounds(revSBEnv.sub.SingBox)
		if err != nil {
			record(compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke", Format: "singbox",
				Status: compat.StatusFail, Reason: err.Error(),
			}, true)
		} else {
			u2Sub := revSBEnv.subscribe(t, revSBEnv.devID2, revSBEnv.nowSec)
			for _, r := range runRevokeGroupSingBox(t, sbBin, revSBEnv, sbObs, u2Sub.SingBox, targetURL, revSBEnv.nowSec) {
				record(r, true)
			}
		}
	}

	// 2. User credential-generation rotation (CredGen 0 -> 1 with CGrace).
	credEnv := setupCompatNode(t, realitySNI, camoDest, netip.MustParseAddrPort(targetAddr))
	defer func() { _ = credEnv.eng.Close() }()
	runRotationSuite(t, "cred-rotate", credEnv, xrayBin, sbBin, targetURL, func(now int64) {
		credEnv.st.Users[0].CredGen = 1
		credEnv.st.Users[0].CChangedAt = uint64(now) //nolint:gosec // current Unix timestamp is positive
		credEnv.st.Users[0].CGrace = 3600
	}, record)

	// 3. Master secret rotation (SecretGen 0 -> 1 with GGrace).
	secEnv := setupCompatNode(t, realitySNI, camoDest, netip.MustParseAddrPort(targetAddr))
	defer func() { _ = secEnv.eng.Close() }()
	runRotationSuite(t, "secret-rotate", secEnv, xrayBin, sbBin, targetURL, func(now int64) {
		master1 := make([]byte, 32)
		for i := range master1 {
			master1[i] = 0x77
		}
		credSec1, err := creds.CredSecret(master1, secEnv.st.NetworkID, 1)
		if err != nil {
			t.Fatalf("creds.CredSecret(gen1): %v", err)
		}
		nk1, err := creds.NodeKey(credSec1, secEnv.nodeID)
		if err != nil {
			t.Fatalf("creds.NodeKey(gen1): %v", err)
		}
		secEnv.sec.CredSecrets[1] = credSec1
		secEnv.sec.SecretGen = 1
		secEnv.sec.GRotatedAt = uint64(now) //nolint:gosec // current Unix timestamp is positive
		secEnv.sec.GGrace = 3600
		secEnv.nodeKeys[1] = nk1
	}, record)
}

type runningClient struct {
	transport string
	socksPort uint16
	logPath   string
	stop      func()
	holdErr   chan error
	holdResp  *http.Response
}

func startHoldRequest(socksAddr, targetURL string) (*http.Response, chan error, error) {
	dialer := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return socks5Connect(ctx, socksAddr, addr)
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:       dialer,
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, targetURL+"/hold", nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		_ = resp.Body.Close()
		return nil, nil, fmt.Errorf("hold initial byte: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		_, rerr := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		done <- rerr
	}()
	return resp, done, nil
}

func runRevokeGroupXray(t *testing.T, bin string, env *compatNodeEnv, obs []compat.XrayProfileOutbound, u2Profile []byte, targetURL string, nowSec int64) []compat.MatrixResult {
	t.Helper()
	var results []compat.MatrixResult
	var clients []*runningClient
	defer func() {
		for _, c := range clients {
			c.stop()
		}
	}()

	start := time.Now()
	for _, ob := range obs {
		socksPort := freeTCPPort(t)
		cfg, err := compat.AdaptXrayProfile(env.sub.Xray, socksPort, ob.Tag)
		if err != nil {
			results = append(results, compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-" + ob.Transport, Format: "xray",
				Status: compat.StatusFail, Reason: err.Error(),
			})
			continue
		}
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "xray-rev.json")
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		logPath, stop, err := startCoreProcess(t, bin, dir, "xray-rev.log", socksPort, "run", "-c", cfgPath)
		if err != nil {
			results = append(results, compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-" + ob.Transport, Format: "xray",
				Status: compat.StatusFail, Reason: err.Error(),
			})
			continue
		}
		addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
		if err := fetchViaSOCKS5(addr, targetURL); err != nil {
			stop()
			results = append(results, compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-" + ob.Transport, Format: "xray",
				Status: compat.StatusFail, Reason: fmt.Sprintf("pre-revoke probe failed: %v (log: %s)", err, tailLog(logPath)),
			})
			continue
		}
		resp, holdErr, err := startHoldRequest(addr, targetURL)
		if err != nil {
			stop()
			results = append(results, compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-" + ob.Transport, Format: "xray",
				Status: compat.StatusFail, Reason: fmt.Sprintf("open hold stream failed: %v (log: %s)", err, tailLog(logPath)),
			})
			continue
		}
		clients = append(clients, &runningClient{transport: ob.Transport, socksPort: socksPort, logPath: logPath, stop: stop, holdErr: holdErr, holdResp: resp})
	}

	// Start unaffected control client (user2) on the first outbound.
	u2Port := freeTCPPort(t)
	u2Cfg, err := compat.AdaptXrayProfile(u2Profile, u2Port, obs[0].Tag)
	if err != nil {
		results = append(results, compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-control-user2", Format: "xray",
			Status: compat.StatusFail, Reason: err.Error(),
		})
		return results
	}
	u2Dir := t.TempDir()
	u2Path := filepath.Join(u2Dir, "xray-u2.json")
	if err := os.WriteFile(u2Path, u2Cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	u2Log, u2Stop, err := startCoreProcess(t, bin, u2Dir, "xray-u2.log", u2Port, "run", "-c", u2Path)
	if err != nil {
		results = append(results, compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-control-user2", Format: "xray",
			Status: compat.StatusFail, Reason: err.Error(),
		})
		return results
	}
	defer u2Stop()

	// Suspend user1 and apply desired state to meshbox.
	env.st.Users[0].Status = compile.UserSuspended
	if err := env.apply(t, nowSec+1); err != nil {
		for _, c := range clients {
			results = append(results, compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-" + c.transport, Format: "xray",
				Status: compat.StatusFail, Reason: fmt.Sprintf("apply revoke: %v", err),
			})
		}
		return results
	}

	for _, c := range clients {
		results = append(results, checkRevokedClient("xray", pinnedXrayVersion, "xray", c, targetURL, start))
	}
	// Verify unaffected user2 still works.
	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", u2Port), targetURL); err != nil {
		results = append(results, compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-control-user2", Format: "xray",
			Status: compat.StatusFail, Reason: fmt.Sprintf("unaffected user2 failed after user1 revoke: %v (log: %s)", err, tailLog(u2Log)),
			DurationMS: time.Since(start).Milliseconds(),
		})
	} else {
		results = append(results, compat.MatrixResult{
			Core: "xray", CoreVersion: pinnedXrayVersion, Transport: "revoke-control-user2", Format: "xray",
			Status: compat.StatusPass, Reason: "unaffected user2 continued passing traffic after user1 revoke",
			DurationMS: time.Since(start).Milliseconds(),
		})
	}
	return results
}

func runRevokeGroupSingBox(t *testing.T, bin string, env *compatNodeEnv, obs []compat.SingBoxOutbound, u2Profile []byte, targetURL string, nowSec int64) []compat.MatrixResult {
	t.Helper()
	var results []compat.MatrixResult
	var clients []*runningClient
	defer func() {
		for _, c := range clients {
			c.stop()
		}
	}()

	start := time.Now()
	for _, ob := range obs {
		socksPort := freeTCPPort(t)
		cfg, err := compat.AdaptSingBoxProfile(env.sub.SingBox, socksPort, ob.Tag)
		if err != nil {
			results = append(results, compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-" + ob.Transport, Format: "singbox",
				Status: compat.StatusFail, Reason: err.Error(),
			})
			continue
		}
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sb-rev.json")
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		logPath, stop, err := startCoreProcess(t, bin, dir, "sb-rev.log", socksPort, "run", "-c", cfgPath)
		if err != nil {
			results = append(results, compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-" + ob.Transport, Format: "singbox",
				Status: compat.StatusFail, Reason: err.Error(),
			})
			continue
		}
		addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
		if err := fetchViaSOCKS5(addr, targetURL); err != nil {
			stop()
			results = append(results, compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-" + ob.Transport, Format: "singbox",
				Status: compat.StatusFail, Reason: fmt.Sprintf("pre-revoke probe failed: %v (log: %s)", err, tailLog(logPath)),
			})
			continue
		}
		resp, holdErr, err := startHoldRequest(addr, targetURL)
		if err != nil {
			stop()
			results = append(results, compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-" + ob.Transport, Format: "singbox",
				Status: compat.StatusFail, Reason: fmt.Sprintf("open hold stream failed: %v (log: %s)", err, tailLog(logPath)),
			})
			continue
		}
		clients = append(clients, &runningClient{transport: ob.Transport, socksPort: socksPort, logPath: logPath, stop: stop, holdErr: holdErr, holdResp: resp})
	}

	u2Port := freeTCPPort(t)
	u2Cfg, err := compat.AdaptSingBoxProfile(u2Profile, u2Port, obs[0].Tag)
	if err != nil {
		results = append(results, compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-control-user2", Format: "singbox",
			Status: compat.StatusFail, Reason: err.Error(),
		})
		return results
	}
	u2Dir := t.TempDir()
	u2Path := filepath.Join(u2Dir, "sb-u2.json")
	if err := os.WriteFile(u2Path, u2Cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	u2Log, u2Stop, err := startCoreProcess(t, bin, u2Dir, "sb-u2.log", u2Port, "run", "-c", u2Path)
	if err != nil {
		results = append(results, compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-control-user2", Format: "singbox",
			Status: compat.StatusFail, Reason: err.Error(),
		})
		return results
	}
	defer u2Stop()

	env.st.Users[0].Status = compile.UserSuspended
	if err := env.apply(t, nowSec+1); err != nil {
		for _, c := range clients {
			results = append(results, compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-" + c.transport, Format: "singbox",
				Status: compat.StatusFail, Reason: fmt.Sprintf("apply revoke: %v", err),
			})
		}
		return results
	}

	for _, c := range clients {
		results = append(results, checkRevokedClient("sing-box", pinnedSingBoxVersion, "singbox", c, targetURL, start))
	}
	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", u2Port), targetURL); err != nil {
		results = append(results, compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-control-user2", Format: "singbox",
			Status: compat.StatusFail, Reason: fmt.Sprintf("unaffected user2 failed after user1 revoke: %v (log: %s)", err, tailLog(u2Log)),
			DurationMS: time.Since(start).Milliseconds(),
		})
	} else {
		results = append(results, compat.MatrixResult{
			Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: "revoke-control-user2", Format: "singbox",
			Status: compat.StatusPass, Reason: "unaffected user2 continued passing traffic after user1 revoke",
			DurationMS: time.Since(start).Milliseconds(),
		})
	}
	return results
}

func checkRevokedClient(coreName, coreVer, format string, c *runningClient, targetURL string, start time.Time) compat.MatrixResult {
	res := compat.MatrixResult{
		Core: coreName, CoreVersion: coreVer, Transport: "revoke-" + c.transport, Format: format,
	}
	// 1. Live streaming connection must be terminated within 2s.
	select {
	case err := <-c.holdErr:
		_ = err // expected: server closed the revoked stream
	case <-time.After(2 * time.Second):
		res.Status = compat.StatusFail
		res.Reason = "live stream stayed open >2s after revocation"
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	// 2. Subsequent new request must fail.
	if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", c.socksPort), targetURL); err == nil {
		res.Status = compat.StatusFail
		res.Reason = "new request succeeded after revocation"
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	res.Status = compat.StatusPass
	res.Reason = "live stream cut off <=2s and new request rejected after revoke"
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func runRotationSuite(t *testing.T, label string, env *compatNodeEnv, xrayBin, sbBin, targetURL string, rotate func(now int64), record func(compat.MatrixResult, bool)) {
	t.Helper()
	oldSub := env.sub
	rotNow := env.nowSec + 10
	rotate(rotNow)
	if err := env.apply(t, rotNow); err != nil {
		if xrayBin != "" {
			record(compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: label, Format: "xray",
				Status: compat.StatusFail, Reason: fmt.Sprintf("apply rotation: %v", err),
			}, true)
		}
		if sbBin != "" {
			record(compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: label, Format: "singbox",
				Status: compat.StatusFail, Reason: fmt.Sprintf("apply rotation: %v", err),
			}, true)
		}
		return
	}
	newSub := env.subscribe(t, env.devID1, rotNow)

	// Run grace-period checks first, then expire grace and verify cut-off.
	if xrayBin != "" {
		xObs, err := compat.XrayProxyOutbounds(oldSub.Xray)
		if err != nil {
			record(compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: label, Format: "xray",
				Status: compat.StatusFail, Reason: err.Error(),
			}, true)
		} else {
			for _, ob := range xObs {
				r := verifyRotationGracePhase(t, "xray", pinnedXrayVersion, "xray", label+"-"+ob.Transport, xrayBin, oldSub.Xray, newSub.Xray, ob.Tag, targetURL, true)
				if r.Status == compat.StatusFail {
					record(r, true)
				}
			}
		}
	}
	if sbBin != "" {
		sbObs, err := compat.SingBoxProxyOutbounds(oldSub.SingBox)
		if err != nil {
			record(compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: label, Format: "singbox",
				Status: compat.StatusFail, Reason: err.Error(),
			}, true)
		} else {
			for _, ob := range sbObs {
				r := verifyRotationGracePhase(t, "sing-box", pinnedSingBoxVersion, "singbox", label+"-"+ob.Transport, sbBin, oldSub.SingBox, newSub.SingBox, ob.Tag, targetURL, true)
				if r.Status == compat.StatusFail {
					record(r, true)
				}
			}
		}
	}

	// Expire grace window (3600s + 1s).
	afterGrace := rotNow + 3601
	if err := env.apply(t, afterGrace); err != nil {
		if xrayBin != "" {
			record(compat.MatrixResult{
				Core: "xray", CoreVersion: pinnedXrayVersion, Transport: label, Format: "xray",
				Status: compat.StatusFail, Reason: fmt.Sprintf("apply post-grace: %v", err),
			}, true)
		}
		if sbBin != "" {
			record(compat.MatrixResult{
				Core: "sing-box", CoreVersion: pinnedSingBoxVersion, Transport: label, Format: "singbox",
				Status: compat.StatusFail, Reason: fmt.Sprintf("apply post-grace: %v", err),
			}, true)
		}
		return
	}

	if xrayBin != "" {
		xObs, err := compat.XrayProxyOutbounds(oldSub.Xray)
		if err == nil {
			for _, ob := range xObs {
				record(verifyRotationGracePhase(t, "xray", pinnedXrayVersion, "xray", label+"-"+ob.Transport, xrayBin, oldSub.Xray, newSub.Xray, ob.Tag, targetURL, false), true)
			}
		}
	}
	if sbBin != "" {
		sbObs, err := compat.SingBoxProxyOutbounds(oldSub.SingBox)
		if err == nil {
			for _, ob := range sbObs {
				record(verifyRotationGracePhase(t, "sing-box", pinnedSingBoxVersion, "singbox", label+"-"+ob.Transport, sbBin, oldSub.SingBox, newSub.SingBox, ob.Tag, targetURL, false), true)
			}
		}
	}
}

func verifyRotationGracePhase(t *testing.T, coreName, coreVer, format, transport, bin string, oldProfile, newProfile []byte, tag, targetURL string, expectOldOK bool) compat.MatrixResult {
	t.Helper()
	start := time.Now()
	phase := "post-grace"
	if expectOldOK {
		phase = "grace"
	}
	adapt := compat.AdaptXrayProfile
	argsFor := func(p string) []string { return []string{"run", "-c", p} }
	if coreName == "sing-box" {
		adapt = compat.AdaptSingBoxProfile
	}

	runOne := func(profile []byte, suffix string) error {
		port := freeTCPPort(t)
		cfg, err := adapt(profile, port, tag)
		if err != nil {
			return err
		}
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, suffix+".json")
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			return err
		}
		logPath, stop, err := startCoreProcess(t, bin, dir, suffix+".log", port, argsFor(cfgPath)...)
		if err != nil {
			return err
		}
		defer stop()
		if err := fetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", port), targetURL); err != nil {
			return fmt.Errorf("%w (log: %s)", err, tailLog(logPath))
		}
		return nil
	}

	oldErr := runOne(oldProfile, "old")
	newErr := runOne(newProfile, "new")
	res := compat.MatrixResult{
		Core: coreName, CoreVersion: coreVer, Transport: transport, Format: format,
		DurationMS: time.Since(start).Milliseconds(),
	}
	if expectOldOK {
		if oldErr != nil {
			res.Status, res.Reason = compat.StatusFail, fmt.Sprintf("%s: old subscription failed during grace: %v", phase, oldErr)
			return res
		}
		if newErr != nil {
			res.Status, res.Reason = compat.StatusFail, fmt.Sprintf("%s: refetched subscription failed during grace: %v", phase, newErr)
			return res
		}
		res.Status, res.Reason = compat.StatusPass, "old and refetched subscriptions passed during grace"
		return res
	}
	if oldErr == nil {
		res.Status, res.Reason = compat.StatusFail, "post-grace: old subscription unexpectedly succeeded after grace expired"
		return res
	}
	if newErr != nil {
		res.Status, res.Reason = compat.StatusFail, fmt.Sprintf("post-grace: refetched subscription failed: %v", newErr)
		return res
	}
	res.Status, res.Reason = compat.StatusPass, "old worked in grace and expired post-grace; refetched subscription passed"
	return res
}
