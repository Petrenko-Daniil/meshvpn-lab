package fieldagent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/lab/fieldagent"
	"meshvpn.local/lab/fieldagent/collector"
)

const platform = "linux/amd64"

// fixture is a collector on loopback and an installed agent directory.
type fixture struct {
	t    *testing.T
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	data string // collector data
	reps string
	srv  *httptest.Server
	dir  string
	exe  string
	now  time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, priv: priv, pub: pub, data: t.TempDir(), reps: t.TempDir(), dir: t.TempDir(), now: time.Now()}
	testers := filepath.Join(f.data, "testers")
	f.write(testers, "alice "+collector.TokenHash("tok")+"\n")
	f.srv = httptest.NewTLSServer(&collector.Server{Secret: "s3cret", TestersFile: testers, DataDir: f.data, ReportDir: f.reps})
	t.Cleanup(f.srv.Close)
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	cfg, err := json.Marshal(fieldagent.Config{CollectorURL: f.srv.URL + "/s3cret/", CertSHA256: hex.EncodeToString(sum[:]), Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(f.dir, "config.json"), string(cfg))
	f.exe = filepath.Join(f.dir, "fieldagent")
	f.write(f.exe, "build-1")
	return f
}

func (f *fixture) write(path, s string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) read(path string) string {
	f.t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // own directory or operator path
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (f *fixture) manifest(seq uint64, u *fieldagent.Update, checks ...fieldagent.Check) fieldagent.Manifest {
	return fieldagent.Manifest{
		V: 1, Seq: seq, Issued: f.now.Unix(), Expires: f.now.Add(time.Hour).Unix(),
		IntervalSec: 900, Checks: checks, Update: u,
	}
}

func (f *fixture) publish(m fieldagent.Manifest) {
	f.t.Helper()
	b, err := fieldagent.Sign(m, f.priv)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(filepath.Join(f.data, "manifest.json"), string(b))
}

// release publishes content as a new build and returns the update.
func (f *fixture) release(build int, content string) *fieldagent.Update {
	sum := sha256.Sum256([]byte(content))
	sha := hex.EncodeToString(sum[:])
	f.write(filepath.Join(f.data, "bin", sha), content)
	return &fieldagent.Update{Build: build, Artifacts: map[string]fieldagent.Artifact{platform: {SHA256: sha, Size: int64(len(content))}}}
}

func (f *fixture) agent(build int) *fieldagent.Agent {
	return &fieldagent.Agent{
		Dir: f.dir, Exe: f.exe, Build: build, Platform: platform,
		Keys: []ed25519.PublicKey{f.pub}, Now: func() time.Time { return f.now }, AllowPrivate: true,
		SelfCheck: func(context.Context, string, string) error { return nil },
		NetCheck:  func(context.Context, string) error { return nil },
	}
}

func (f *fixture) run(a *fieldagent.Agent) {
	f.t.Helper()
	if err := a.Run(context.Background()); err != nil {
		f.t.Log(f.read(filepath.Join(f.dir, "agent.log")))
		f.t.Fatal(err)
	}
}

func (f *fixture) reports() []fieldagent.Report {
	f.t.Helper()
	files, _ := filepath.Glob(filepath.Join(f.reps, "alice", "*.json"))
	var out []fieldagent.Report
	for _, p := range files {
		var r fieldagent.Report
		if err := json.Unmarshal([]byte(f.read(p)), &r); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (f *fixture) tcpCheck() fieldagent.Check {
	return fieldagent.Check{ID: "tcp", Type: fieldagent.CheckTCP, Addr: f.srv.Listener.Addr().String()}
}

func TestRunChecksAndReport(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(5, nil, f.tcpCheck()))
	f.run(f.agent(1))
	f.run(f.agent(1)) // within the interval: nothing new
	r := f.reports()
	if len(r) != 1 || r[0].Seq != 5 || len(r[0].Results) != 1 || !r[0].Results[0].OK {
		t.Fatalf("reports: %+v", r)
	}
	if strings.Contains(f.read(filepath.Join(f.dir, "agent.log")), "s3cret") {
		t.Fatal("secret path in the log")
	}
}

func TestOfflineSpoolAndCachedManifest(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, nil, f.tcpCheck()))
	f.run(f.agent(1))
	cfg := f.read(filepath.Join(f.dir, "config.json"))
	f.write(filepath.Join(f.dir, "config.json"), strings.Replace(cfg, f.srv.URL, "https://127.0.0.1:1", 1))
	f.now = f.now.Add(20 * time.Minute)
	f.run(f.agent(1))
	if n, _ := filepath.Glob(filepath.Join(f.dir, "spool", "*.json")); len(n) != 1 {
		t.Fatalf("spool: %v", n)
	}
	f.write(filepath.Join(f.dir, "config.json"), cfg)
	f.run(f.agent(1))
	if n, _ := filepath.Glob(filepath.Join(f.dir, "spool", "*.json")); len(n) != 0 || len(f.reports()) != 2 {
		t.Fatalf("spool %v, reports %d", n, len(f.reports()))
	}
}

func TestWrongPinSendsNothing(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, nil, f.tcpCheck()))
	cfg := f.read(filepath.Join(f.dir, "config.json"))
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	f.write(filepath.Join(f.dir, "config.json"), strings.Replace(cfg, hex.EncodeToString(sum[:]), strings.Repeat("0", 64), 1))
	if err := f.agent(1).Run(context.Background()); err == nil {
		t.Fatal("accepted a certificate that does not match the pin")
	}
}

func TestOpenRejects(t *testing.T) {
	f := newFixture(t)
	keys := []ed25519.PublicKey{f.pub}
	good := f.manifest(1, nil)
	data, err := fieldagent.Sign(good, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fieldagent.Open(data, keys, f.now); err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := fieldagent.Open(data, []ed25519.PublicKey{other}, f.now); !errors.Is(err, fieldagent.ErrSignature) {
		t.Fatalf("foreign key: %v", err)
	}
	var env fieldagent.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	env.Payload = []byte(strings.Replace(string(env.Payload), `"seq":1`, `"seq":9`, 1))
	tampered, _ := json.Marshal(env)
	if _, _, err := fieldagent.Open(tampered, keys, f.now); !errors.Is(err, fieldagent.ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
	if _, _, err := fieldagent.Open(data, keys, f.now.Add(2*time.Hour)); !errors.Is(err, fieldagent.ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if _, _, err := fieldagent.Open(data, keys, f.now.Add(-48*time.Hour)); !errors.Is(err, fieldagent.ErrExpired) {
		t.Fatalf("from the future: %v", err)
	}
}

func TestManifestLimits(t *testing.T) {
	f := newFixture(t)
	c := fieldagent.Check{ID: "a", Type: fieldagent.CheckTCP, Addr: "192.0.2.1:443"}
	many := make([]fieldagent.Check, fieldagent.MaxChecks+1)
	for i := range many {
		many[i] = c
		many[i].ID = "c" + string(rune('A'+i%26)) + string(rune('A'+i/26))
	}
	with := func(edit func(*fieldagent.Check)) fieldagent.Manifest {
		x := c
		edit(&x)
		return f.manifest(1, nil, x)
	}
	long := f.manifest(1, nil)
	long.Expires = long.Issued + int64((31 * 24 * time.Hour).Seconds())
	fast := f.manifest(1, nil)
	fast.IntervalSec = 60
	for name, m := range map[string]fieldagent.Manifest{
		"too many":  f.manifest(1, nil, many...),
		"duplicate": f.manifest(1, nil, c, c),
		"count":     with(func(c *fieldagent.Check) { c.Count = 11 }),
		"timeout":   with(func(c *fieldagent.Check) { c.TimeoutMS = 31000 }),
		"bytes":     with(func(c *fieldagent.Check) { c.MaxBytes = fieldagent.MaxCheckBytes + 1 }),
		"type":      with(func(c *fieldagent.Check) { c.Type = "shell" }),
		"node name": with(func(c *fieldagent.Check) {
			c.Type, c.URL, c.MaxBytes = fieldagent.CheckTunnel, "https://192.0.2.1/", 1
			c.Node = &fieldagent.Node{Protocol: "ssh", Server: "192.0.2.1", Port: 22, Secret: "x"}
		}),
		"tunnel host name": with(func(c *fieldagent.Check) {
			c.Type, c.Addr, c.URL, c.MaxBytes = fieldagent.CheckTunnel, "", "https://example.com/", 1
			c.Node = &fieldagent.Node{Protocol: "trojan", Server: "192.0.2.1", Port: 443, Secret: "x"}
		}),
		"lifetime": long,
		"interval": fast,
	} {
		if _, err := fieldagent.Sign(m, f.priv); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSequenceRollbackRefused(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(7, nil))
	f.run(f.agent(1))
	old := f.tcpCheck()
	old.ID = "replayed"
	for _, seq := range []uint64{6, 7} { // older, and same number with other content
		f.publish(f.manifest(seq, f.release(9, "evil"), old))
		f.now = f.now.Add(20 * time.Minute)
		f.run(f.agent(1))
	}
	if f.read(f.exe) != "build-1" {
		t.Fatal("update applied from a replayed manifest")
	}
	for _, r := range f.reports() {
		if len(r.Results) != 0 || r.Seq != 7 {
			t.Fatalf("ran a replayed manifest: %+v", r)
		}
	}
}

func TestUpdateApplyConfirmAndReport(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, f.release(2, "build-2")))
	var checked string
	a := f.agent(1)
	a.SelfCheck = func(_ context.Context, bin, _ string) error { checked = f.read(bin); return nil }
	f.run(a)
	old := filepath.Join(f.dir, "fieldagent-old")
	if checked != "build-2" || f.read(f.exe) != "build-2" || f.read(old) != "build-1" {
		t.Fatalf("checked %q, exe %q", checked, f.read(f.exe))
	}
	f.run(f.agent(2))
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old binary kept after confirmation")
	}
	r := f.reports()
	if len(r) != 1 || r[0].Build != 2 || len(r[0].Events) != 1 || r[0].Events[0] != "updated:2" {
		t.Fatalf("reports: %+v", r)
	}
}

func TestUpdateRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		build   int
		tamper  string
		badSelf bool
	}{
		"downgrade":         {build: 1},
		"tampered":          {build: 3, tamper: "build-X"},
		"longer":            {build: 3, tamper: "build-3 and more"},
		"self-check failed": {build: 3, badSelf: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			u := f.release(tc.build, "build-3")
			if tc.tamper != "" {
				f.write(filepath.Join(f.data, "bin", u.Artifacts[platform].SHA256), tc.tamper)
			}
			f.publish(f.manifest(1, u, f.tcpCheck()))
			a := f.agent(2)
			a.SelfCheck = func(context.Context, string, string) error {
				if !tc.badSelf {
					t.Error("self-check ran on an unverified or older binary")
				}
				return errors.New("does not start")
			}
			f.run(a)
			if f.read(f.exe) != "build-1" {
				t.Fatal("executable replaced")
			}
			if _, err := os.Stat(filepath.Join(f.dir, "fieldagent-new")); !os.IsNotExist(err) {
				t.Fatal("rejected binary left behind")
			}
			if len(f.reports()) != 1 {
				t.Fatal("checks did not run")
			}
		})
	}
}

func TestRollbackWhenNewBuildKeepsDying(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, f.release(2, "build-2")))
	f.run(f.agent(1))
	// Build 2 dies in every run: a panic skips the end of Run, leaving the
	// start counted.
	for range 3 {
		func() {
			defer func() { _ = recover() }()
			a := f.agent(2)
			a.Now = func() time.Time { panic("crash") }
			_ = a.Run(context.Background())
		}()
	}
	f.run(f.agent(2)) // the fourth start restores the previous binary
	if f.read(f.exe) != "build-1" {
		t.Fatalf("not rolled back: %q", f.read(f.exe))
	}
	f.run(f.agent(1))
	if f.read(f.exe) != "build-1" {
		t.Fatal("the bad build was installed again")
	}
	r := f.reports()
	if len(r) == 0 || r[len(r)-1].Events[len(r[len(r)-1].Events)-1] != "rolled_back:2" {
		t.Fatalf("reports: %+v", r)
	}
}

func TestSelfCheck(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, f.release(2, "build-2")))
	bin := filepath.Join(f.dir, "candidate")
	f.write(bin, "build-2")
	m := filepath.Join(f.dir, "manifest.json")
	f.write(m, f.read(filepath.Join(f.data, "manifest.json")))
	keys := []ed25519.PublicKey{f.pub}
	check := func(build int, keys []ed25519.PublicKey) error {
		return fieldagent.SelfCheck(context.Background(), bin, m, platform, build, keys, f.now)
	}
	if err := check(2, keys); err != nil {
		t.Fatal(err)
	}
	if check(3, keys) == nil {
		t.Error("wrong build number accepted")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if check(2, []ed25519.PublicKey{other}) == nil {
		t.Error("build with another pinned key accepted")
	}
	f.srv.Close()
	if check(2, keys) == nil {
		t.Error("a build that cannot reach the collector accepted")
	}
}

// update brings the fixture to an installed, unconfirmed build 2.
func (f *fixture) update() {
	f.t.Helper()
	f.publish(f.manifest(1, f.release(2, "build-2")))
	f.run(f.agent(1))
	if f.read(f.exe) != "build-2" {
		f.t.Fatal("not updated")
	}
}

func (f *fixture) config(edit func(*fieldagent.Config)) {
	f.t.Helper()
	path := filepath.Join(f.dir, "config.json")
	var c fieldagent.Config
	if err := json.Unmarshal([]byte(f.read(path)), &c); err != nil {
		f.t.Fatal(err)
	}
	edit(&c)
	b, err := json.Marshal(c)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(path, string(b))
}

const dead = "https://127.0.0.1:1/x/"

// offlineRuns runs build 2 while it gets no manifest.
func (f *fixture) offlineRuns(n int, a func() *fieldagent.Agent) {
	for range n {
		f.now = f.now.Add(15 * time.Minute)
		_ = a().Run(context.Background())
	}
}

func TestBlockedCollectorDoesNotRollBack(t *testing.T) {
	f := newFixture(t)
	f.update()
	f.config(func(c *fieldagent.Config) { c.CollectorURL = dead })
	f.offlineRuns(20, func() *fieldagent.Agent {
		a := f.agent(2)
		a.NetCheck = func(context.Context, string) error { return errors.New("blocked for the old one too") }
		return a
	})
	if f.read(f.exe) != "build-2" || f.read(filepath.Join(f.dir, "fieldagent-old")) != "build-1" {
		t.Fatal("rolled back because the collector was blocked")
	}
}

func TestBuildThatCannotFetchRollsBack(t *testing.T) {
	f := newFixture(t)
	f.update()
	// Build 2 gets nothing, while the previous binary (the fake NetCheck) does.
	f.config(func(c *fieldagent.Config) { c.CollectorURL = dead })
	asked := ""
	broken := func() *fieldagent.Agent {
		a := f.agent(2)
		a.NetCheck = func(_ context.Context, bin string) error { asked = f.read(bin); return nil }
		return a
	}
	f.offlineRuns(7, broken)
	if f.read(f.exe) != "build-2" || asked != "" {
		t.Fatal("too early")
	}
	f.offlineRuns(1, broken)
	if f.read(f.exe) != "build-1" || asked != "build-1" {
		t.Fatalf("not rolled back: %q, asked %q", f.read(f.exe), asked)
	}
}

func TestUnknownContentDoesNotBlockUpdates(t *testing.T) {
	f := newFixture(t)
	u := f.release(2, "build-2")
	payload := func(update *fieldagent.Update) []byte {
		b, err := json.Marshal(f.manifest(1, update, f.tcpCheck()))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		m["new_top_field"] = 1
		m["checks"] = append(m["checks"].([]any),
			map[string]any{"id": "future", "type": "traceroute", "addr": "192.0.2.1:1"},
			map[string]any{"id": "extended", "type": "tcp", "addr": f.srv.Listener.Addr().String(), "via": "all"})
		b, err = json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	publish := func(p []byte) {
		env, err := json.Marshal(fieldagent.Envelope{Payload: p, Sig: ed25519.Sign(f.priv, append([]byte("meshvpn-fieldtest-manifest-v1\x00"), p...))})
		if err != nil {
			t.Fatal(err)
		}
		f.write(filepath.Join(f.data, "manifest.json"), string(env))
	}
	publish(payload(u))
	f.run(f.agent(1))
	if f.read(f.exe) != "build-2" {
		t.Fatal("unknown content blocked the update")
	}
	f.run(f.agent(2))
	r := f.reports()
	if len(r) != 1 || len(r[0].Results) != 3 {
		t.Fatalf("%+v", r)
	}
	res := r[0].Results
	if !res[0].OK || res[1].Error != "unsupported" || res[2].Error != "unsupported" || res[2].Attempts != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestFallbackAndSignedCollectors(t *testing.T) {
	f := newFixture(t)
	good := f.srv.URL + "/s3cret/"
	f.config(func(c *fieldagent.Config) { c.CollectorURL, c.FallbackURLs = dead, []string{good} })
	m := f.manifest(1, nil, f.tcpCheck())
	m.Collectors = []string{good}
	f.publish(m)
	f.run(f.agent(1))
	if len(f.reports()) != 1 {
		t.Fatal("fallback address not used")
	}
	// Only the address learnt from the signed manifest still works.
	f.config(func(c *fieldagent.Config) { c.FallbackURLs = nil })
	m.Seq = 2
	f.publish(m)
	f.run(f.agent(1))
	if len(f.reports()) != 2 {
		t.Fatal("collector from the manifest not used")
	}
}

func TestWrongClockStillUpdates(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, f.release(2, "build-2")))
	a := f.agent(1)
	a.Now = func() time.Time { return f.now.Add(2 * 365 * 24 * time.Hour) }
	f.run(a)
	if f.read(f.exe) != "build-2" {
		t.Fatal("a wrong clock stopped updates")
	}
}

func TestDamagedStateStillUpdates(t *testing.T) {
	f := newFixture(t)
	f.write(filepath.Join(f.dir, "state.json"), "\x00\x00")
	f.update()
}

func TestSelfCheckFailureIsRetriedThenAbandoned(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, f.release(2, "build-2")))
	tries := 0
	for range 9 {
		a := f.agent(1)
		a.SelfCheck = func(context.Context, string, string) error { tries++; return errors.New("held by antivirus") }
		f.run(a)
		f.now = f.now.Add(15 * time.Minute)
	}
	if tries != 5 {
		t.Fatalf("%d tries", tries)
	}
}

// A connection that is cut after some bytes, as by a filter.
func TestDownloadResumes(t *testing.T) {
	content := strings.Repeat("0123456789", 1000)
	f := newFixture(t)
	col := f.srv.Config.Handler
	connections := 0
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/bin/") {
			connections++
			w = &cutWriter{ResponseWriter: w, left: 3000}
		}
		col.ServeHTTP(w, r)
	})
	f.publish(f.manifest(1, f.release(2, content)))
	f.run(f.agent(1))
	if f.read(f.exe) != content || connections < 2 {
		t.Fatalf("%d connections, %d bytes", connections, len(f.read(f.exe)))
	}
}

type cutWriter struct {
	http.ResponseWriter
	left int
}

func (c *cutWriter) Write(b []byte) (int, error) {
	if len(b) <= c.left {
		c.left -= len(b)
		return c.ResponseWriter.Write(b)
	}
	_, _ = c.ResponseWriter.Write(b[:c.left])
	_ = http.NewResponseController(c.ResponseWriter).Flush()
	panic(http.ErrAbortHandler)
}

type denyGuard struct{ deny string }

func (denyGuard) Protect(string, string) error { return nil }
func (denyGuard) Own(string) error             { return nil }
func (g denyGuard) Verify(path string) error {
	if g.deny != "" && strings.HasSuffix(path, g.deny) {
		return errors.New("writable by users")
	}
	return nil
}

func TestElevatedRefusesUnprotectedFiles(t *testing.T) {
	f := newFixture(t)
	f.publish(f.manifest(1, f.release(2, "build-2")))
	for _, deny := range []string{"fieldagent", f.dir} {
		a := f.agent(1)
		a.Guard = denyGuard{deny}
		if a.Run(context.Background()) == nil {
			t.Fatalf("ran although %s is not protected", deny)
		}
		if _, err := os.Stat(filepath.Join(f.dir, "agent.log")); !os.IsNotExist(err) {
			t.Fatal("wrote into an unprotected directory")
		}
	}
	a := f.agent(1)
	a.Guard = denyGuard{"fieldagent-new"}
	a.SelfCheck = func(context.Context, string, string) error { t.Error("started an unprotected binary"); return nil }
	f.run(a)
	if f.read(f.exe) != "build-1" {
		t.Fatal("installed an unprotected binary")
	}
}
