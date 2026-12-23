//go:build windows && fielde2e

// The end-to-end test on a real Windows: released-style executables, the real
// Task Scheduler and, if the process is elevated, the extended mode. It
// installs a scheduled task, so it runs only with the tag fielde2e (CI).

package fieldagent_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"meshvpn.local/lab/fieldagent"
	"meshvpn.local/lab/fieldagent/collector"
)

type e2e struct {
	t         *testing.T
	priv      ed25519.PrivateKey
	data      string
	reps      string
	download  string // where the tester put the two files
	bins      map[int][]byte
	tcp, mute string // a check target and a silent one
	seq       uint64
}

func newE2E(t *testing.T) *e2e {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e := &e2e{
		t: t, priv: priv, data: t.TempDir(), reps: t.TempDir(),
		download: filepath.Join(t.TempDir(), "Загрузки с пробелом"), bins: map[int][]byte{},
	}
	for _, d := range []string{e.download, filepath.Join(e.data, "bin")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testers := filepath.Join(e.data, "testers")
	e.write(testers, []byte("ci "+collector.TokenHash("tok")+"\n"))
	srv := httptest.NewTLSServer(&collector.Server{Secret: "s3cret", TestersFile: testers, DataDir: e.data, ReportDir: e.reps})
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	cfg, err := json.Marshal(fieldagent.Config{CollectorURL: srv.URL + "/s3cret/", CertSHA256: hex.EncodeToString(sum[:]), Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	e.write(filepath.Join(e.download, "fieldtest.json"), cfg)
	e.tcp = srv.Listener.Addr().String()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	e.mute = pc.LocalAddr().String()

	out := t.TempDir()
	for build, extra := range map[int]string{1: "", 2: "", 3: " -X main.crash=1"} {
		path := filepath.Join(out, fmt.Sprintf("build%d.exe", build))
		flags := fmt.Sprintf("-s -w -H=windowsgui -X main.releaseKeys=%s -X main.build=%d%s",
			base64.StdEncoding.EncodeToString(pub), build, extra)
		cmd := exec.Command("go", "build", "-trimpath", "-tags", "with_utls,with_quic,fieldloopback", "-ldflags", flags, "-o", path, "../cmd/fieldagent") //nolint:gosec // fixed arguments
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %d: %v\n%s", build, err, b)
		}
		e.bins[build] = e.read(path)
	}
	e.write(filepath.Join(e.download, "fieldagent.exe"), e.bins[1])
	return e
}

func (e *e2e) write(path string, b []byte) {
	e.t.Helper()
	if err := os.WriteFile(path, b, 0o700); err != nil { //nolint:gosec // test files and executables
		e.t.Fatal(err)
	}
}

func (e *e2e) read(path string) []byte {
	e.t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test files
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *e2e) publish(update int, check fieldagent.Check) {
	e.t.Helper()
	sum := sha256.Sum256(e.bins[update])
	sha := hex.EncodeToString(sum[:])
	e.write(filepath.Join(e.data, "bin", sha), e.bins[update])
	e.seq++
	now := time.Now()
	b, err := fieldagent.Sign(fieldagent.Manifest{
		V: 1, Seq: e.seq, Issued: now.Unix(), Expires: now.Add(time.Hour).Unix(), IntervalSec: 900,
		Checks: []fieldagent.Check{check},
		Update: &fieldagent.Update{Build: update, Artifacts: map[string]fieldagent.Artifact{
			"windows/amd64": {SHA256: sha, Size: int64(len(e.bins[update]))},
		}},
	}, e.priv)
	if err != nil {
		e.t.Fatal(err)
	}
	e.write(filepath.Join(e.data, "manifest.json"), b)
}

// program runs an executable the way a person does, with the answers typed.
func (e *e2e) program(exe, answers string, args ...string) string {
	e.t.Helper()
	cmd := exec.Command(exe, args...) //nolint:gosec // built by this test
	// As Explorer does: the program's own directory is the working one.
	cmd.Dir = filepath.Dir(exe)
	cmd.Stdin = strings.NewReader(answers)
	out, err := cmd.CombinedOutput()
	// Without the consent texts, which would bury the failure.
	said := string(out)
	if i := strings.LastIndex(said, "нажмите Enter: "); i >= 0 {
		said = said[i:]
	}
	e.t.Logf("%s %v:\n%s", filepath.Base(exe), args, said)
	if err != nil {
		e.t.Fatalf("%v: %v", args, err)
	}
	return string(out)
}

func schtasks(args ...string) (string, error) {
	out, err := exec.Command("schtasks.exe", args...).CombinedOutput() //nolint:gosec // fixed tool
	return string(bytes.ReplaceAll(out, []byte{0}, nil)), err
}

// annotate shows text on the run's page: the full job log needs a sign-in.
func annotate(level, title, text string) {
	text = strings.NewReplacer("%", "%25", "\r", "", "\n", "%0A").Replace(text)
	fmt.Printf("\n::%s title=%s::%s\n", level, title, text)
}

// task reads one property of the registered task as Windows sees it. The XML
// export is no use for this: it leaves out values that are the default.
func task(property string) string {
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", //nolint:gosec // fixed tool
		"(Get-ScheduledTask -TaskName '"+fieldagent.TaskName+"')."+property).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func taskStatus() string {
	q, _ := schtasks("/Query", "/TN", fieldagent.TaskName, "/V", "/FO", "LIST")
	var keep []string
	for _, l := range strings.Split(q, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "Last ") || strings.HasPrefix(l, "Status") ||
			strings.HasPrefix(l, "Logon Mode") || strings.HasPrefix(l, "Task To Run") || strings.HasPrefix(l, "Run As") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

func tail(dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "agent.log")) //nolint:gosec // test files
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.Join(lines[max(len(lines)-25, 0):], "\n")
}

func (e *e2e) reports() []fieldagent.Report {
	files, _ := filepath.Glob(filepath.Join(e.reps, "ci", "*.json"))
	var out []fieldagent.Report
	for _, p := range files {
		var r fieldagent.Report
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &r) == nil { //nolint:gosec // test files
			out = append(out, r)
		}
	}
	return out
}

func (e *e2e) reported(build int, event string) bool {
	return slices.ContainsFunc(e.reports(), func(r fieldagent.Report) bool {
		return r.Build == build && (event == "" || slices.Contains(r.Events, event))
	})
}

func logHas(dir, text string) bool {
	b, _ := os.ReadFile(filepath.Join(dir, "agent.log")) //nolint:gosec // test files
	return strings.Contains(string(b), text)
}

// lifecycle installs build 1, updates to 2, survives the broken build 3 and
// returns the installed executable. level is the task's effective run level.
func (e *e2e) lifecycle(dir, level, answers string, extended bool, installArgs ...string) string {
	t := e.t
	exe := filepath.Join(dir, "fieldagent.exe")
	t.Cleanup(func() {
		// Before the task is removed.
		if t.Failed() {
			annotate("error", t.Name()+" state", fmt.Sprintf("%s\nagent.log:\n%s\nreports: %+v", taskStatus(), tail(dir), e.reports()))
		}
		_, _ = schtasks("/End", "/TN", fieldagent.TaskName)
		_, _ = schtasks("/Delete", "/F", "/TN", fieldagent.TaskName)
	})
	e.publish(2, fieldagent.Check{ID: "tcp", Type: fieldagent.CheckTCP, Addr: e.tcp})
	e.program(filepath.Join(e.download, "fieldagent.exe"), answers, installArgs...)
	if !bytes.Equal(e.read(exe), e.bins[1]) {
		t.Fatal("build 1 is not installed")
	}
	if got := task("Principal.RunLevel"); got != level {
		t.Fatalf("task run level %q, want %q", got, level)
	}
	if got := task("Principal.LogonType"); got != "Interactive" {
		t.Fatalf("task logon type %q", got)
	}

	// Let the Task Scheduler start the program. A runner without an
	// interactive session does not start such tasks: say so loudly.
	byTask := false
	for i := 0; i < 30 && !byTask; i++ {
		_, _ = schtasks("/Run", "/TN", fieldagent.TaskName)
		time.Sleep(3 * time.Second)
		byTask = logHas(dir, "downloading build 2")
	}
	if byTask {
		annotate("notice", t.Name(), "started by the Task Scheduler\n"+taskStatus())
	} else {
		annotate("warning", t.Name(), "the task did not start on this runner; runs are started directly\n"+taskStatus())
	}
	drive := func(what string, done func() bool) {
		t.Helper()
		for end := time.Now().Add(3 * time.Minute); !done(); time.Sleep(3 * time.Second) {
			if time.Now().After(end) {
				t.Fatalf("timed out: %s; reports %+v", what, e.reports())
			}
			if byTask {
				_, _ = schtasks("/Run", "/TN", fieldagent.TaskName)
			} else {
				_ = exec.Command(exe, "run").Run() // a broken build exits with an error
			}
		}
	}
	drive("update to build 2", func() bool {
		return logHas(dir, "build 2 confirmed") && e.reported(2, "updated:2")
	})
	if !bytes.Equal(e.read(exe), e.bins[2]) {
		t.Fatal("build 2 did not replace build 1")
	}
	if extended && !slices.ContainsFunc(e.reports(), func(r fieldagent.Report) bool { return r.Elevated }) {
		t.Fatal("no report says that it ran in extended mode")
	}
	e.publish(3, fieldagent.Check{ID: "slow", Type: fieldagent.CheckUDP, Addr: e.mute, Count: 3, TimeoutMS: 2000})
	drive("rollback of build 3", func() bool { return e.reported(2, "rolled_back:3") })
	if !logHas(dir, "updated from build 2 to build 3") || !bytes.Equal(e.read(exe), e.bins[2]) {
		t.Fatal("build 3 was not installed and rolled back")
	}
	return exe
}

func gone(t *testing.T, dir string) {
	t.Helper()
	for range 60 {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if _, err := schtasks("/Query", "/TN", fieldagent.TaskName); err == nil {
				t.Fatal("the task is left")
			}
			return
		}
		time.Sleep(time.Second)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	t.Fatalf("left after uninstall: %v", left)
}

func TestE2ENormal(t *testing.T) {
	e := newE2E(t)
	local := filepath.Join(t.TempDir(), "Пользователь Тест")
	t.Setenv("LOCALAPPDATA", local)
	dir := filepath.Join(local, fieldagent.TaskName)
	downloaded := filepath.Join(e.download, "fieldagent.exe")
	exe := e.lifecycle(dir, "Limited", "да\n", false, "install")

	// Uninstall from the downloaded file while a run is in progress.
	_, _ = schtasks("/Run", "/TN", fieldagent.TaskName)
	e.program(downloaded, "1\n")
	gone(t, dir)

	// And from the installed file, which continues from a temporary copy.
	e.program(downloaded, "да\n", "install")
	e.program(exe, "", "uninstall")
	gone(t, dir)
}

func TestE2EExtended(t *testing.T) {
	if !fieldagent.Elevated() {
		t.Skip("needs an elevated process")
	}
	dir, err := fieldagent.ExtendedDir()
	if err != nil {
		t.Fatal(err)
	}
	e := newE2E(t)
	exe := e.lifecycle(dir, "Highest", "да\nразрешаю\n", true, "install", "-extended")
	guard := fieldagent.NewGuard()
	for _, p := range []string{dir, exe} {
		if err := guard.Verify(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := guard.Verify(e.download); err == nil {
		t.Fatal("a directory of the user counts as protected")
	}
	acl, _ := exec.Command("icacls.exe", dir, "/T").CombinedOutput() //nolint:gosec // fixed tool
	t.Logf("%s", acl)
	e.program(exe, "", "uninstall")
	gone(t, dir)
}
