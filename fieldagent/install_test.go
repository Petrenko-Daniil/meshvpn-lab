package fieldagent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var fixedTime = time.Unix(1_700_000_000, 0)

type fakeScheduler struct {
	registered string
	fail       bool
}

func (f *fakeScheduler) Register(exe, _ string) error {
	if f.fail {
		return errors.New("denied")
	}
	f.registered = exe
	return nil
}
func (f *fakeScheduler) Unregister() error { f.registered = ""; return nil }

func testInstaller(t *testing.T, answer string) (Installer, *fakeScheduler, string, *bytes.Buffer) {
	t.Helper()
	src := t.TempDir()
	bin, cfg := filepath.Join(src, "download"), filepath.Join(src, "fieldtest.json")
	conf := `{"collector_url":"https://192.0.2.1:18443/x/","cert_sha256":"` + strings.Repeat("a", 64) + `","token":"t"}`
	for path, s := range map[string]string{bin: "binary", cfg: conf} {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sched, out := &fakeScheduler{}, &bytes.Buffer{}
	return Installer{
		Dir: filepath.Join(t.TempDir(), "agent"), ExeName: "fieldagent", Source: bin,
		Scheduler: sched, In: strings.NewReader(answer), Out: out,
	}, sched, cfg, out
}

func TestInstallNeedsConsent(t *testing.T) {
	for _, answer := range []string{"", "\n", "нет\n", "yes\n", "y\n"} {
		i, sched, cfg, out := testInstaller(t, answer)
		if err := i.Install(cfg); !errors.Is(err, ErrNoConsent) {
			t.Fatalf("%q: %v", answer, err)
		}
		if _, err := os.Stat(i.Dir); !os.IsNotExist(err) || sched.registered != "" {
			t.Fatalf("%q: something was installed", answer)
		}
		if !strings.Contains(out.String(), "САМА ОБНОВЛЯЕТСЯ") || !strings.Contains(out.String(), "присылает команда") {
			t.Fatal("consent text does not say what the program does")
		}
	}
}

func TestInstallUninstall(t *testing.T) {
	i, sched, cfg, _ := testInstaller(t, "Да\r\n")
	if err := i.Install(cfg); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(i.Exe())
	if err != nil || string(b) != "binary" || sched.registered != i.Exe() || !i.Installed() {
		t.Fatalf("not installed: %v %q", err, sched.registered)
	}
	logf(i.Dir, fixedTime, "x")
	if err := spool(i.Dir, fixedTime, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := i.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(i.Dir); !os.IsNotExist(err) || sched.registered != "" {
		t.Fatal("something is left")
	}
}

func TestInstallSchedulerFailureLeavesNothing(t *testing.T) {
	i, sched, cfg, _ := testInstaller(t, "да\n")
	sched.fail = true
	if i.Install(cfg) == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(i.Dir); !os.IsNotExist(err) {
		t.Fatal("files left behind")
	}
}

func TestSchedulers(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) error {
		calls = append(calls, filepath.Base(name)+" "+strings.Join(args, " "))
		return nil
	}
	units := filepath.Join(t.TempDir(), "units")
	sd := Systemd{UnitDir: units, run: run}
	if err := sd.Register("/opt/x y/fieldagent", ""); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(units, TaskName+".service")) //nolint:gosec // own directory or operator path
	if err != nil || !strings.Contains(string(b), `ExecStart="/opt/x y/fieldagent" run`) {
		t.Fatalf("%v %s", err, b)
	}
	if err := sd.Unregister(); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(units, "*")); len(m) != 0 {
		t.Fatalf("units left: %v", m)
	}

	calls = nil
	dir := t.TempDir()
	st := Schtasks{run}
	if err := st.Register(`C:\Users\a&b\fieldagent.exe`, dir); err != nil {
		t.Fatal(err)
	}
	if err := st.Unregister(); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "/Create /F /TN "+TaskName+" /XML") || !strings.Contains(calls[1], "/Delete") {
		t.Fatalf("%v", calls)
	}
	x := taskXML(`PC\user`, `C:\Users\a&b\fieldagent.exe`)
	if !strings.Contains(x, `a&amp;b\fieldagent.exe`) || !strings.Contains(x, "LeastPrivilege") {
		t.Fatal(x)
	}
}
