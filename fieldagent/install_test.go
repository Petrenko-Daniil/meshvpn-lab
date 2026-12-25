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
	started    int
	startFail  bool
}

func (f *fakeScheduler) Register(exe, _ string) error {
	if f.fail {
		return errors.New("denied")
	}
	f.registered = exe
	return nil
}
func (f *fakeScheduler) Start() error {
	f.started++
	if f.startFail {
		return errors.New("task start refused")
	}
	return nil
}
func (f *fakeScheduler) Unregister() error { f.registered = ""; return nil }

func testInstaller(t *testing.T, answer string) (Installer, *fakeScheduler, string, *bytes.Buffer) {
	t.Helper()
	src := t.TempDir()
	bin, cfg := filepath.Join(src, "download"), filepath.Join(src, "fieldtest.json")
	conf := `{"collector_url":"https://192.0.2.1:18443/x/","cert_sha256":"` + strings.Repeat("a", 64) + `","token":"secret-tester-token-123"}`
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

func readInstallLog(t *testing.T, i Installer) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(i.Source), InstallLogFile)) //nolint:gosec // test dir
	if err != nil {
		t.Fatalf("read install.log: %v", err)
	}
	return string(b)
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
	if err != nil || string(b) != "binary" || sched.registered != i.Exe() || sched.started != 1 || !i.Installed() {
		t.Fatalf("not installed: %v %q started=%d", err, sched.registered, sched.started)
	}
	ilog := readInstallLog(t, i)
	for _, want := range []string{"install start:", "config validated ok", "consent accepted", "register task ok", "start task ok", "install complete"} {
		if !strings.Contains(ilog, want) {
			t.Errorf("install.log missing %q:\n%s", want, ilog)
		}
	}
	if strings.Contains(ilog, "secret-tester-token-123") {
		t.Fatalf("install.log leaked tester token:\n%s", ilog)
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

func TestInstallStartFailureNonFatal(t *testing.T) {
	i, sched, cfg, _ := testInstaller(t, "да\n")
	sched.startFail = true
	if err := i.Install(cfg); err != nil {
		t.Fatalf("start failure must be non-fatal: %v", err)
	}
	if !i.Installed() || sched.registered != i.Exe() || sched.started != 1 {
		t.Fatalf("installation broken: installed=%v registered=%q started=%d", i.Installed(), sched.registered, sched.started)
	}
	ilog := readInstallLog(t, i)
	if !strings.Contains(ilog, "start task failed (non-fatal)") || strings.Contains(ilog, "secret-tester-token-123") {
		t.Fatalf("unexpected install.log:\n%s", ilog)
	}
}

func TestInstallSchedulerFailureLeavesNothing(t *testing.T) {
	i, sched, cfg, _ := testInstaller(t, "да\n")
	sched.fail = true
	if i.Install(cfg) == nil {
		t.Fatal("no error")
	}
	if sched.started != 0 {
		t.Fatalf("started task despite register failure: %d", sched.started)
	}
	if _, err := os.Stat(i.Dir); !os.IsNotExist(err) {
		t.Fatal("files left behind")
	}
	ilog := readInstallLog(t, i)
	if !strings.Contains(ilog, "install failed:") || !strings.Contains(ilog, "denied") || strings.Contains(ilog, "secret-tester-token-123") {
		t.Fatalf("unexpected install.log:\n%s", ilog)
	}
}

func TestInstallLogRedactsToken(t *testing.T) {
	// Even if a user accidentally pastes their token at the consent prompt, it is not logged.
	i, _, cfg, _ := testInstaller(t, "secret-tester-token-123\n")
	if err := i.Install(cfg); !errors.Is(err, ErrNoConsent) {
		t.Fatalf("got %v", err)
	}
	ilog := readInstallLog(t, i)
	if strings.Contains(ilog, "secret-tester-token-123") || !strings.Contains(ilog, "consent declined") {
		t.Fatalf("unexpected install.log:\n%s", ilog)
	}

	p := filepath.Join(t.TempDir(), InstallLogFile)
	appendInstallLog(p, fixedTime, []string{"tok-xyz"}, "error with tok-xyz\nsecond line")
	b, err := os.ReadFile(p) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if strings.Contains(got, "tok-xyz") || !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, `\n`) {
		t.Fatalf("unexpected redacted log: %q", got)
	}
}

func TestInstallConfigVariants(t *testing.T) {
	conf := func(tok string) string {
		return `{"collector_url":"https://192.0.2.1:18443/x/","cert_sha256":"` + strings.Repeat("a", 64) + `","token":"` + tok + `"}`
	}
	newCase := func(t *testing.T, files map[string]string) (Installer, string) {
		t.Helper()
		src := t.TempDir()
		bin := filepath.Join(src, "fieldagent.exe")
		if err := os.WriteFile(bin, []byte("binary"), 0o600); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(src, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		i := Installer{
			Dir: filepath.Join(t.TempDir(), "agent"), ExeName: "fieldagent.exe", Source: bin,
			Scheduler: &fakeScheduler{}, In: strings.NewReader("да\n"), Out: &bytes.Buffer{},
		}
		return i, filepath.Join(src, "fieldtest.json")
	}

	// Single browser-renamed variants work.
	for _, name := range []string{"fieldtest (1).json", "fieldtest.json.txt", "Fieldtest-copy.json"} {
		t.Run("single/"+name, func(t *testing.T) {
			i, cfg := newCase(t, map[string]string{name: conf("tok-variant")})
			if err := i.Install(cfg); err != nil {
				t.Fatalf("Install failed: %v", err)
			}
			got, err := LoadConfig(filepath.Join(i.Dir, configFile))
			if err != nil || got.Token != "tok-variant" {
				t.Fatalf("loaded %+v, err=%v", got, err)
			}
			ilog := readInstallLog(t, i)
			if !strings.Contains(ilog, name) || strings.Contains(ilog, "tok-variant") {
				t.Fatalf("unexpected install.log:\n%s", ilog)
			}
		})
	}

	// Exact fieldtest.json wins even when variants also exist.
	t.Run("exact_wins", func(t *testing.T) {
		i, cfg := newCase(t, map[string]string{
			"fieldtest.json":     conf("tok-exact"),
			"fieldtest (1).json": conf("tok-other"),
		})
		if err := i.Install(cfg); err != nil {
			t.Fatal(err)
		}
		got, err := LoadConfig(filepath.Join(i.Dir, configFile))
		if err != nil || got.Token != "tok-exact" {
			t.Fatalf("loaded %+v, err=%v", got, err)
		}
	})

	// Multiple matching variants are refused.
	for name, files := range map[string]map[string]string{
		"two_numbered": {"fieldtest (1).json": conf("a"), "fieldtest (2).json": conf("b")},
		"json_and_txt": {"fieldtest (1).json": conf("a"), "fieldtest.json.txt": conf("b")},
	} {
		t.Run("ambiguous/"+name, func(t *testing.T) {
			i, cfg := newCase(t, files)
			if err := i.Install(cfg); err == nil {
				t.Fatal("expected error for multiple config files")
			}
			if i.Installed() {
				t.Fatal("installed despite ambiguous config")
			}
			if !strings.Contains(readInstallLog(t, i), "несколько файлов настроек") {
				t.Fatalf("install.log missing ambiguity error:\n%s", readInstallLog(t, i))
			}
		})
	}

	// Non-matching files and directories are ignored.
	t.Run("no_match", func(t *testing.T) {
		i, cfg := newCase(t, map[string]string{
			"other.json":        conf("a"),
			"fieldtest.txt":     conf("b"),
			"fieldtest (1).txt": conf("c"),
		})
		if err := os.Mkdir(filepath.Join(filepath.Dir(cfg), "fieldtest-dir.json"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := i.Install(cfg); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected ErrNotExist, got %v", err)
		}
	})

	// An explicit non-fieldtest.json path does not fall back.
	t.Run("explicit_path", func(t *testing.T) {
		i, cfg := newCase(t, map[string]string{"fieldtest (1).json": conf("a")})
		if err := i.Install(filepath.Join(filepath.Dir(cfg), "custom.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected ErrNotExist, got %v", err)
		}
	})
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
	st := Schtasks{run: run}
	if err := st.Register(`C:\Users\a&b\fieldagent.exe`, dir); err != nil {
		t.Fatal(err)
	}
	if err := st.Start(); err != nil {
		t.Fatal(err)
	}
	if err := st.Unregister(); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 || !strings.Contains(calls[0], "/Create /F /TN "+TaskName+" /XML") ||
		!strings.Contains(calls[1], "/Run /TN "+TaskName) ||
		!strings.Contains(calls[2], "/End") || !strings.Contains(calls[3], "/Delete") {
		t.Fatalf("%v", calls)
	}
	x := taskXML("S-1-5-21-1", `C:\Users\Тест a&b\fieldagent.exe`, false)
	if !strings.Contains(x, `<Command>C:\Users\Тест a&amp;b\fieldagent.exe</Command>`) || !strings.Contains(x, "LeastPrivilege") ||
		!strings.Contains(x, `<WorkingDirectory>C:\Users\Тест a&amp;b</WorkingDirectory>`) {
		t.Fatal(x)
	}
	if !strings.Contains(taskXML("S-1-5-21-1", `C:\x.exe`, true), "HighestAvailable") {
		t.Fatal("extended task without highest rights")
	}
}

func TestUnregisterMissingTask(t *testing.T) {
	gone := Schtasks{run: func(string, ...string) error { return errors.New("no such task") }}
	if err := gone.Unregister(); err != nil {
		t.Fatalf("a task that is already gone: %v", err)
	}
	denied := Schtasks{run: func(_ string, args ...string) error {
		if args[0] == "/Query" {
			return nil
		}
		return errors.New("access denied")
	}}
	if denied.Unregister() == nil {
		t.Fatal("a task that stays was reported as removed")
	}
}

type fakeGuard struct {
	insecure string // suffix of the path that fails verification
	seen     []string
}

func (g *fakeGuard) Protect(dir, user string) error {
	g.seen = append(g.seen, "protect "+filepath.Base(dir)+" "+user)
	return nil
}

func (g *fakeGuard) Own(path string) error {
	g.seen = append(g.seen, "own "+filepath.Base(path))
	return nil
}

func (g *fakeGuard) Verify(path string) error {
	g.seen = append(g.seen, "verify "+filepath.Base(path))
	if g.insecure != "" && strings.HasSuffix(path, g.insecure) {
		return errors.New("writable by users")
	}
	return nil
}

func TestExtendedInstall(t *testing.T) {
	for _, answer := range []string{"да\n", "да\nда\n", "разрешаю\n", "да\n\n"} {
		i, sched, cfg, out := testInstaller(t, answer)
		i.Guard, i.User = &fakeGuard{}, "S-1-5-21-1"
		if err := i.Install(cfg); !errors.Is(err, ErrNoConsent) || sched.registered != "" {
			t.Fatalf("%q: %v", answer, err)
		}
		if answer == "да\n\n" && !strings.Contains(out.String(), "АДМИНИСТРАТОРА") {
			t.Fatal("no separate consent text")
		}
	}
	i, sched, cfg, _ := testInstaller(t, "\ufeffда\nРазрешаю\n")
	g := &fakeGuard{}
	i.Guard, i.User = g, "S-1-5-21-1"
	if err := i.Install(cfg); err != nil || sched.registered == "" {
		t.Fatal(err)
	}
	if len(g.seen) != 4 || g.seen[0] != "protect agent S-1-5-21-1" || g.seen[1] != "verify agent" {
		t.Fatalf("%v", g.seen)
	}
	for _, insecure := range []string{"agent", "fieldagent"} {
		i, sched, cfg, _ := testInstaller(t, "да\nразрешаю\n")
		i.Guard = &fakeGuard{insecure: insecure}
		if i.Install(cfg) == nil || sched.registered != "" {
			t.Fatalf("installed although %s is not protected", insecure)
		}
		if _, err := os.Stat(i.Dir); !os.IsNotExist(err) {
			t.Fatal("files left behind")
		}
	}
}

func TestCheckACL(t *testing.T) {
	const user = "S-1-5-21-1"
	good := []ace{
		{allow: true, mask: 0x1f01ff, sid: sidSystem},
		{allow: true, mask: 0x1f01ff, sid: sidAdmins},
		{allow: true, mask: 0x1200a9, sid: user},
		{allow: true, mask: 0x10000000, sid: sidCreatorOwner, inheritOnly: true},
	}
	if err := checkACL(sidAdmins, good); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"user owns":      checkACL(user, good),
		"no list":        checkACL(sidAdmins, nil),
		"user writes":    checkACL(sidAdmins, []ace{{allow: true, mask: 0x2, sid: user}}),
		"users add":      checkACL(sidAdmins, []ace{{allow: true, mask: 0x4, sid: "S-1-5-32-545"}}),
		"change rights":  checkACL(sidAdmins, []ace{{allow: true, mask: 0x40000, sid: user}}),
		"inherited only": checkACL(sidAdmins, []ace{{allow: true, mask: 0x40000000, sid: user, inheritOnly: true}}),
		"creator here":   checkACL(sidAdmins, []ace{{allow: true, mask: 0x2, sid: sidCreatorOwner}}),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
