package fieldagent

import (
	"bufio"
	_ "embed" // consent text
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ConsentText is shown in Russian, the testers' language (issue #29).
//
//go:embed consent_ru.txt
var ConsentText string

// ExtendedConsentText is the separate consent of the extended mode.
//
//go:embed consent_extended_ru.txt
var ExtendedConsentText string

// ConsentWord must be typed to install.
const ConsentWord = "да"

// ExtendedWord must be typed, after ConsentWord, to install the extended mode.
const ExtendedWord = "разрешаю"

// InstallLogFile records installation steps and errors next to the downloaded
// executable. It never contains the tester token.
const InstallLogFile = "install.log"

// ErrNoConsent means the tester did not agree; nothing was changed.
var ErrNoConsent = errors.New("согласие не получено, ничего не изменено")

// Scheduler registers the periodic run of the current user.
type Scheduler interface {
	Register(exe, dir string) error
	Unregister() error
}

type starter interface {
	Start() error
}

// Installer installs and removes the agent.
type Installer struct {
	Dir       string // the agent's own directory
	ExeName   string
	Source    string // the running binary
	Scheduler Scheduler
	In        io.Reader
	Out       io.Writer
	// Guard selects the extended mode; User (a SID) may read its directory.
	Guard Guard
	User  string
}

// LogInstall appends one line to install.log next to sourceExe. Write failures
// are ignored so diagnostics never break installation.
func LogInstall(sourceExe, format string, args ...any) {
	if sourceExe == "" {
		return
	}
	appendInstallLog(filepath.Join(filepath.Dir(sourceExe), InstallLogFile), time.Now(), nil, format, args...)
}

func appendInstallLog(path string, now time.Time, secrets []string, format string, args ...any) {
	if path == "" {
		return
	}
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}
	msg := fmt.Sprintf(format, args...)
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	msg = strings.ReplaceAll(msg, "\r", "\\r")
	msg = strings.ReplaceAll(msg, "\n", "\\n")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // install log next to downloaded exe
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = fmt.Fprintf(f, "%s %s\n", now.Format(time.RFC3339), msg)
}

func isConfigVariant(name string) bool {
	lower := strings.ToLower(name)
	if lower == "fieldtest.json.txt" {
		return true
	}
	ok, _ := filepath.Match("fieldtest*.json", lower)
	return ok
}

// resolveConfig returns configPath if it exists, or, when fieldtest.json is
// missing, a browser-renamed variant only if exactly one file in the same
// directory matches fieldtest*.json or fieldtest.json.txt.
func resolveConfig(configPath string) (path string, renamed bool, err error) {
	_, err = os.Stat(configPath)
	if err == nil {
		return configPath, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) || !strings.EqualFold(filepath.Base(configPath), "fieldtest.json") {
		return "", false, err
	}
	dir := filepath.Dir(configPath)
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		return "", false, err
	}
	var matches []string
	for _, e := range entries {
		if !isConfigVariant(e.Name()) {
			continue
		}
		st, serr := os.Stat(filepath.Join(dir, e.Name()))
		if serr == nil && !st.IsDir() {
			matches = append(matches, e.Name())
		}
	}
	switch len(matches) {
	case 0:
		return "", false, err
	case 1:
		return filepath.Join(dir, matches[0]), true, nil
	default:
		return "", false, fmt.Errorf("найдено несколько файлов настроек (%s); оставьте один %s", strings.Join(matches, ", "), filepath.Base(configPath))
	}
}

// Exe is the installed executable path.
func (i Installer) Exe() string { return filepath.Join(i.Dir, i.ExeName) }

// Installed reports whether the agent directory holds an installation.
func (i Installer) Installed() bool {
	_, err := os.Stat(filepath.Join(i.Dir, configFile))
	return err == nil
}

// Install asks for consent, then copies the binary and the tester file and
// registers the schedule. There is no way to skip the question.
func (i Installer) Install(configPath string) (err error) {
	logPath := ""
	if i.Source != "" {
		logPath = filepath.Join(filepath.Dir(i.Source), InstallLogFile)
	}
	var secrets []string
	ilog := func(format string, args ...any) {
		appendInstallLog(logPath, time.Now(), secrets, format, args...)
	}
	mode := "normal"
	if i.Guard != nil {
		mode = "extended"
	}
	ilog("install start: mode=%s source=%s target=%s config=%s", mode, i.Source, i.Dir, configPath)
	defer func() {
		if err != nil {
			ilog("install failed: %v", err)
		}
	}()

	resolved, renamed, rerr := resolveConfig(configPath)
	if rerr != nil {
		return fmt.Errorf("не найден файл тестировщика %s: %w", configPath, rerr)
	}
	if renamed {
		ilog("config: %s not found, using %s", filepath.Base(configPath), filepath.Base(resolved))
		_, _ = fmt.Fprintf(i.Out, "Файл %s не найден; используется %s.\n\n", filepath.Base(configPath), filepath.Base(resolved))
	}
	cfg, err := os.ReadFile(resolved) //nolint:gosec // tester file named by the user
	if err != nil {
		return fmt.Errorf("не найден файл тестировщика %s: %w", resolved, err)
	}
	ilog("config read ok (%d bytes)", len(cfg))
	parsed, err := LoadConfig(resolved)
	if err != nil {
		return fmt.Errorf("файл тестировщика повреждён: %w", err)
	}
	secrets = append(secrets, parsed.Token)
	ilog("config validated ok")
	_, _ = fmt.Fprintf(i.Out, "%s\nПапка программы: %s\n\nЧтобы согласиться и установить, напишите «%s» и нажмите Enter: ", ConsentText, i.Dir, ConsentWord)
	in := bufio.NewReader(i.In)
	agreed := func(word string) (bool, error) {
		line, rerr := in.ReadString('\n')
		// A file or pipe may start with a byte order mark.
		return strings.ToLower(strings.Trim(line, "\ufeff \t\r\n")) == word, rerr
	}
	ok, aerr := agreed(ConsentWord)
	if !ok {
		if aerr != nil {
			ilog("consent declined (read error: %v)", aerr)
		} else {
			ilog("consent declined")
		}
		return ErrNoConsent
	}
	ilog("consent accepted")
	if i.Guard != nil {
		_, _ = fmt.Fprintf(i.Out, "\n%s\nЧтобы разрешить расширенный режим, напишите «%s» и нажмите Enter: ", ExtendedConsentText, ExtendedWord)
		ok, aerr := agreed(ExtendedWord)
		if !ok {
			if aerr != nil {
				ilog("extended consent declined (read error: %v)", aerr)
			} else {
				ilog("extended consent declined")
			}
			return ErrNoConsent
		}
		ilog("extended consent accepted")
	}
	existed := i.Installed()
	ilog("mkdir %s (existed=%v)", i.Dir, existed)
	if err := os.MkdirAll(i.Dir, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil && !existed {
			ilog("cleanup: removing %s", i.Dir)
			_ = os.RemoveAll(i.Dir)
		}
	}()
	if i.Guard != nil {
		// Restrict the directory before anything is put into it.
		ilog("protect dir %s", i.Dir)
		if err := errors.Join(i.Guard.Protect(i.Dir, i.User), i.Guard.Verify(i.Dir)); err != nil {
			return fmt.Errorf("не удалось защитить папку %s: %w", i.Dir, err)
		}
	}
	if filepath.Clean(i.Source) != filepath.Clean(i.Exe()) {
		ilog("copy binary to %s", i.Exe())
		bin, err := os.ReadFile(i.Source)
		if err != nil {
			return err
		}
		tmp := sibling(i.Exe(), "new")
		if err := os.WriteFile(tmp, bin, 0o700); err != nil { //nolint:gosec // executable
			return err
		}
		if existed {
			err = swap(i.Exe(), tmp)
		} else {
			err = os.Rename(tmp, i.Exe())
		}
		if err != nil {
			return err
		}
	} else {
		ilog("binary already at target %s", i.Exe())
	}
	if i.Guard != nil {
		ilog("protect binary %s", i.Exe())
		if err := errors.Join(i.Guard.Own(i.Exe()), i.Guard.Verify(i.Exe())); err != nil {
			return fmt.Errorf("не удалось защитить программу: %w", err)
		}
	}
	// state.json of an earlier installation stays: it holds the rollback
	// protection. A pending update no longer applies.
	if s, serr := loadState(i.Dir); serr == nil {
		s.Pending = nil
		if err := saveState(i.Dir, s); err != nil {
			return err
		}
		ilog("state saved ok")
	} else {
		ilog("state load skipped: %v", serr)
	}
	ilog("write config %s", filepath.Join(i.Dir, configFile))
	if err := writeAtomic(filepath.Join(i.Dir, configFile), cfg); err != nil {
		return err
	}
	ilog("register task")
	if err := i.Scheduler.Register(i.Exe(), i.Dir); err != nil {
		if !existed {
			_ = i.Scheduler.Unregister() // whatever was half registered
		}
		return fmt.Errorf("не удалось создать задачу по расписанию: %w", err)
	}
	ilog("register task ok")
	logf(i.Dir, time.Now(), "installed with the tester's consent")
	if st, ok := i.Scheduler.(starter); ok {
		if serr := st.Start(); serr != nil {
			ilog("start task failed (non-fatal): %v", serr)
			logf(i.Dir, time.Now(), "start task failed (non-fatal): %v", serr)
		} else {
			ilog("start task ok")
		}
	}
	ilog("install complete")
	_, _ = fmt.Fprintf(i.Out, "\nУстановлено. Проверки запускаются сами каждые 15 минут по расписанию.\nЖурнал: %s\n", filepath.Join(i.Dir, logFile))
	return nil
}

// Uninstall removes the schedule and the whole agent directory. It must not be
// run from inside that directory on Windows (see cmd/fieldagent).
func (i Installer) Uninstall() error {
	serr := i.Scheduler.Unregister()
	if serr != nil && i.Installed() {
		// Keep the files: a task pointing at nothing would be left behind.
		return fmt.Errorf("не удалось удалить задачу по расписанию: %w", serr)
	}
	var err error
	for range 20 { // a run in progress may hold the binary for a moment
		if err = os.RemoveAll(i.Dir); err == nil {
			_, _ = fmt.Fprintln(i.Out, "Удалено: задача по расписанию, программа, настройки, журнал и неотправленные отчёты.")
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("не удалось удалить папку %s: %w", i.Dir, err)
}
