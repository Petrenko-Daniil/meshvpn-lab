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

// ErrNoConsent means the tester did not agree; nothing was changed.
var ErrNoConsent = errors.New("согласие не получено, ничего не изменено")

// Scheduler registers the periodic run of the current user.
type Scheduler interface {
	Register(exe, dir string) error
	Unregister() error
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
	cfg, err := os.ReadFile(configPath) //nolint:gosec // tester file named by the user
	if err != nil {
		return fmt.Errorf("не найден файл тестировщика %s: %w", configPath, err)
	}
	if _, err := LoadConfig(configPath); err != nil {
		return fmt.Errorf("файл тестировщика повреждён: %w", err)
	}
	_, _ = fmt.Fprintf(i.Out, "%s\nПапка программы: %s\n\nЧтобы согласиться и установить, напишите «%s» и нажмите Enter: ", ConsentText, i.Dir, ConsentWord)
	in := bufio.NewReader(i.In)
	agreed := func(word string) bool {
		line, _ := in.ReadString('\n')
		// A file or pipe may start with a byte order mark.
		return strings.ToLower(strings.Trim(line, "\ufeff \t\r\n")) == word
	}
	if !agreed(ConsentWord) {
		return ErrNoConsent
	}
	if i.Guard != nil {
		_, _ = fmt.Fprintf(i.Out, "\n%s\nЧтобы разрешить расширенный режим, напишите «%s» и нажмите Enter: ", ExtendedConsentText, ExtendedWord)
		if !agreed(ExtendedWord) {
			return ErrNoConsent
		}
	}
	existed := i.Installed()
	if err := os.MkdirAll(i.Dir, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil && !existed {
			_ = os.RemoveAll(i.Dir)
		}
	}()
	if i.Guard != nil {
		// Restrict the directory before anything is put into it.
		if err := errors.Join(i.Guard.Protect(i.Dir, i.User), i.Guard.Verify(i.Dir)); err != nil {
			return fmt.Errorf("не удалось защитить папку %s: %w", i.Dir, err)
		}
	}
	if filepath.Clean(i.Source) != filepath.Clean(i.Exe()) {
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
	}
	if i.Guard != nil {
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
	}
	if err := writeAtomic(filepath.Join(i.Dir, configFile), cfg); err != nil {
		return err
	}
	if err := i.Scheduler.Register(i.Exe(), i.Dir); err != nil {
		if !existed {
			_ = i.Scheduler.Unregister() // whatever was half registered
		}
		return fmt.Errorf("не удалось создать задачу по расписанию: %w", err)
	}
	logf(i.Dir, time.Now(), "installed with the tester's consent")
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
